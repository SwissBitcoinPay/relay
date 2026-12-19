// The relay's only durable state: one SQLite file (node:sqlite, built into Node).
// It holds, per channel, the phone's public key and the fingerprints of the card's upcoming taps,
// each with the phone's push token sealed by a key only that tap reveals; and, when the phone listens
// on /v1/listen, the SHA-256 of its listening token (random, the phone's own: it names no device
// outside this relay). Beside them, the relay's own key for pay links (crypto.ts sealPayLink). No
// push token in clear, no card key, no card UID, no amount, no IP, no tap history, no pay link.
import { DatabaseSync } from "node:sqlite";
import { randomBytes, randomInt } from "node:crypto";
import { mkdirSync } from "node:fs";
import { dirname, resolve } from "node:path";

// The schema's identifier (PRAGMA user_version): a relay opens only a database of its own schema.
const SCHEMA_VERSION = 4;

const SECRETS = `
CREATE TABLE secrets (
  name  TEXT PRIMARY KEY,          -- 'pay-link': the key of the pay links (32 random bytes)
  value BLOB NOT NULL
) WITHOUT ROWID;
`;

const SCHEMA = `
CREATE TABLE channels (
  id         BLOB PRIMARY KEY,     -- SHA-256 of the 32-byte channel secret held by the phone
  pubkey     BLOB NOT NULL,        -- phone's P-256 public key, uncompressed (65 bytes)
  next_idx   INTEGER NOT NULL,     -- index given to the next uploaded fingerprint
  active_day INTEGER NOT NULL,     -- day (Unix time / 86400) of the last tap or owner update
  push_epoch INTEGER NOT NULL DEFAULT 0, -- random at creation, bumped by each POST or PATCH of hashes
  push_off   INTEGER NOT NULL DEFAULT 0, -- 1 once Expo reports the token unregistered, until the next upload
  listen     BLOB,                 -- SHA-256 of the phone's 32-byte listening token, or NULL
  pay        INTEGER NOT NULL DEFAULT 0 -- 1: each tap gets a pay link (LUD-19 payLink), the phone asked for it
) WITHOUT ROWID;
CREATE TABLE hashes (
  hash    BLOB NOT NULL,           -- SHA-256(c)[0..16) of an upcoming tap
  channel BLOB NOT NULL,
  idx     INTEGER NOT NULL,        -- upload order; a tap erases its fingerprint and every earlier one
  token   BLOB,                    -- the phone's push token, sealed with a key derived from this tap's c
  PRIMARY KEY (hash, channel)      -- two cards MAY share a fingerprint: the tap is refused as ambiguous
) WITHOUT ROWID;
CREATE INDEX hashes_channel_idx ON hashes (channel, idx);
CREATE INDEX channels_active_day ON channels (active_day);
-- Partial: most channels have no listening phone.
CREATE INDEX channels_listen ON channels (listen) WHERE listen IS NOT NULL;
${SECRETS}`;

// Schema 3 (relay 1.0) to 4: what SCHEMA adds to it.
const FROM_3 = `
ALTER TABLE channels ADD COLUMN pay INTEGER NOT NULL DEFAULT 0;
${SECRETS}`;

export type ChannelState = { pending: number; nextIdx: number };
/** An uploaded fingerprint and, optionally, the push token sealed for it. */
export type Entry = { h: Buffer; t: Buffer | null };
export type TapResult =
  | { kind: "unknown" }
  | { kind: "ambiguous" }
  | { kind: "limited" }
  | {
      kind: "ok";
      channel: Buffer;
      pubkey: Buffer;
      sealedToken: Buffer | null;
      epoch: number;
      /** The SHA-256 of the listening token of the channel's phone, if it listens (/v1/listen). */
      listen: Buffer | null;
      /** Whether the tap gets a pay link. */
      pay: boolean;
    };
/** What a pay link needs of its channel: whom to seal for, where it listens, whether it still takes links. */
export type PayChannel = { pubkey: Buffer; listen: Buffer | null; pay: boolean };

const day = (nowMs: number) => Math.floor(nowMs / 86_400_000);

export function openDb(path: string) {
  if (path !== ":memory:") mkdirSync(dirname(resolve(path)), { recursive: true });
  const db = new DatabaseSync(path);
  db.exec("PRAGMA journal_mode = WAL");
  db.exec("PRAGMA busy_timeout = 5000");
  const version = Number((db.prepare("PRAGMA user_version").get() as { user_version: number }).user_version);
  if (version !== 0 && version !== 3 && version !== SCHEMA_VERSION) {
    throw new Error(`database schema ${version} is not this relay's (${SCHEMA_VERSION})`);
  }
  // A new database, or one of schema 3 brought to this one: in one transaction, so a relay stopped
  // in the middle finds it as it was.
  if (version !== SCHEMA_VERSION) {
    db.exec("BEGIN IMMEDIATE");
    try {
      db.exec(version === 0 ? SCHEMA : FROM_3);
      db.exec(`PRAGMA user_version = ${SCHEMA_VERSION}`);
      db.exec("COMMIT");
    } catch (e) {
      db.exec("ROLLBACK");
      throw e;
    }
  }

  // Drawn once, kept with the channels: a link stays valid across restarts, and dies with the database.
  db.prepare("INSERT OR IGNORE INTO secrets (name, value) VALUES ('pay-link', ?)").run(randomBytes(32));
  const payLinkKey = Buffer.from((db.prepare("SELECT value FROM secrets WHERE name = 'pay-link'").get() as { value: Uint8Array }).value);

  // Every multi-statement write goes through here. DatabaseSync rolls nothing back by itself, and a
  // transaction left open on this single connection would break every later statement.
  const tx = <T>(fn: () => T): T => {
    db.exec("BEGIN IMMEDIATE");
    try {
      const r = fn();
      db.exec("COMMIT");
      return r;
    } catch (e) {
      db.exec("ROLLBACK");
      throw e;
    }
  };

  const q = {
    state: db.prepare("SELECT next_idx AS nextIdx, (SELECT COUNT(*) FROM hashes WHERE channel = ?1) AS pending FROM channels WHERE id = ?1"),
    insertChannel: db.prepare("INSERT INTO channels (id, pubkey, next_idx, active_day, push_epoch, listen, pay) VALUES (?, ?, 0, ?, ?, ?, ?)"),
    replaceChannel: db.prepare("UPDATE channels SET pubkey = ?, active_day = ? WHERE id = ?"),
    setListen: db.prepare("UPDATE channels SET listen = ? WHERE id = ?"),
    setPay: db.prepare("UPDATE channels SET pay = ? WHERE id = ?"),
    payChannel: db.prepare("SELECT pubkey, listen, pay FROM channels WHERE id = ?"),
    listening: db.prepare("SELECT COUNT(*) AS n FROM channels WHERE listen = ?"),
    listenOf: db.prepare("SELECT listen FROM channels WHERE id = ?"),
    insertHash: db.prepare("INSERT OR IGNORE INTO hashes (hash, channel, idx, token) VALUES (?, ?, ?, ?)"),
    updateToken: db.prepare("UPDATE hashes SET token = ? WHERE hash = ? AND channel = ?"),
    advance: db.prepare("UPDATE channels SET next_idx = next_idx + ?, active_day = ?, push_epoch = push_epoch + 1, push_off = 0 WHERE id = ?"),
    deleteHashes: db.prepare("DELETE FROM hashes WHERE channel = ?"),
    deleteChannel: db.prepare("DELETE FROM channels WHERE id = ?"),
    findTap: db.prepare(
      "SELECT h.channel, h.idx, h.token, c.pubkey, c.push_off, c.push_epoch, c.listen, c.pay FROM hashes h JOIN channels c ON c.id = h.channel WHERE h.hash = ? LIMIT 2",
    ),
    consume: db.prepare("DELETE FROM hashes WHERE channel = ? AND idx <= ?"),
    touch: db.prepare("UPDATE channels SET active_day = ? WHERE id = ?"),
    disablePush: db.prepare("UPDATE channels SET push_off = 1 WHERE id = ? AND push_epoch = ?"),
    purgeHashes: db.prepare("DELETE FROM hashes WHERE channel IN (SELECT id FROM channels WHERE active_day < ?)"),
    purgeChannels: db.prepare("DELETE FROM channels WHERE active_day < ?"),
  };

  const state = (id: Buffer): ChannelState | undefined => {
    const row = q.state.get(id) as { nextIdx: number; pending: number } | undefined;
    return row && { pending: Number(row.pending), nextIdx: Number(row.nextIdx) };
  };

  return {
    state,
    /** The key of the pay links (crypto.ts sealPayLink), 32 bytes. */
    payLinkKey,

    /**
     * Creates the channel, or replaces its key (fingerprints, sealed tokens and nextIdx are kept).
     * `listen`: the SHA-256 of the phone's listening token, null to remove it, undefined to leave it
     * as it is. `pay`: whether taps get a pay link, undefined to leave it as it is (off at creation).
     */
    putChannel(id: Buffer, pubkey: Buffer, nowMs: number, listen?: Buffer | null, pay?: boolean): "created" | "replaced" {
      return tx(() => {
        if (Number(q.replaceChannel.run(pubkey, day(nowMs), id).changes) === 1) {
          if (listen !== undefined) q.setListen.run(listen, id);
          if (pay !== undefined) q.setPay.run(pay ? 1 : 0, id);
          return "replaced";
        }
        // A random first epoch: once deleted and recreated with the same secret, the channel cannot
        // match an epoch that a receipt still awaited for its former self carries.
        q.insertChannel.run(id, pubkey, day(nowMs), randomInt(2 ** 47), listen ?? null, pay ? 1 : 0);
        return "created";
      });
    },

    /** The channel a pay link names, or undefined without it. */
    payChannel(id: Buffer): PayChannel | undefined {
      const row = q.payChannel.get(id) as { pubkey: Uint8Array; listen: Uint8Array | null; pay: number } | undefined;
      return row && { pubkey: Buffer.from(row.pubkey), listen: row.listen ? Buffer.from(row.listen) : null, pay: row.pay === 1 };
    },

    /** How many channels the phone holding this listening token (its SHA-256) listens for. */
    listening(listen: Buffer): number {
      return Number((q.listening.get(listen) as { n: number }).n);
    },

    /** The listening token's SHA-256 a channel names: null if none, undefined without the channel. */
    listenOf(id: Buffer): Buffer | null | undefined {
      const row = q.listenOf.get(id) as { listen: Uint8Array | null } | undefined;
      return row && (row.listen ? Buffer.from(row.listen) : null);
    },

    /** Appends fingerprints after the last index. "full" if the pending cap would be exceeded. */
    addHashes(id: Buffer, entries: Entry[], maxPending: number, nowMs: number): ChannelState | "full" | undefined {
      return tx(() => {
        const s = state(id);
        if (!s) return undefined;
        if (s.pending + entries.length > maxPending) return "full";
        // A repeated fingerprint is ignored, its sealed token too (idempotent retries); indices still advance.
        entries.forEach((e, i) => q.insertHash.run(e.h, id, s.nextIdx + i, e.t));
        q.advance.run(entries.length, day(nowMs), id);
        return state(id);
      });
    },

    /**
     * Replaces the sealed token of fingerprints still pending (the phone's push token changed).
     * Never adds a fingerprint: one already erased by a tap cannot come back this way.
     */
    updateTokens(id: Buffer, entries: Entry[], nowMs: number): (ChannelState & { updated: number }) | undefined {
      return tx(() => {
        if (!state(id)) return undefined;
        // Distinct fingerprints: an entry repeated in the call is counted once (its last token wins).
        const updated = new Set<string>();
        for (const e of entries) if (Number(q.updateToken.run(e.t, e.h, id).changes)) updated.add(e.h.toString("hex"));
        q.advance.run(0, day(nowMs), id);
        return { ...state(id)!, updated: updated.size };
      });
    },

    deleteChannel(id: Buffer): void {
      tx(() => {
        q.deleteHashes.run(id);
        q.deleteChannel.run(id);
      });
    },

    /**
     * A terminal presented a tap. Known and unique: erase this fingerprint and every earlier one of
     * the channel (anti-replay) before anyone is answered. Shared by two channels, or refused by
     * `allow` (rate limit of the channel): erase nothing.
     */
    tap(hash: Buffer, nowMs: number, allow: (channel: Buffer) => boolean = () => true): TapResult {
      return tx(() => {
        const rows = q.findTap.all(hash) as {
          channel: Uint8Array;
          idx: number;
          token: Uint8Array | null;
          pubkey: Uint8Array;
          push_off: number;
          push_epoch: number;
          listen: Uint8Array | null;
          pay: number;
        }[];
        if (rows.length === 0) return { kind: "unknown" };
        if (rows.length > 1) return { kind: "ambiguous" };
        const row = rows[0]!;
        const channel = Buffer.from(row.channel);
        if (!allow(channel)) return { kind: "limited" };
        q.consume.run(channel, row.idx);
        q.touch.run(day(nowMs), channel);
        const sealedToken = row.token && !row.push_off ? Buffer.from(row.token) : null;
        return {
          kind: "ok",
          channel,
          pubkey: Buffer.from(row.pubkey),
          sealedToken,
          epoch: Number(row.push_epoch),
          listen: row.listen ? Buffer.from(row.listen) : null,
          pay: row.pay === 1,
        };
      });
    },

    /** Erases the channels with neither tap nor owner update for `days` days, and their fingerprints. */
    purgeInactive(nowMs: number, days: number): number {
      return tx(() => {
        const before = day(nowMs) - days;
        q.purgeHashes.run(before);
        return Number(q.purgeChannels.run(before).changes);
      });
    },

    /**
     * Stops notifying a channel whose token Expo reported unregistered, unless the phone has
     * uploaded sealed tokens since (`epoch` is the one read at the tap).
     */
    disablePush(id: Buffer, epoch: number): void {
      q.disablePush.run(id, epoch);
    },

    close: () => db.close(),
  };
}

export type Db = ReturnType<typeof openDb>;
