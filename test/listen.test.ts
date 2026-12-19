// /v1/listen: a phone that receives its wake-ups through its own connection (an Android phone
// without Google's push, or by its holder's choice). Its channels name its listening token (PUT
// /v1/channel `listen`, the token's SHA-256); the phone connects with the token and gets each tap
// of those channels at once.
import { describe, test } from "node:test";
import assert from "node:assert/strict";
import { createHash, randomBytes } from "node:crypto";
import { request } from "node:http";
import type { Socket } from "node:net";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { DatabaseSync } from "node:sqlite";
import { openDb } from "../src/db.ts";
import { b64url, call, connect, enroll, entries, fetchPacket, hex, invoiceOf, makePhone, open, type Phone, sleep, start, type Started, tap } from "./helpers.ts";

/** A phone's listening token (32 random bytes, hex) and what its channels hold of it. */
function listeningToken() {
  const token = hex(32);
  return { token, hash: b64url(createHash("sha256").update(Buffer.from(token, "hex")).digest()) };
}

/** The listeners' key of a token's hash (base64url): hex. */
const hashKey = (hash: string) => Buffer.from(hash, "base64url").toString("hex");

/** PUT the channel with this listening token's hash (or null, or nothing), as the app does. */
const putListen = (r: Started, phone: Phone, listen: string | null | undefined) =>
  call(r.base, "PUT", "/v1/channel", { secret: phone.secret, body: listen === undefined ? { pubkey: phone.pubkey } : { pubkey: phone.pubkey, listen } });

type Listening = { ws: WebSocket; next: () => Promise<any>; closed: () => Promise<{ code: number; reason: string }> };

/** Rejects when `promise` takes longer than `ms`: a test fails with this message instead of hanging. */
const within = <T>(promise: Promise<T>, what: string, ms = 2000): Promise<T> =>
  Promise.race([promise, sleep(ms).then(() => Promise.reject(new Error(`${what}: nothing within ${ms} ms`)))]);

/** The phone's listening socket with an inbox, as the app's service opens it (token in a header). */
function listen(r: Started, token: string): Promise<Listening> {
  return new Promise((resolve, reject) => {
    const ws = new WebSocket(`${r.base.replace(/^http/, "ws")}/v1/listen`, { headers: { authorization: `Bearer ${token}` } });
    const inbox: unknown[] = [];
    const waiters: ((m: unknown) => void)[] = [];
    let onClose!: (v: { code: number; reason: string }) => void;
    const closed = new Promise<{ code: number; reason: string }>((done) => (onClose = done));
    ws.addEventListener("message", (e) => {
      const m = JSON.parse(String(e.data));
      const w = waiters.shift();
      if (w) w(m);
      else inbox.push(m);
    });
    const next = () => within(inbox.length ? Promise.resolve(inbox.shift()) : new Promise((done) => waiters.push(done)), "listening socket's next message");
    ws.addEventListener("open", () => resolve({ ws, next, closed: () => within(closed, "listening socket's close") }));
    ws.addEventListener("error", () => reject(new Error("ws refused")));
    ws.addEventListener("close", (e) => onClose({ code: e.code, reason: e.reason }));
  });
}

/** The relay's answer to an upgrade on /v1/listen (before switching protocols), with these headers. */
function listenUpgrade(r: Started, headers: Record<string, string> = {}): Promise<{ status: number; body: string; headers: Record<string, unknown> }> {
  return new Promise((resolve, reject) => {
    const req = request(`${r.base}/v1/listen`, {
      agent: false,
      headers: { connection: "Upgrade", upgrade: "websocket", "sec-websocket-version": "13", "sec-websocket-key": randomBytes(16).toString("base64"), ...headers },
    });
    req.on("upgrade", (_res, socket) => {
      socket.destroy();
      resolve({ status: 101, body: "", headers: {} });
    });
    req.on("response", (res) => {
      let body = "";
      res.on("data", (d) => (body += d));
      res.on("end", () => resolve({ status: res.statusCode ?? 0, body, headers: res.headers }));
    });
    req.on("error", reject);
    req.end();
  });
}

/** A relay for one test, stopped after it. */
async function withRelay(over: Parameters<typeof start>[0], fn: (r: Started) => Promise<void>) {
  const r = await start(over);
  try {
    await fn(r);
  } finally {
    await r.stop();
  }
}

describe("announced and set by the phone", () => {
  test("/v1/info announces the heartbeat", async () => {
    await withRelay({ listenHeartbeatMs: 240_000 }, async (r) => {
      assert.deepEqual((await call(r.base, "GET", "/v1/info")).body.listen, { heartbeatSeconds: 240 });
    });
  });

  test("PUT /v1/channel: listen set, kept when absent, removed with null; a malformed one → 400, nothing changed", async () => {
    await withRelay({}, async (r) => {
      const phone = await makePhone(1);
      const { token, hash } = listeningToken();
      assert.equal((await putListen(r, phone, hash)).status, 201);
      assert.equal(r.db.listening(Buffer.from(hash, "base64url")), 1);
      // A PUT without the listen field leaves it.
      assert.equal((await putListen(r, phone, undefined)).status, 200);
      assert.equal(r.db.listening(Buffer.from(hash, "base64url")), 1);
      for (const bad of ["AAAA", hash + "A", hash.slice(0, -1) + "=", Buffer.alloc(31).toString("base64url"), 42, {}, token]) {
        const res = await call(r.base, "PUT", "/v1/channel", { secret: phone.secret, body: { pubkey: phone.pubkey, listen: bad } });
        assert.equal(res.status, 400, String(bad));
        assert.deepEqual(res.body, { status: "ERROR", reason: "" });
      }
      assert.equal(r.db.listening(Buffer.from(hash, "base64url")), 1);
      assert.equal((await putListen(r, phone, null)).status, 200);
      assert.equal(r.db.listening(Buffer.from(hash, "base64url")), 0);
    });
  });
});

describe("refused before the upgrade, in plain HTTP", () => {
  test("no token or a malformed one → 401 with WWW-Authenticate; a token no channel names → 404", async () => {
    await withRelay({}, async (r) => {
      for (const authorization of [undefined, "Bearer " + hex(31), "Basic " + hex(32), hex(32)]) {
        const res = await listenUpgrade(r, authorization ? { authorization } : {});
        assert.equal(res.status, 401, String(authorization));
        assert.equal(res.headers["www-authenticate"], "Bearer");
      }
      const res = await listenUpgrade(r, { authorization: `Bearer ${hex(32)}` });
      assert.equal(res.status, 404);
      assert.deepEqual(JSON.parse(res.body), { status: "ERROR", reason: "" });
      assert.equal(r.stats.snapshot()["listen.unknown"], 1);
    });
  });

  test("more than maxListeners phones → 503 busy with Retry-After; a phone already connected may come back", async () => {
    await withRelay({ maxListeners: 1 }, async (r) => {
      const [a, b] = [await makePhone(1), await makePhone(1)];
      const [la, lb] = [listeningToken(), listeningToken()];
      await putListen(r, a, la.hash);
      await putListen(r, b, lb.hash);
      const first = await listen(r, la.token);
      const res = await listenUpgrade(r, { authorization: `Bearer ${lb.token}` });
      assert.equal(res.status, 503);
      assert.equal(res.headers["retry-after"], "60");
      assert.deepEqual(JSON.parse(res.body), { status: "ERROR", reason: "" });
      // The same phone reconnecting replaces its socket: it takes no new place.
      const again = await listen(r, la.token);
      assert.deepEqual(await first.closed(), { code: 4000, reason: "" });
      again.ws.close();
    });
  });

  test("limited per client address: beyond RATE_LISTEN_PER_MINUTE → 429 with Retry-After", async () => {
    await withRelay({ rateListenPerMinute: 2 }, async (r) => {
      const phone = await makePhone(1);
      const { token, hash } = listeningToken();
      await putListen(r, phone, hash);
      for (let i = 0; i < 2; i++) assert.equal((await listenUpgrade(r, { authorization: `Bearer ${token}` })).status, 101);
      const res = await listenUpgrade(r, { authorization: `Bearer ${token}` });
      assert.equal(res.status, 429);
      assert.ok(Number(res.headers["retry-after"]) >= 1);
    });
  });
});

describe("a listening phone", () => {
  test("gets the hello, then each tap of its channels at once: a packet that opens to the tap's session", async () => {
    await withRelay({ listenHeartbeatMs: 240_000 }, async (r) => {
      const [one, two] = [await makePhone(2), await makePhone(1)];
      // Two channels (two cards) of one phone: one token, one socket.
      two.privateKey = one.privateKey;
      two.pubkey = one.pubkey;
      const { token, hash } = listeningToken();
      await enroll(r.base, one);
      await enroll(r.base, two);
      await putListen(r, one, hash);
      await putListen(r, two, hash);
      const phone = await listen(r, token);
      assert.deepEqual(await phone.next(), { type: "hello", heartbeatSeconds: 240 });

      const w = await tap(r.base, two.cs[0]!);
      assert.equal(w.status, 200);
      const wake = await phone.next();
      assert.deepEqual(Object.keys(wake).sort(), ["cr", "type"]);
      assert.equal(wake.type, "wake");
      const clear = await open(one.privateKey, wake.cr);
      assert.equal(clear.session, (w.body.callback as string).split("/cb/")[1]);
      assert.equal(clear.relay, "relay.test");

      // The rest of the payment goes as with a push: /wait, then the terminal's invoice.
      const wait = await connect(r.base, clear.session, clear.wsToken);
      const pending = call(r.base, "GET", `/cb/${clear.session}?k1=${w.body.k1}&pr=lnbc1listen`);
      assert.deepEqual(invoiceOf(await wait.next()), { pr: "lnbc1listen", k1: w.body.k1 });
      wait.ws.send(JSON.stringify({ ok: true }));
      assert.deepEqual((await pending).body, { status: "OK" });

      await tap(r.base, one.cs[1]!);
      assert.equal((await phone.next()).type, "wake");
      assert.equal(r.stats.snapshot()["listen.delivered"], 2);
      phone.ws.close();
    });
  });

  test("the push still goes, and the packet stays for open-app mode: each session is taken once by the app", async () => {
    await withRelay({}, async (r) => {
      const phone = await makePhone(1);
      const { token, hash } = listeningToken();
      await enroll(r.base, phone);
      await putListen(r, phone, hash);
      const socket = await listen(r, token);
      await socket.next();
      await tap(r.base, phone.cs[0]!);
      const wake = await socket.next();
      const pushed = (await r.fake.waitFor("/send"))[0]!.body[0];
      assert.deepEqual(pushed.data.cr, wake.cr);
      assert.deepEqual(await fetchPacket(r.base, phone), wake.cr);
      socket.ws.close();
    });
  });

  test("a channel whose phone is not connected: counted, nothing else changes", async () => {
    await withRelay({}, async (r) => {
      const phone = await makePhone(1);
      await enroll(r.base, phone);
      await putListen(r, phone, listeningToken().hash);
      assert.equal((await tap(r.base, phone.cs[0]!)).status, 200);
      await fetchPacket(r.base, phone);
      assert.equal(r.stats.snapshot()["listen.absent"], 1);
    });
  });

  test("listen removed (null): the socket gets no more taps, and the phone can no longer connect", async () => {
    await withRelay({}, async (r) => {
      const phone = await makePhone(2);
      const { token, hash } = listeningToken();
      await enroll(r.base, phone);
      await putListen(r, phone, hash);
      const socket = await listen(r, token);
      await socket.next();
      await putListen(r, phone, null);
      await tap(r.base, phone.cs[0]!);
      await fetchPacket(r.base, phone);
      const silence = await Promise.race([socket.next().catch(() => "nothing"), sleep(200).then(() => "nothing")]);
      assert.equal(silence, "nothing");
      assert.equal((await listenUpgrade(r, { authorization: `Bearer ${token}` })).status, 404);
      socket.ws.close();
    });
  });
});

describe("one channel cannot fill the places (sockets whose token no channel names are closed)", () => {
  test("listen changed: the former token's socket is closed (4004) unless another channel still names it", async () => {
    await withRelay({}, async (r) => {
      const [a, b] = [await makePhone(1), await makePhone(1)];
      const [t1, t2] = [listeningToken(), listeningToken()];
      await putListen(r, a, t1.hash);
      await putListen(r, b, t1.hash); // one phone, two cards
      const socket = await listen(r, t1.token);
      await socket.next();
      assert.equal((await putListen(r, a, t2.hash)).status, 200);
      assert.equal(r.listeners.has(hashKey(t1.hash)), true, "card b still names it");
      assert.equal((await putListen(r, b, null)).status, 200);
      assert.deepEqual(await socket.closed(), { code: 4004, reason: "" });
      assert.equal(r.listeners.size, 0);
      assert.equal(r.stats.snapshot()["listen.orphaned"], 1);
      assert.equal((await listenUpgrade(r, { authorization: `Bearer ${t1.token}` })).status, 404);
      // The same value again is no change: the new token's socket stays.
      const next = await listen(r, t2.token);
      await next.next();
      assert.equal((await putListen(r, a, t2.hash)).status, 200);
      assert.equal((await putListen(r, a, undefined)).status, 200);
      assert.equal(r.listeners.has(hashKey(t2.hash)), true);
      next.ws.close();
    });
  });

  test("channel deleted, or purged: the socket it named is closed (4004)", async () => {
    let t = Date.UTC(2026, 0, 1, 12);
    const r = await start({}, { now: () => t });
    try {
      const [a, b] = [await makePhone(1), await makePhone(1)];
      const [ta, tb] = [listeningToken(), listeningToken()];
      await putListen(r, a, ta.hash);
      await putListen(r, b, tb.hash);
      const [sa, sb] = [await listen(r, ta.token), await listen(r, tb.token)];
      await sa.next();
      await sb.next();
      assert.equal((await call(r.base, "DELETE", "/v1/channel", { secret: a.secret })).status, 200);
      assert.deepEqual(await sa.closed(), { code: 4004, reason: "" });
      t += 1096 * 86_400_000; // past the 3-year purge
      r.purge();
      assert.deepEqual(await sb.closed(), { code: 4004, reason: "" });
      assert.equal(r.listeners.size, 0);
    } finally {
      await r.stop();
    }
  });

  test("listen changes are limited per channel: beyond 10 an hour → 429, nothing changed", async () => {
    let t = Date.UTC(2026, 0, 1, 12);
    const r = await start({}, { now: () => t });
    try {
      const phone = await makePhone(1);
      const tokens = Array.from({ length: 12 }, listeningToken);
      assert.equal((await putListen(r, phone, tokens[0]!.hash)).status, 201, "creation is not a change");
      for (let i = 1; i <= 10; i++) assert.equal((await putListen(r, phone, tokens[i]!.hash)).status, 200, `change ${i}`);
      assert.equal((await putListen(r, phone, tokens[10]!.hash)).status, 200, "the same value: no change");
      const res = await putListen(r, phone, tokens[11]!.hash);
      assert.equal(res.status, 429);
      assert.ok(Number(res.headers.get("retry-after")) > 60);
      assert.equal(r.db.listening(Buffer.from(tokens[10]!.hash, "base64url")), 1, "unchanged");
      assert.equal((await putListen(r, phone, null)).status, 429, "removing is a change too");
      const other = await makePhone(1);
      assert.equal((await putListen(r, other, tokens[11]!.hash)).status, 201, "other channels unaffected");
      t += 3_600_000;
      assert.equal((await putListen(r, phone, tokens[11]!.hash)).status, 200, "an hour later");
    } finally {
      await r.stop();
    }
  });

  test("phones listening from one address are capped (LISTEN_MAX_PER_ADDRESS): beyond → 503 with Retry-After; one may come back", async () => {
    await withRelay({ maxListenersPerAddress: 1, trustProxy: "loopback" }, async (r) => {
      const [a, b] = [await makePhone(1), await makePhone(1)];
      const [ta, tb] = [listeningToken(), listeningToken()];
      await putListen(r, a, ta.hash);
      await putListen(r, b, tb.hash);
      const first = await listen(r, ta.token);
      const res = await listenUpgrade(r, { authorization: `Bearer ${tb.token}` });
      assert.equal(res.status, 503);
      assert.equal(res.headers["retry-after"], "60");
      assert.equal(r.stats.snapshot()["listen.busy_address"], 1);
      const again = await listen(r, ta.token);
      assert.deepEqual(await first.closed(), { code: 4000, reason: "" }, "the same phone replaces its socket");
      const elsewhere = await listenUpgrade(r, { authorization: `Bearer ${tb.token}`, "x-forwarded-for": "198.51.100.7" });
      assert.equal(elsewhere.status, 101, "another address");
      again.ws.close();
    });
  });
});

describe("heartbeat", () => {
  test("a phone that answers the pings gets a heartbeat each period and stays", async () => {
    await withRelay({ listenHeartbeatMs: 100 }, async (r) => {
      const phone = await makePhone(1);
      const { token, hash } = listeningToken();
      await putListen(r, phone, hash);
      const socket = await listen(r, token);
      assert.equal((await socket.next()).type, "hello");
      for (let i = 0; i < 3; i++) assert.deepEqual(await socket.next(), { type: "heartbeat" });
      assert.equal(r.listeners.size, 1);
      socket.ws.close();
    });
  });

  test("a phone that does not answer is dropped at the next period (listen.dead), its place freed", async () => {
    await withRelay({ listenHeartbeatMs: 100 }, async (r) => {
      const phone = await makePhone(1);
      const { token, hash } = listeningToken();
      await putListen(r, phone, hash);
      // A raw upgrade that never answers a ping: a phone gone without closing.
      const raw = await new Promise<Socket>((resolve, reject) => {
        const req = request(`${r.base}/v1/listen`, {
          agent: false,
          headers: { connection: "Upgrade", upgrade: "websocket", "sec-websocket-version": "13", "sec-websocket-key": randomBytes(16).toString("base64"), authorization: `Bearer ${token}` },
        });
        req.on("upgrade", (_res, socket) => {
          socket.on("data", () => {}); // frames read, never answered
          resolve(socket);
        });
        req.on("response", (res) => reject(new Error(`no upgrade: ${res.statusCode}`)));
        req.on("error", reject);
        req.end();
      });
      const t = Date.now();
      try {
        // Pinged within the first period, dropped at the second one: well within a second.
        const closed = await Promise.race([new Promise<boolean>((done) => raw.on("close", () => done(true))), sleep(1000).then(() => false)]);
        assert.ok(closed, `still open after ${Date.now() - t} ms`);
        assert.equal(r.stats.snapshot()["listen.dead"], 1);
        assert.equal(r.listeners.size, 0);
      } finally {
        raw.destroy();
      }
    });
  });
});

describe("relay stop and privacy", () => {
  test("a graceful stop tells every listening phone to come back later (1012)", async () => {
    const r = await start();
    const phone = await makePhone(1);
    const { token, hash } = listeningToken();
    await putListen(r, phone, hash);
    const socket = await listen(r, token);
    await socket.next();
    await r.stop();
    assert.deepEqual(await socket.closed(), { code: 1012, reason: "" });
  });

  test("restarted on the same database (an update), its phones carry on with nothing set up again", async () => {
    const dir = mkdtempSync(join(tmpdir(), "relay-restart-"));
    try {
      const dbPath = join(dir, "relay.sqlite");
      const before = await start({ dbPath });
      // An Android phone (its own connection, no push token) and an iPhone (push only).
      const android = await makePhone(3);
      const iphone = await makePhone(3);
      const { token, hash } = listeningToken();
      await call(before.base, "PUT", "/v1/channel", { secret: android.secret, body: { pubkey: android.pubkey, listen: hash } });
      await call(before.base, "POST", "/v1/channel/hashes", { secret: android.secret, body: { hashes: android.hashes.map((h) => ({ h })) } });
      await enroll(before.base, iphone);
      const socket = await listen(before, token);
      await socket.next();
      assert.equal((await tap(before.base, android.cs[0]!)).status, 200);
      assert.equal((await socket.next()).type, "wake");
      await before.stop();
      assert.deepEqual(await socket.closed(), { code: 1012, reason: "" });

      const after = await start({ dbPath });
      try {
        // The phone's service comes back with the token it had, before its app syncs anything.
        const again = await listen(after, token);
        assert.equal((await again.next()).type, "hello");
        assert.equal((await tap(after.base, android.cs[0]!)).status, 404, "a tap made before is not replayed");
        const w = await tap(after.base, android.cs[1]!);
        assert.equal(w.status, 200);
        const wake = await again.next();
        const clear = await open(android.privateKey, wake.cr);
        const phone = await connect(after.base, clear.session, clear.wsToken);
        const pending = call(after.base, "GET", `/cb/${clear.session}?k1=${w.body.k1}&pr=lnbc1test`);
        invoiceOf(await phone.next());
        phone.ws.send(JSON.stringify({ ok: true }));
        assert.deepEqual((await pending).body, { status: "OK" });

        // The iPhone's sealed push tokens survived: its tap is pushed.
        assert.equal((await tap(after.base, iphone.cs[0]!)).status, 200);
        const [push] = await after.fake.waitFor("/send");
        assert.equal(push!.body[0].to, iphone.pushToken);

        // The apps' next sync finds their channels (200, not 201), their fingerprints as they were:
        // the Android phone's two taps consumed two of its three, the iPhone's one.
        for (const [p, body, pending] of [
          [android, { pubkey: android.pubkey, listen: hash }, 1],
          [iphone, { pubkey: iphone.pubkey }, 2],
        ] as const) {
          const put = await call(after.base, "PUT", "/v1/channel", { secret: p.secret, body });
          assert.deepEqual([put.status, put.body], [200, { pending, nextIdx: 3 }]);
        }
        again.ws.close();
      } finally {
        await after.stop();
      }
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("the database holds the token's SHA-256 only; the log never has the token nor its hash", async () => {
    const dir = mkdtempSync(join(tmpdir(), "relay-listen-"));
    const lines: string[] = [];
    const orig = console.log;
    console.log = (...a: unknown[]) => void lines.push(a.map(String).join(" "));
    try {
      const r = await start({ dbPath: join(dir, "relay.sqlite") });
      const phone = await makePhone(1);
      const { token, hash } = listeningToken();
      await enroll(r.base, phone);
      await putListen(r, phone, hash);
      const socket = await listen(r, token);
      await socket.next();
      await tap(r.base, phone.cs[0]!);
      await socket.next();
      socket.ws.close();
      await r.stop();
      const file = readFileSync(join(dir, "relay.sqlite"));
      assert.ok(!file.includes(Buffer.from(token, "hex")) && !file.includes(Buffer.from(token)), "token in the database");
      assert.ok(file.includes(Buffer.from(hash, "base64url")), "the hash is what the relay keeps");
      const log = lines.join("\n");
      for (const secret of [token, hash, Buffer.from(hash, "base64url").toString("hex")]) assert.ok(!log.includes(secret), "in the log");
    } finally {
      console.log = orig;
      rmSync(dir, { recursive: true, force: true });
    }
  });
});

describe("database schema", () => {
  test("a database of another schema is refused, and left as it was", () => {
    const dir = mkdtempSync(join(tmpdir(), "relay-schema-"));
    try {
      for (const version of [2, 5]) {
        const path = join(dir, `${version}.sqlite`);
        const other = new DatabaseSync(path);
        other.exec(`CREATE TABLE channels (id BLOB PRIMARY KEY) WITHOUT ROWID; PRAGMA user_version = ${version}`);
        other.close();
        assert.throws(() => openDb(path), new RegExp(`database schema ${version} is not this relay's \\(4\\)`));
        const check = new DatabaseSync(path);
        assert.equal((check.prepare("PRAGMA user_version").get() as { user_version: number }).user_version, version);
        check.close();
      }
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  // Schema 3, as relay 1.0 creates it (src/db.ts of v1.0.1), byte for byte.
  const SCHEMA_3 = `
CREATE TABLE channels (
  id         BLOB PRIMARY KEY,     -- SHA-256 of the 32-byte channel secret held by the phone
  pubkey     BLOB NOT NULL,        -- phone's P-256 public key, uncompressed (65 bytes)
  next_idx   INTEGER NOT NULL,     -- index given to the next uploaded fingerprint
  active_day INTEGER NOT NULL,     -- day (Unix time / 86400) of the last tap or owner update
  push_epoch INTEGER NOT NULL DEFAULT 0, -- random at creation, bumped by each POST or PATCH of hashes
  push_off   INTEGER NOT NULL DEFAULT 0, -- 1 once Expo reports the token unregistered, until the next upload
  listen     BLOB                  -- SHA-256 of the phone's 32-byte listening token, or NULL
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
`;

  /** A schema 3 database holding `phone`'s channel and its fingerprints, as relay 1.0 writes them. */
  async function v3(path: string, phone: Phone, listen: Buffer | null) {
    const db = new DatabaseSync(path);
    db.exec("PRAGMA journal_mode = WAL");
    db.exec(SCHEMA_3);
    db.exec("PRAGMA user_version = 3");
    const id = createHash("sha256").update(Buffer.from(phone.secret, "hex")).digest();
    const day = Math.floor(Date.now() / 86_400_000);
    db.prepare("INSERT INTO channels (id, pubkey, next_idx, active_day, push_epoch, listen) VALUES (?, ?, ?, ?, ?, ?)").run(id, Buffer.from(phone.pubkey, "base64url"), phone.cs.length, day, 7, listen);
    const insert = db.prepare("INSERT INTO hashes (hash, channel, idx, token) VALUES (?, ?, ?, ?)");
    for (const [i, e] of (await entries(phone)).entries()) insert.run(Buffer.from(e.h, "base64url"), id, i, Buffer.from(e.t!, "base64url"));
    db.close();
  }

  const columns = (path: string, table: string) => {
    const db = new DatabaseSync(path);
    try {
      return db.prepare(`PRAGMA table_info(${table})`).all().map((c) => JSON.stringify(c));
    } finally {
      db.close();
    }
  };

  test("a database of schema 3 (relay 1.0) is brought to 4: its channels kept, without pay links, and served", async () => {
    const dir = mkdtempSync(join(tmpdir(), "relay-schema-"));
    try {
      const path = join(dir, "relay.sqlite");
      const phone = await makePhone(3);
      const { hash } = listeningToken();
      await v3(path, phone, Buffer.from(hash, "base64url"));
      const db = openDb(path);
      const key = db.payLinkKey;
      assert.equal(key.length, 32);
      assert.deepEqual(db.state(createHash("sha256").update(Buffer.from(phone.secret, "hex")).digest()), { pending: 3, nextIdx: 3 });
      assert.equal(db.listening(Buffer.from(hash, "base64url")), 1);
      db.close();
      const fresh = join(dir, "fresh.sqlite");
      openDb(fresh).close();
      for (const table of ["channels", "hashes", "secrets"]) assert.deepEqual(columns(path, table), columns(fresh, table), `${table} as a new database's`);
      const raw = new DatabaseSync(path);
      assert.equal((raw.prepare("PRAGMA user_version").get() as { user_version: number }).user_version, 4);
      assert.deepEqual(raw.prepare("SELECT pay, push_epoch FROM channels").all().map((r) => ({ ...r })), [{ pay: 0, push_epoch: 7 }]);
      raw.close();
      assert.ok(openDb(path).payLinkKey.equals(key), "the key is drawn once");

      const r = await start({ dbPath: path });
      try {
        const w = await tap(r.base, phone.cs[0]!);
        assert.equal(w.status, 200);
        assert.equal(w.body.payLink, undefined, "no pay link until the phone asks for one");
        const [push] = await r.fake.waitFor("/send");
        assert.equal(push!.body[0].to, phone.pushToken, "its sealed push tokens still open");
        assert.equal((await call(r.base, "PUT", "/v1/channel", { secret: phone.secret, body: { pubkey: phone.pubkey, pay: true } })).status, 200);
        assert.match((await tap(r.base, phone.cs[1]!)).body.payLink, /^lnurlp:\/\/relay\.test\/p\//);
      } finally {
        await r.stop();
      }
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("a migration that fails leaves the database of schema 3 as it was", async () => {
    const dir = mkdtempSync(join(tmpdir(), "relay-schema-"));
    try {
      const path = join(dir, "relay.sqlite");
      const phone = await makePhone(1);
      await v3(path, phone, null);
      // A table in the way of the migration's last statement.
      const db = new DatabaseSync(path);
      db.exec("CREATE TABLE secrets (x)");
      db.close();
      const before = columns(path, "channels");
      assert.throws(() => openDb(path), /secrets already exists/);
      const check = new DatabaseSync(path);
      assert.equal((check.prepare("PRAGMA user_version").get() as { user_version: number }).user_version, 3);
      check.close();
      assert.deepEqual(columns(path, "channels"), before, "no pay column");
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
