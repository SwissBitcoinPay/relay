// HTTP surface of the relay: channel management for the phone (/v1/channel*), the two LUD-03
// calls of the terminal (/w, /cb/<session>), the two LUD-06 calls of a pay link's payer (/p/<token>,
// /p/<token>/cb) and the phone's WebSockets (/wait/<session>, and /v1/listen for a phone that
// receives its wake-ups through its own connection).
import Fastify, { type FastifyReply, type FastifyRequest } from "fastify";
import websocket from "@fastify/websocket";
import { readFileSync } from "node:fs";
import type { Config } from "./config.ts";
import {
  channelIdFromAuth,
  decodePubkey,
  fromB64url,
  fromB64urlRange,
  listenIdFromAuth,
  openPayLink,
  openToken,
  type Packet,
  powValid,
  randomHex,
  sameSecret,
  SEALED_TOKEN_MAX,
  SEALED_TOKEN_MIN,
  seal,
  sealPayLink,
  tapHash,
} from "./crypto.ts";
import { openDb, type Entry } from "./db.ts";
import { createExpo, isExpoPushToken, type ExpoOptions } from "./expo.ts";
import { clientUnit, createLimiter, createUnitTag } from "./limits.ts";
import { createListeners } from "./listeners.ts";
import { log } from "./log.ts";
import { createSessions, isInvoice, lnError, type Result } from "./sessions.ts";
import { createStats } from "./stats.ts";

const VERSION = (JSON.parse(readFileSync(new URL("../package.json", import.meta.url), "utf8")) as { version: string }).version;
export const PROTOCOL = 2;

export const MAX_PENDING = 2048; // fingerprints waiting per channel
const MAX_HASHES_PER_CALL = 1024;
// Bodies are parsed even on unknown paths, before the 404: every route keeps a small cap, PUT
// /v1/channel takes ~100 bytes and the phone's WebSocket answer is tiny.
const BODY_LIMIT = 32 * 1024;
// POST and PATCH /v1/channel/hashes only: 1024 entries with the largest sealed tokens (~476 KiB;
// ~130 KiB with a usual Expo token).
const HASHES_BODY_LIMIT = 512 * 1024;
const WS_MAX_PAYLOAD = 4 * 1024;
// A card cannot be tapped faster than this; beyond it the tap is refused before anything is erased.
const TAPS_PER_CHANNEL_PER_MINUTE = 10;
// A phone changes its listening token rarely (token drawn again, listening turned off and on); each
// change may leave a socket to close, so they are bounded per channel.
const LISTEN_CHANGES_PER_CHANNEL_PER_HOUR = 10;
// One card pays at one terminal at a time: a few waits per channel leave room for a tap again while
// the first terminal still waits, and keep a holder of channels from filling the /cb places.
const MAX_WAITING_PER_CHANNEL = 3;
// Memory guard: a session holds ~1 KiB for at most ~2 min (60 s before /cb, then the terminal's
// wait and 1 s). A terminal waiting on /cb also holds its request and the invoice ready for the
// phone: ~9 KB with a real invoice, ~65 KB at worst (every bound filled with characters that JSON
// escapes; measured), hence config.maxWaiting.
const MAX_SESSIONS = 50_000;
const INACTIVE_DAYS = 3 * 365; // channels with neither tap nor owner update are erased after this (3 years)
/**
 * The LUD-06 metadata of every pay link, the same for all: it names no card, no holder, no relay. The
 * phone commits its invoice to its SHA-256 (description hash) without asking the relay, and its app
 * recognises a payment received through a link by that hash. Never changes.
 */
export const PAY_LINK_METADATA = '[["text/plain","BoltCard"]]';
/** How long a pay link works after its tap: a terminal may refund without the card. */
export const PAY_LINK_TTL_SECONDS = 3_600;
// A link's payer wakes the phone (an iPhone shows a notification each time): bounded per channel.
const PAY_CALLBACKS_PER_CHANNEL_PER_HOUR = 6;
// The longest pay link token, in base64url characters (crypto.ts: 367 bytes), as a path parameter.
const MAX_PARAM = 512;
const SESSION = /^[0-9a-f]{32}$/;
const HEX16 = /^[0-9a-fA-F]{16}$/; // c: 8 bytes
const HEX32 = /^[0-9a-fA-F]{32}$/; // p: 16 bytes, and wsToken
// What the terminal may add to its invoice so that the phone can check the payee itself: the
// LUD-06 metadata of the payRequest that produced the invoice (whose SHA-256 is the invoice's
// description hash) and the invoice's LUD-21 verify URL. The relay only bounds them (lengths in
// UTF-16 code units): a merchant's metadata is a few hundred characters. At every bound, with every
// character percent-encoded at worst (a 3-byte UTF-8 character, 9 bytes per unit), the request line
// is ~15.9 KiB: under Node's 16 KiB header limit, but with only ~400 bytes left for the headers.
const MAX_METADATA = 1024;
const MAX_VERIFY = 512;
const optional = (v: unknown, max: number, pattern = /^/): v is string | undefined =>
  v === undefined || (typeof v === "string" && v.length > 0 && v.length <= max && pattern.test(v));

const send = (reply: FastifyReply, r: Result) => reply.code(r.status).send(r.body);
// No text: the status says what is wrong (README, API).
const fail = (reply: FastifyReply, status: number) => send(reply, lnError(status));

export type Relay = Awaited<ReturnType<typeof buildApp>>;

type Deps = {
  now?: () => number;
  /** Interval between two purges of inactive channels (the first runs at startup). */
  purgeIntervalMs?: number;
  /** Test seams for the Expo client (fake Expo URL, short delays). */
  expo?: Partial<Omit<ExpoOptions, "stats" | "onUnregistered">>;
};

export async function buildApp(config: Config, deps: Deps = {}) {
  const now = deps.now ?? Date.now;
  const db = openDb(config.dbPath);
  const stats = createStats();
  const sessions = createSessions({ ...config, count: stats.count });
  const expo = createExpo({ now, ...deps.expo, stats, onUnregistered: (channel, epoch) => db.disablePush(channel, epoch) });
  const perAddress = createLimiter({ max: config.rateChannelPerMinute, windowMs: 60_000, now });
  const creations = createLimiter({ max: config.rateCreatePerHour, windowMs: 3_600_000, now });
  const perChannelTaps = createLimiter({ max: TAPS_PER_CHANNEL_PER_MINUTE, windowMs: 60_000, now });
  const perAddressTaps = createLimiter({ max: config.rateTapPerMinute, windowMs: 60_000, now });
  const perAddressListens = createLimiter({ max: config.rateListenPerMinute, windowMs: 60_000, now });
  const perAddressPay = createLimiter({ max: config.ratePayPerMinute, windowMs: 60_000, now });
  const payCallbacks = createLimiter({ max: PAY_CALLBACKS_PER_CHANNEL_PER_HOUR, windowMs: 3_600_000, now });
  const listenChanges = createLimiter({ max: LISTEN_CHANGES_PER_CHANNEL_PER_HOUR, windowMs: 3_600_000, now });
  // The address unit of what stays open (listening sockets, terminals waiting on /cb), as a tag.
  const unitTag = createUnitTag();
  const listeners = createListeners({ heartbeatMs: config.listenHeartbeatMs, count: stats.count });
  // Wake-ups in flight: never awaited by the terminal's request, awaited before the process exits.
  const inflight = new Set<Promise<void>>();
  let closing = false;

  // No automatic HEAD routes: a HEAD on /w would consume a tap like a GET.
  // No access log (logger off). The client address is read only to apply the limits below.
  const app = Fastify({
    logger: false,
    exposeHeadRoutes: false,
    bodyLimit: BODY_LIMIT,
    trustProxy: config.trustProxy,
    routerOptions: { maxParamLength: MAX_PARAM },
  });
  await app.register(websocket, { options: { maxPayload: WS_MAX_PAYLOAD } });
  app.removeContentTypeParser("text/plain"); // JSON only

  app.setNotFoundHandler((_req, reply) => fail(reply, 404));
  // Fastify's own errors (malformed JSON, wrong content type…) in the same LNURL shape. 5xx are logged
  // without the request: no body, no header, no query string ever reaches the log.
  app.setErrorHandler((err: { statusCode?: number; code?: string; name?: string }, req, reply) => {
    const status = err.statusCode && err.statusCode >= 400 && err.statusCode < 500 ? err.statusCode : 500;
    if (status === 500) log({ event: "error", route: req.routeOptions.url, name: err.name, code: err.code });
    return fail(reply, status);
  });

  // While stopping, every answer closes its connection: a keep-alive connection from the reverse proxy
  // would otherwise hold the server open after the last waiting terminal has been answered.
  app.addHook("onSend", async (_req, reply) => {
    if (closing) reply.header("connection", "close");
  });

  app.get("/healthz", async () => ({ ok: true }));
  // powBits appears only when the reserved proof of work is switched on. `listen`: this relay
  // serves /v1/listen, with a heartbeat every heartbeatSeconds. `handOver`: a phone's socket on
  // /wait may hand its session over to the next one (`{"hold":true}`, sessions.ts). `payLink`: a
  // channel may ask for a pay link with each tap (PUT /v1/channel `pay`).
  app.get("/v1/info", async () => ({
    protocol: PROTOCOL,
    version: VERSION,
    listen: { heartbeatSeconds: Math.round(config.listenHeartbeatMs / 1000) },
    handOver: true,
    payLink: true,
    ...(config.powBits > 0 ? { powBits: config.powBits } : {}),
  }));

  // --- channel (owner) ---------------------------------------------------------------------------

  const tooMany = (reply: FastifyReply, retryAfter: number, what: string) => {
    stats.count(`limited.${what}`);
    reply.header("retry-after", String(retryAfter));
    return fail(reply, 429);
  };

  // Per client address, before anything else is read: every /v1/channel* request counts. The route
  // as matched, not only the raw URL: the router decodes the path, and /v1/%63hannel is /v1/channel.
  app.addHook("onRequest", async (req, reply) => {
    if (!req.routeOptions.url?.startsWith("/v1/channel") && !req.url.startsWith("/v1/channel")) return;
    const wait = perAddress.hit(clientUnit(req.ip));
    if (wait) return tooMany(reply, wait, "address");
  });

  // A socket listening with a token no channel names any more (listen changed or removed, channel
  // deleted or purged) is closed (4004): it would otherwise hold its place for nothing.
  const releaseListen = (hash: Buffer | null | undefined) => {
    if (hash && db.listening(hash) === 0 && listeners.drop(hash.toString("hex"), 4004)) stats.count("listen.orphaned");
  };

  // Every /v1/channel route: the bearer secret is the only credential; the relay keeps its SHA-256.
  const owner = (req: FastifyRequest, reply: FastifyReply): Buffer | undefined => {
    const id = channelIdFromAuth(req.headers.authorization);
    if (!id) {
      reply.header("www-authenticate", "Bearer");
      fail(reply, 401);
    }
    return id;
  };

  app.put("/v1/channel", async (req, reply) => {
    const id = owner(req, reply);
    if (!id) return reply;
    const body = (req.body ?? {}) as { pubkey?: unknown; pushToken?: unknown; listen?: unknown; pay?: unknown };
    // The push token never travels in clear: it comes sealed with each fingerprint.
    if (body.pushToken !== undefined) return fail(reply, 400);
    // Whether taps get a pay link; absent leaves it as it was (off at creation).
    if (body.pay !== undefined && typeof body.pay !== "boolean") return fail(reply, 400);
    const pubkey = await decodePubkey(body.pubkey);
    if (!pubkey) return fail(reply, 400);
    // The phone's listening token, as its SHA-256 (the relay never gets the token before /v1/listen);
    // null stops listening for this channel; absent leaves it as it was.
    let listen: Buffer | null | undefined;
    if (body.listen === null) listen = null;
    else if (body.listen !== undefined) {
      listen = fromB64url(body.listen, 32);
      if (!listen) return fail(reply, 400);
    }
    const before = db.listenOf(id);
    const changes = before !== undefined && listen !== undefined && !(before && listen ? before.equals(listen) : before === listen);
    if (before === undefined) {
      // Creation only: replacing a key costs nothing.
      if (!powValid(id, req.headers["x-pow-nonce"], config.powBits)) return fail(reply, 400);
      const wait = creations.hit(clientUnit(req.ip));
      if (wait) return tooMany(reply, wait, "creation");
    } else if (changes) {
      const wait = listenChanges.hit(id);
      if (wait) return tooMany(reply, wait, "listen_change");
    }
    const outcome = db.putChannel(id, pubkey, now(), listen, body.pay);
    if (changes) releaseListen(before);
    stats.count(`channel.${outcome}`);
    return reply.code(outcome === "created" ? 201 : 200).send(db.state(id));
  });

  // {"hashes": [{"h": <16 bytes>, "t"?: <sealed push token>}, …]}, 1 to 1024 entries, or undefined.
  const parseEntries = (body: unknown): Entry[] | undefined => {
    const raw = (body as { hashes?: unknown } | null)?.hashes;
    if (!Array.isArray(raw) || raw.length < 1 || raw.length > MAX_HASHES_PER_CALL) return undefined;
    const entries: Entry[] = [];
    for (const e of raw) {
      if (typeof e !== "object" || e === null || Array.isArray(e)) return undefined;
      const { h, t } = e as { h?: unknown; t?: unknown };
      const hash = fromB64url(h, 16);
      const token = t === undefined ? null : fromB64urlRange(t, SEALED_TOKEN_MIN, SEALED_TOKEN_MAX);
      if (!hash || token === undefined) return undefined;
      entries.push({ h: hash, t: token });
    }
    return entries;
  };

  app.post("/v1/channel/hashes", { bodyLimit: HASHES_BODY_LIMIT }, async (req, reply) => {
    const id = owner(req, reply);
    if (!id) return reply;
    const entries = parseEntries(req.body);
    if (!entries) return fail(reply, 400);
    const r = db.addHashes(id, entries, MAX_PENDING, now());
    if (!r) return fail(reply, 404);
    if (r === "full") return fail(reply, 409);
    return r;
  });

  // The phone's push token changed: new sealed tokens for fingerprints still pending. Adds none.
  app.patch("/v1/channel/hashes", { bodyLimit: HASHES_BODY_LIMIT }, async (req, reply) => {
    const id = owner(req, reply);
    if (!id) return reply;
    const entries = parseEntries(req.body);
    if (!entries) return fail(reply, 400);
    return db.updateTokens(id, entries, now()) ?? fail(reply, 404);
  });

  app.get("/v1/channel", async (req, reply) => {
    const id = owner(req, reply);
    if (!id) return reply;
    return db.state(id) ?? fail(reply, 404);
  });

  app.get("/v1/channel/pending", async (req, reply) => {
    const id = owner(req, reply);
    if (!id) return reply;
    if (!db.state(id)) return fail(reply, 404);
    return { packets: sessions.takeUnclaimed(id.toString("hex")) };
  });

  // Idempotent: deleting a channel that does not exist is not an error.
  app.delete("/v1/channel", async (req, reply) => {
    const id = owner(req, reply);
    if (!id) return reply;
    const before = db.listenOf(id);
    db.deleteChannel(id);
    releaseListen(before);
    sessions.forgetChannel(id.toString("hex"));
    stats.count("channel.deleted");
    return { status: "OK" };
  });

  // Wakes the phone without making the caller wait: the packet, sealed for `pubkey`, is offered in
  // open-app mode first (available even if the notification is lost), sent to the phone's listening
  // socket, then pushed (`push`). Awaited before the process exits.
  const wake = (pubkey: Buffer, plaintext: string, session: string, listen: Buffer | null, push: (packet: Packet) => Promise<unknown>) => {
    const job: Promise<void> = seal(pubkey, plaintext)
      .then(async (packet) => {
        sessions.offer(session, packet);
        // A phone that listens gets it at once, and the push as well (each session is taken once).
        if (listen) stats.count(listeners.deliver(listen.toString("hex"), packet) ? "listen.delivered" : "listen.absent");
        await push(packet);
      })
      .catch(() => stats.count("wake.error"))
      .finally(() => inflight.delete(job));
    inflight.add(job);
  };

  // What the waits for the phone's answer (/cb, /p/<token>/cb) leave room for: overall (a memory
  // guard), per channel (a holder of channels cannot fill every place), per address unit. The
  // counter's suffix of the cap reached, or undefined.
  const busy = (channel: string, unit: string) => {
    if (sessions.terminalsWaiting >= config.maxWaiting) return "busy";
    if (sessions.waitingFor(channel) >= MAX_WAITING_PER_CHANNEL) return "busy_channel";
    if (config.maxWaitingPerAddress > 0 && sessions.waitingFrom(unit) >= config.maxWaitingPerAddress) return "busy_address";
    return undefined;
  };

  // --- terminal (LUD-03). These paths are written in the cards: they never change. -----------------

  app.get("/w", async (req, reply) => {
    // Per client address, before anything else is read: every /w request counts. A terminal calls
    // from its shop, which never taps that fast.
    const wait = perAddressTaps.hit(clientUnit(req.ip));
    if (wait) return tooMany(reply, wait, "tap_address");
    if (closing) return fail(reply, 503);
    const { p, c } = req.query as Record<string, unknown>;
    if (typeof p !== "string" || typeof c !== "string" || !HEX32.test(p) || !HEX16.test(c)) return fail(reply, 400);
    if (sessions.size >= MAX_SESSIONS) {
      stats.count("tap.busy");
      return fail(reply, 503);
    }
    const tap = db.tap(tapHash(c), now(), (channel) => perChannelTaps.hit(channel) === 0);
    stats.count(`tap.${tap.kind}`);
    if (tap.kind === "unknown") return fail(reply, 404);
    // Collision (two cards share the fingerprint): refused, nothing erased, nobody woken up.
    if (tap.kind === "ambiguous") return fail(reply, 409);
    // More taps than a card can make: refused, nothing erased (the cardholder can tap again later).
    if (tap.kind === "limited") return fail(reply, 429);

    const session = randomHex(16);
    const k1 = randomHex(32);
    const wsToken = randomHex(16);
    const channel = tap.channel.toString("hex");
    sessions.create(session, { k1, wsToken, channel });
    const { sealedToken, epoch, listen } = tap;
    // Only this tap's c opens the token; it is used for this push (and sealed into this tap's pay
    // link) and forgotten.
    const pushToken = sealedToken && openToken(c, sealedToken).then((t) => (t && isExpoPushToken(t) ? t : undefined));
    // Never awaited here: the phone is woken up (its listening socket, Expo Push) while the terminal
    // builds its invoice.
    const plaintext = JSON.stringify({ p, c, session, wsToken, relay: config.publicHost });
    wake(tap.pubkey, plaintext, session, listen, async (packet) => {
      if (!pushToken) return stats.count("push.no_token");
      const token = await pushToken;
      if (!token) return stats.count("push.bad_token");
      return expo.notify(tap.channel, epoch, token, packet);
    });
    // A channel that asked for it gets a pay link with each tap: its token holds what waking the
    // phone needs, so that the relay keeps nothing of the tap (crypto.ts sealPayLink).
    const payLink =
      tap.pay &&
      sealPayLink(db.payLinkKey, { channel: tap.channel, expiresAt: Math.floor(now() / 1000) + PAY_LINK_TTL_SECONDS, pushToken: (await pushToken) ?? null });

    return {
      tag: "withdrawRequest",
      callback: `https://${config.publicHost}/cb/${session}`,
      k1,
      minWithdrawable: 1000, // millisatoshis (LUD-03): 1 sat, a protocol bound; the relay decides no amount
      maxWithdrawable: 100_000_000_000, // 1 BTC: the highest limit a cardholder may set
      // LUD-03 asks for it: the description proposed for the invoice of whoever is paid. Empty: the
      // relay writes no text, and the terminal describes its own invoice.
      defaultDescription: "",
      // Extension: /cb also takes `metadata` and `verify`, which the phone uses to check the payee.
      payeeProof: true,
      // LUD-19: a raw LUD-17 link with which the terminal can send money to the card, this tap's own.
      ...(payLink ? { payLink: `lnurlp://${config.publicHost}/p/${payLink}` } : {}),
    };
  });

  app.get("/cb/:session", async (req, reply) => {
    const id = (req.params as { session: string }).session;
    if (!SESSION.test(id)) return fail(reply, 404);
    // Validate before touching any state: a malformed request locks nothing.
    const { k1, pr, metadata, verify } = req.query as Record<string, unknown>;
    if (
      typeof k1 !== "string" ||
      k1.length > 256 ||
      !isInvoice(pr) ||
      !optional(metadata, MAX_METADATA) ||
      !optional(verify, MAX_VERIFY, /^https:\/\//i)
    ) {
      return fail(reply, 400);
    }
    const s = sessions.get(id);
    if (!s || s.kind !== "tap") return fail(reply, 404);
    if (!sameSecret(k1.toLowerCase(), s.k1)) return fail(reply, 400);
    if (s.waiting || s.done) return fail(reply, 409);
    // Refused before anything changes, so the terminal may call again.
    const unit = unitTag(req.ip);
    const full = busy(s.channel, unit);
    if (full) {
      stats.count(`cb.${full}`);
      return fail(reply, 503);
    }
    return send(reply, await sessions.callback(id, { pr, metadata, verify }, unit));
  });

  // --- payer of a pay link (LUD-06, reached from the LUD-19 payLink of a tap) -----------------------

  // The link's channel, while the link has not expired and the channel still takes links; or a 404.
  const linked = (req: FastifyRequest, reply: FastifyReply) => {
    const link = openPayLink(db.payLinkKey, (req.params as { token: string }).token, Math.floor(now() / 1000));
    const channel = link && db.payChannel(link.channel);
    if (link && channel?.pay) return { link, channel };
    stats.count("pay.unknown");
    fail(reply, 404);
    return undefined;
  };

  // Per client address, before anything else is read: both calls of a link count.
  const payAddress = (req: FastifyRequest, reply: FastifyReply) => {
    const wait = perAddressPay.hit(clientUnit(req.ip));
    if (wait) tooMany(reply, wait, "pay_address");
    return wait > 0;
  };

  // The same answer for every link: nobody is woken up.
  app.get("/p/:token", async (req, reply) => {
    if (payAddress(req, reply) || !linked(req, reply)) return reply;
    stats.count("pay.request");
    return {
      tag: "payRequest",
      callback: `https://${config.publicHost}/p/${(req.params as { token: string }).token}/cb`,
      minSendable: 1000, // millisatoshis: 1 sat to 1 BTC, as a tap's bounds
      maxSendable: 100_000_000_000,
      metadata: PAY_LINK_METADATA,
    };
  });

  // The payer's amount wakes the phone, which makes an invoice from the card's wallet and sends it
  // back on its session; the payer gets it, or an error, within payWaitMs.
  app.get("/p/:token/cb", async (req, reply) => {
    if (payAddress(req, reply)) return reply;
    if (closing) return fail(reply, 503);
    const { amount } = req.query as Record<string, unknown>;
    const msat = typeof amount === "string" && /^[1-9][0-9]{3,11}$/.test(amount) ? Number(amount) : 0;
    if (msat < 1000 || msat > 100_000_000_000) return fail(reply, 400);
    const found = linked(req, reply);
    if (!found) return reply;
    const channel = found.link.channel.toString("hex");
    const unit = unitTag(req.ip);
    const full = sessions.size >= MAX_SESSIONS ? "busy" : busy(channel, unit);
    if (full) {
      stats.count(`pay.${full}`);
      return fail(reply, 503);
    }
    const wait = payCallbacks.hit(found.link.channel);
    if (wait) return tooMany(reply, wait, "pay_channel");

    const session = randomHex(16);
    const wsToken = randomHex(16);
    const result = sessions.pay(session, { wsToken, channel }, msat, unit);
    // Sealed for the channel's key as it is now. The push goes to the token in the link, which may be
    // stale (app reinstalled, another phone): its DeviceNotRegistered stops nothing (expo.ts).
    const plaintext = JSON.stringify({ kind: "pay", channel, session, wsToken, relay: config.publicHost });
    const { pushToken } = found.link;
    wake(found.channel.pubkey, plaintext, session, found.channel.listen, async (packet) => {
      if (!pushToken) return stats.count("pay.no_token");
      return expo.notify(null, 0, pushToken, packet);
    });
    return send(reply, await result);
  });

  // --- phone ---------------------------------------------------------------------------------------

  // Refused BEFORE the upgrade (this hook answers in plain HTTP). The terminal knows the session but
  // not wsToken, which only travels inside the sealed packet: it cannot take the phone's place.
  const guardWait = async (req: FastifyRequest, reply: FastifyReply) => {
    const id = (req.params as { session: string }).session;
    const t = (req.query as Record<string, unknown>).t;
    const s = SESSION.test(id) ? sessions.get(id) : undefined;
    if (!s) return fail(reply, 404);
    if (typeof t !== "string" || !HEX32.test(t) || !sameSecret(t.toLowerCase(), s.wsToken)) return fail(reply, 403);
    if (s.ws || s.done) return fail(reply, 409);
    return undefined;
  };

  app.get("/wait/:session", { websocket: true, preValidation: guardWait }, (socket, req) => {
    // Checked again, synchronously: closes the window between two near-simultaneous upgrades.
    if (!sessions.attach((req.params as { session: string }).session, socket)) socket.close(1013);
  });

  // A phone that receives its wake-ups through its own connection (listeners.ts). Refused BEFORE the
  // upgrade, in plain HTTP: per client address (a phone reconnects at each network change; many
  // phones share a mobile network's address), its token, a channel that names it, room left.
  const guardListen = async (req: FastifyRequest, reply: FastifyReply) => {
    const wait = perAddressListens.hit(clientUnit(req.ip));
    if (wait) return tooMany(reply, wait, "listen_address");
    if (closing) return fail(reply, 503);
    const listen = listenIdFromAuth(req.headers.authorization);
    if (!listen) {
      reply.header("www-authenticate", "Bearer");
      return fail(reply, 401);
    }
    // No channel names it (never set, removed, channels deleted): the phone's app sets it again.
    if (db.listening(listen) === 0) {
      stats.count("listen.unknown");
      return fail(reply, 404);
    }
    // Room left, overall and for its address (phones of a mobile network share one).
    const room = listeners.admits(listen.toString("hex"), unitTag(req.ip), config.maxListeners, config.maxListenersPerAddress);
    if (room !== "ok") {
      stats.count(room === "busy" ? "listen.busy" : "listen.busy_address");
      reply.header("retry-after", "60");
      return fail(reply, 503);
    }
    return undefined;
  };

  app.get("/v1/listen", { websocket: true, preValidation: guardListen }, (socket, req) => {
    // Checked again, synchronously: the upgrade may have let a PUT or other upgrades pass meanwhile.
    const listen = listenIdFromAuth(req.headers.authorization)!;
    const unit = unitTag(req.ip);
    if (db.listening(listen) === 0) return socket.close(4004);
    if (listeners.admits(listen.toString("hex"), unit, config.maxListeners, config.maxListenersPerAddress) !== "ok") return socket.close(1013);
    listeners.attach(listen.toString("hex"), socket, unit);
  });

  const purge = () => {
    try {
      const n = db.purgeInactive(now(), INACTIVE_DAYS);
      if (n) stats.count("channel.purged", n);
      if (n) for (const key of listeners.keys()) releaseListen(Buffer.from(key, "hex"));
    } catch {
      stats.count("purge.error");
    }
  };
  purge();
  const purgeTimer = setInterval(purge, deps.purgeIntervalMs ?? 24 * 3_600_000);
  purgeTimer.unref();

  return {
    app,
    purge,
    db,
    sessions,
    listeners,
    expo,
    stats,
    /**
     * Graceful stop: waiting terminals get "relay restarting", listening phones are told to come
     * back later, wake-ups in flight finish, then the DB closes.
     */
    async close() {
      closing = true;
      clearInterval(purgeTimer);
      sessions.dropAll();
      listeners.closeAll();
      await app.close();
      await Promise.allSettled([...inflight]);
      await expo.stop();
      stats.stop();
      db.close();
    },
  };
}
