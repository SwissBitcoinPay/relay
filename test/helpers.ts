// Test helpers: a relay on a random local port, and a fake phone that does what the app does
// (channel secret, P-256 key, fingerprints, packet decryption, WebSocket). No network beyond 127.0.0.1.
import assert from "node:assert/strict";
import { createHash, randomBytes, randomUUID, type webcrypto } from "node:crypto";
import { createServer, request } from "node:http";
import { buildApp, type Relay } from "../src/app.ts";
import type { Config } from "../src/config.ts";
import type { Packet } from "../src/crypto.ts";

export const HOST = "relay.test";

export type Started = Relay & { base: string; fake: FakeExpo; stop: () => Promise<void> };

/** A relay on a random local port. Its Expo client talks to a fake Expo: no test ever reaches exp.host. */
export async function start(over: Partial<Config> = {}, deps: Parameters<typeof buildApp>[1] = {}): Promise<Started> {
  const fake = await fakeExpo();
  const relay = await buildApp(
    // Address limits off unless a test sets them; the per-channel tap limit is always on.
    {
      publicHost: HOST,
      port: 0,
      dbPath: ":memory:",
      trustProxy: false,
      rateChannelPerMinute: 0,
      rateCreatePerHour: 0,
      rateTapPerMinute: 0,
      ratePayPerMinute: 0,
      powBits: 0,
      waitMs: 1000,
      payWaitMs: 1000,
      sessionTtlMs: 2000,
      maxWaiting: 2_000,
      maxWaitingPerAddress: 0,
      maxListeners: 5_000,
      maxListenersPerAddress: 0,
      rateListenPerMinute: 0,
      listenHeartbeatMs: 240_000,
      ...over,
    },
    { ...deps, expo: { baseUrl: fake.url, retryDelaysMs: [20, 40], ...deps.expo } },
  );
  await relay.app.listen({ port: 0, host: "127.0.0.1" });
  const { port } = relay.app.server.address() as { port: number };
  const stop = async () => {
    await relay.close();
    await fake.close();
  };
  return { ...relay, base: `http://127.0.0.1:${port}`, fake, stop };
}

type Reply = { status: number; body: unknown; delayMs?: number } | "drop";
type Recorded = { path: string; headers: Record<string, string | string[] | undefined>; raw: string; body: any };

/**
 * The Expo Push API as documented: POST /send answers one ticket per message, POST /getReceipts a map
 * of receipts. Answers can be scripted; every request is recorded.
 */
export async function fakeExpo() {
  const requests: Recorded[] = [];
  const state = {
    onSend: (_messages: any[]): Reply => ({ status: 200, body: { data: [{ status: "ok", id: randomUUID() }] } }),
    onReceipts: (ids: string[]): Reply => ({ status: 200, body: { data: Object.fromEntries(ids.map((id) => [id, { status: "ok" }])) } }),
  };
  const waiters: (() => void)[] = [];
  const server = createServer((req, res) => {
    let raw = "";
    req.on("data", (d) => (raw += d));
    req.on("end", async () => {
      let body: any = null;
      try {
        body = JSON.parse(raw);
      } catch {}
      requests.push({ path: req.url ?? "", headers: req.headers, raw, body });
      waiters.splice(0).forEach((w) => w());
      const reply = req.url === "/send" ? state.onSend(body) : req.url === "/getReceipts" ? state.onReceipts(body?.ids ?? []) : { status: 404, body: {} };
      if (reply === "drop") return req.socket.destroy();
      if (reply.delayMs) await sleep(reply.delayMs);
      res.writeHead(reply.status, { "content-type": "application/json" }).end(JSON.stringify(reply.body));
    });
  });
  await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
  const { port } = server.address() as { port: number };
  return {
    url: `http://127.0.0.1:${port}`,
    requests,
    state,
    sends: () => requests.filter((r) => r.path === "/send"),
    /** Resolves once `n` requests to `path` have been received (or rejects after 3 s). */
    async waitFor(path: string, n = 1) {
      const deadline = Date.now() + 3000;
      while (requests.filter((r) => r.path === path).length < n) {
        if (Date.now() > deadline) throw new Error(`fake Expo: ${n} × ${path} not received`);
        await Promise.race([new Promise<void>((r) => waiters.push(r)), sleep(50)]);
      }
      return requests.filter((r) => r.path === path);
    },
    close: () => new Promise<void>((r) => server.close(() => r())),
  };
}

export type FakeExpo = Awaited<ReturnType<typeof fakeExpo>>;

export const b64url = (b: Uint8Array) => Buffer.from(b).toString("base64url");
export const hex = (n: number) => randomBytes(n).toString("hex");
/** Tap fingerprint, computed independently of the relay's code: SHA-256(8 raw bytes of c)[0..16). */
export const fingerprint = (c: Uint8Array) => b64url(createHash("sha256").update(c).digest().subarray(0, 16));

export type Json = { status: number; body: any; headers: Headers };

export async function call(base: string, method: string, path: string, opts: { secret?: string; body?: unknown; raw?: string; headers?: Record<string, string> } = {}): Promise<Json> {
  const headers: Record<string, string> = { ...opts.headers };
  if (opts.secret) headers.authorization = `Bearer ${opts.secret}`;
  if (opts.body !== undefined || opts.raw !== undefined) headers["content-type"] ??= "application/json";
  const r = await fetch(base + path, { method, headers, body: opts.raw ?? (opts.body === undefined ? undefined : JSON.stringify(opts.body)) });
  const text = await r.text();
  let body: unknown = text;
  try {
    body = JSON.parse(text);
  } catch {}
  return { status: r.status, body, headers: r.headers };
}

export type Phone = Awaited<ReturnType<typeof makePhone>>;

/** A phone with its channel secret, key pair, Expo token and n upcoming values of c. */
export async function makePhone(n = 8) {
  const { publicKey, privateKey } = await crypto.subtle.generateKey({ name: "ECDH", namedCurve: "P-256" }, true, ["deriveBits"]);
  const cs = Array.from({ length: n }, () => randomBytes(8));
  return {
    secret: hex(32),
    pubkey: b64url(new Uint8Array(await crypto.subtle.exportKey("raw", publicKey))),
    privateKey,
    pushToken: `ExponentPushToken[${randomBytes(16).toString("base64url")}]`,
    cs,
    hashes: cs.map(fingerprint),
  };
}

/**
 * Seals the push token for one tap, as the app does: HKDF-SHA256(ikm = the 8 raw bytes of c, empty
 * salt, info = "card-relay v2 push token") → AES-256-GCM key; t = base64url(IV ‖ ciphertext ‖ tag).
 * Written independently of the relay's code (it only opens tokens).
 */
export async function sealToken(c: Uint8Array, token: string, iv: Uint8Array = randomBytes(12)): Promise<string> {
  const ikm = await crypto.subtle.importKey("raw", c, "HKDF", false, ["deriveKey"]);
  const key = await crypto.subtle.deriveKey(
    { name: "HKDF", hash: "SHA-256", salt: new Uint8Array(0), info: new TextEncoder().encode("card-relay v2 push token") },
    ikm,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt"],
  );
  const ct = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv }, key, new TextEncoder().encode(token)));
  return b64url(Buffer.concat([iv, ct]));
}

/** Upload entries {h, t} for the phone's values of c (all, or a slice), with its push token sealed in each. */
export async function entries(phone: Phone, cs: Uint8Array[] = phone.cs, token: string | null = phone.pushToken) {
  return Promise.all(cs.map(async (c) => (token ? { h: fingerprint(c), t: await sealToken(c, token) } : { h: fingerprint(c) })));
}

/** Entries without push token, for fingerprints only. */
export const bare = (hashes: string[]) => hashes.map((h) => ({ h }));

/** PUT the channel and upload all its fingerprints, each with the sealed push token. */
export async function enroll(base: string, phone: Phone) {
  const put = await call(base, "PUT", "/v1/channel", { secret: phone.secret, body: { pubkey: phone.pubkey } });
  if (put.status !== 201) throw new Error(`PUT ${put.status} ${JSON.stringify(put.body)}`);
  const all = await entries(phone);
  for (let i = 0; i < all.length; i += 1024) {
    const r = await call(base, "POST", "/v1/channel/hashes", { secret: phone.secret, body: { hashes: all.slice(i, i + 1024) } });
    if (r.status !== 200) throw new Error(`POST hashes ${r.status} ${JSON.stringify(r.body)}`);
  }
}

/** The terminal's first call, with p random and c in upper case as card readers often send it. */
export const tap = (base: string, c: Uint8Array, p = hex(16).toUpperCase()) => call(base, "GET", `/w?p=${p}&c=${Buffer.from(c).toString("hex").toUpperCase()}`);

export const sessionOf = (callback: string) => callback.split("/cb/")[1]!;

/** Decrypts a wake-up packet as the app does: ECDH(phone key, epk) → HKDF("card-relay v2") → AES-256-GCM. */
export async function open<T = { p: string; c: string; session: string; wsToken: string; relay: string }>(privateKey: webcrypto.CryptoKey, packet: Packet) {
  const epk = Buffer.from(packet.epk, "base64url");
  const pub = await crypto.subtle.importKey("raw", epk, { name: "ECDH", namedCurve: "P-256" }, false, []);
  const shared = await crypto.subtle.deriveBits({ name: "ECDH", public: pub }, privateKey, 256);
  const hk = await crypto.subtle.importKey("raw", shared, "HKDF", false, ["deriveKey"]);
  const key = await crypto.subtle.deriveKey(
    { name: "HKDF", hash: "SHA-256", salt: epk, info: new TextEncoder().encode("card-relay v2") },
    hk,
    { name: "AES-GCM", length: 256 },
    false,
    ["decrypt"],
  );
  const pt = await crypto.subtle.decrypt({ name: "AES-GCM", iv: Buffer.from(packet.iv, "base64url") }, key, Buffer.from(packet.ct, "base64url"));
  return JSON.parse(new TextDecoder().decode(pt)) as T;
}

/** Polls the owner's unclaimed packets until one arrives (the relay seals them right after /w). */
export async function fetchPacket(base: string, phone: Phone): Promise<Packet> {
  for (let i = 0; i < 50; i++) {
    const r = await call(base, "GET", "/v1/channel/pending", { secret: phone.secret });
    if (r.body?.packets?.length) return r.body.packets[0];
    await new Promise((res) => setTimeout(res, 10));
  }
  throw new Error("no packet");
}

/** The phone's WebSocket with an inbox. Rejects if the relay refuses the upgrade. */
export function connect(base: string, session: string, token: string) {
  return new Promise<{ ws: WebSocket; next: () => Promise<any>; closed: Promise<{ code: number; reason: string }> }>((resolve, reject) => {
    const ws = new WebSocket(`${base.replace(/^http/, "ws")}/wait/${session}?t=${token}`);
    const inbox: unknown[] = [];
    const waiters: ((m: unknown) => void)[] = [];
    let onClose!: (v: { code: number; reason: string }) => void;
    const closed = new Promise<{ code: number; reason: string }>((r) => (onClose = r));
    ws.addEventListener("message", (e) => {
      const m = JSON.parse(String(e.data));
      const w = waiters.shift();
      if (w) w(m);
      else inbox.push(m);
    });
    ws.addEventListener("open", () => resolve({ ws, next: () => (inbox.length ? Promise.resolve(inbox.shift()) : new Promise((r) => waiters.push(r))), closed }));
    ws.addEventListener("error", () => reject(new Error("ws refused")));
    ws.addEventListener("close", (e) => onClose({ code: e.code, reason: e.reason }));
  });
}

/**
 * The invoice the relay sends the phone, its `waitMs` set apart and checked: what is left of the
 * terminal's wait when it was sent, in whole milliseconds, above 0 and at most the relay's whole wait.
 */
export function invoiceOf(message: Record<string, unknown>, waitMs = 1000): Record<string, unknown> {
  const { waitMs: left, ...invoice } = message;
  assert.ok(typeof left === "number" && Number.isSafeInteger(left) && left > 0 && left <= waitMs, `waitMs ${String(left)}`);
  return invoice;
}

/** A raw upgrade request: the HTTP status the relay answers before (or instead of) switching protocols. */
export function upgradeStatus(base: string, path: string): Promise<{ status: number; body: string }> {
  return new Promise((resolve, reject) => {
    const req = request(base + path, {
      agent: false, // a fresh connection, as WebSocket clients do: the relay closes it after refusing
      headers: { connection: "Upgrade", upgrade: "websocket", "sec-websocket-version": "13", "sec-websocket-key": randomBytes(16).toString("base64") },
    });
    req.on("upgrade", (_res, socket) => {
      socket.destroy();
      resolve({ status: 101, body: "" });
    });
    req.on("response", (res) => {
      let body = "";
      res.on("data", (d) => (body += d));
      res.on("end", () => resolve({ status: res.statusCode ?? 0, body }));
    });
    req.on("error", reject);
    req.end();
  });
}

export const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));
