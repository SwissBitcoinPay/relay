#!/usr/bin/env node
// Smoke test against a running relay (a real deployment, or `npm start` locally). It plays both the
// phone (channel secret, P-256 key, fingerprints, packet decryption, WebSocket) and the terminal
// (/w, then /cb). The wake-up packet is read in open-app mode (GET /v1/channel/pending), so no
// notification is needed: the channels carry a made-up Expo token, which Expo reports as
// DeviceNotRegistered. Every channel the script creates is deleted at the end.
//
//   node scripts/smoke.mjs https://relay.example.com           # about 30 checks, a few seconds
//   node scripts/smoke.mjs https://relay.example.com --slow    # + the 65 s and 60 s timers
//   node scripts/smoke.mjs http://127.0.0.1:8080 --host relay.example.com
//       --host: the PUBLIC_HOST the relay was started with, when it differs from the URL's host
//   node scripts/smoke.mjs https://relay.example.com --expo-token 'ExponentPushToken[…]'
//       + one tap notified to a real phone running the app: a notification must appear within
//       seconds (the app cannot decrypt it: the key is the script's)
//
// Node 24 or later. For a local Caddy with its internal CA: NODE_EXTRA_CA_CERTS=<root.crt>.
import { createHash, randomBytes } from "node:crypto";
import { request as httpRequest } from "node:http";
import { request as httpsRequest } from "node:https";
import { setTimeout as sleep } from "node:timers/promises";

const args = process.argv.slice(2);
const opt = (name) => {
  const i = args.indexOf(name);
  return i >= 0 ? args[i + 1] : undefined;
};
const BASE = args.find((a) => /^https?:\/\//.test(a))?.replace(/\/+$/, "");
const SLOW = args.includes("--slow");
const EXPO_TOKEN = opt("--expo-token");
if (!BASE) {
  console.error("usage: node scripts/smoke.mjs <base URL> [--host <PUBLIC_HOST>] [--slow] [--expo-token <token>]");
  process.exit(2);
}
const HOST = opt("--host") ?? new URL(BASE).host;

let failures = 0;
const check = (label, ok, detail = "") => {
  console.log(`${ok ? "ok  " : "FAIL"} ${label}${detail ? " — " + detail : ""}`);
  if (!ok) failures++;
};
const hex = (n) => randomBytes(n).toString("hex");
const b64url = (b) => Buffer.from(b).toString("base64url");
const fingerprint = (c) => b64url(createHash("sha256").update(c).digest().subarray(0, 16));

async function call(method, path, { secret, body, headers: extra } = {}) {
  const headers = { ...extra };
  if (secret) headers.authorization = `Bearer ${secret}`;
  if (body !== undefined) headers["content-type"] = "application/json";
  const t = performance.now();
  const r = await fetch(BASE + path, { method, headers, body: body === undefined ? undefined : JSON.stringify(body) });
  const text = await r.text();
  let json = null;
  try {
    json = JSON.parse(text);
  } catch {}
  return { status: r.status, body: json, ms: Math.round(performance.now() - t) };
}
const show = (r) => `${r.status} ${JSON.stringify(r.body)}`;

// --- the phone ---------------------------------------------------------------------------------

const created = [];
async function makePhone(n) {
  const { publicKey, privateKey } = await crypto.subtle.generateKey({ name: "ECDH", namedCurve: "P-256" }, true, ["deriveBits"]);
  const cs = Array.from({ length: n }, () => randomBytes(8));
  const phone = {
    secret: hex(32),
    pubkey: b64url(new Uint8Array(await crypto.subtle.exportKey("raw", publicKey))),
    privateKey,
    pushToken: `ExponentPushToken[smoke${hex(8)}]`,
    cs,
    hashes: cs.map(fingerprint),
  };
  created.push(phone);
  return phone;
}

// When the relay asks for the reserved proof of work (/v1/info powBits), solve it as the app would:
// a 16-byte nonce with SHA-256("card-relay pow v2" ‖ SHA-256(secret) ‖ nonce) starting with powBits zero bits.
let POW_BITS = 0;
function solvePow(secret) {
  const id = createHash("sha256").update(Buffer.from(secret, "hex")).digest();
  for (;;) {
    const nonce = randomBytes(16);
    const h = createHash("sha256").update("card-relay pow v2").update(id).update(nonce).digest();
    if (h.readUInt32BE(0) >>> (32 - POW_BITS) === 0) return nonce.toString("hex");
  }
}

// The push token sealed for one tap, as the app does: HKDF-SHA256(ikm = the 8 raw bytes of c, empty
// salt, info "card-relay v2 push token") → AES-256-GCM; t = base64url(IV ‖ ciphertext ‖ tag).
async function sealToken(c, token) {
  const ikm = await crypto.subtle.importKey("raw", c, "HKDF", false, ["deriveKey"]);
  const key = await crypto.subtle.deriveKey(
    { name: "HKDF", hash: "SHA-256", salt: new Uint8Array(0), info: new TextEncoder().encode("card-relay v2 push token") },
    ikm, { name: "AES-GCM", length: 256 }, false, ["encrypt"],
  );
  const iv = randomBytes(12);
  return b64url(Buffer.concat([iv, new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv }, key, new TextEncoder().encode(token)))]));
}

async function enroll(phone) {
  const headers = POW_BITS ? { "x-pow-nonce": solvePow(phone.secret) } : {};
  const put = await call("PUT", "/v1/channel", { secret: phone.secret, headers, body: { pubkey: phone.pubkey } });
  const entries = await Promise.all(phone.cs.map(async (c, i) => ({ h: phone.hashes[i], t: await sealToken(c, phone.pushToken) })));
  let last = put;
  for (let i = 0; i < entries.length; i += 1024) {
    last = await call("POST", "/v1/channel/hashes", { secret: phone.secret, body: { hashes: entries.slice(i, i + 1024) } });
  }
  return { put, last };
}

async function openPacket(privateKey, packet) {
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
  return JSON.parse(new TextDecoder().decode(pt));
}

// Open-app mode: the owner's unclaimed packets. Earlier taps may have left theirs: keep the one that
// `match`es, e.g. whose session is in the callback the terminal received (the relay seals packets
// right after answering /w).
async function pendingPacket(phone, match) {
  for (let i = 0; i < 40; i++) {
    const r = await call("GET", "/v1/channel/pending", { secret: phone.secret });
    for (const packet of r.body?.packets ?? []) {
      const clear = await openPacket(phone.privateKey, packet);
      if (match(clear)) return clear;
    }
    await sleep(50);
  }
  return null;
}

function connect(session, token) {
  return new Promise((resolve, reject) => {
    const ws = new WebSocket(`${BASE.replace(/^http/, "ws")}/wait/${session}?t=${token}`);
    const inbox = [];
    const waiters = [];
    let onClose;
    const closed = new Promise((r) => (onClose = r));
    ws.addEventListener("message", (e) => {
      const m = JSON.parse(e.data);
      waiters.length ? waiters.shift()(m) : inbox.push(m);
    });
    ws.addEventListener("open", () => resolve({ ws, closed, next: () => (inbox.length ? Promise.resolve(inbox.shift()) : new Promise((r) => waiters.push(r))) }));
    ws.addEventListener("error", () => reject(new Error("refused")));
    ws.addEventListener("close", (e) => onClose({ code: e.code, reason: e.reason }));
  });
}

// The HTTP status of a refused WebSocket upgrade (WebSocket clients do not expose it).
function upgradeStatus(path) {
  const url = new URL(BASE + path);
  const req = (url.protocol === "https:" ? httpsRequest : httpRequest)(url, {
    agent: false,
    headers: { connection: "Upgrade", upgrade: "websocket", "sec-websocket-version": "13", "sec-websocket-key": randomBytes(16).toString("base64") },
  });
  return new Promise((resolve) => {
    req.on("upgrade", (_res, socket) => {
      socket.destroy();
      resolve(101);
    });
    req.on("response", (res) => {
      res.resume();
      resolve(res.statusCode);
    });
    req.on("error", (e) => resolve(String(e)));
    req.end();
  });
}

// --- the terminal ------------------------------------------------------------------------------

const tap = (c, p = hex(16).toUpperCase()) => call("GET", `/w?p=${p}&c=${Buffer.from(c).toString("hex").toUpperCase()}`);

/** A tap, the packet read in open-app mode, and the means to finish the payment. */
async function payment(phone, i) {
  const w = await tap(phone.cs[i]);
  const session = w.body?.callback?.split("/cb/")[1];
  const clear = (session && (await pendingPacket(phone, (x) => x.session === session))) || {};
  const cb = (pr = "lnbc1smoke", k1 = w.body?.k1, extra = "") => call("GET", `/cb/${clear.session}?k1=${k1}&pr=${pr}${extra}`);
  return { w, clear, cb, wait: () => connect(clear.session, clear.wsToken) };
}

// --- checks --------------------------------------------------------------------------------------

async function basics() {
  console.log(`\n== ${BASE} (PUBLIC_HOST ${HOST}) ==`);
  check("GET /healthz → 200", (await call("GET", "/healthz")).status === 200);
  const info = await call("GET", "/v1/info");
  check("GET /v1/info → protocol 2", info.status === 200 && info.body?.protocol === 2, show(info));
  POW_BITS = info.body?.powBits ?? 0;
  if (POW_BITS) console.log(`     (channel creation asks for a ${POW_BITS}-bit proof of work)`);
}

async function channels() {
  console.log("\n-- channel --");
  const phone = await makePhone(1500);
  let r = await call("GET", "/v1/channel");
  check("no secret → 401", r.status === 401 && r.body?.status === "ERROR", show(r));
  r = await call("PUT", "/v1/channel", { secret: phone.secret, body: { pubkey: "AAAA" } });
  check("bad pubkey → 400", r.status === 400, show(r));
  const { put, last } = await enroll(phone);
  check("PUT → 201 on creation", put.status === 201, show(put));
  check("1500 fingerprints in two calls → pending 1500", last.status === 200 && last.body?.pending === 1500 && last.body?.nextIdx === 1500, show(last));
  r = await call("PUT", "/v1/channel", { secret: phone.secret, body: { pubkey: phone.pubkey, pushToken: phone.pushToken } });
  check("push token in clear → 400", r.status === 400, show(r));
  r = await call("PUT", "/v1/channel", { secret: phone.secret, body: { pubkey: phone.pubkey } });
  check("PUT again → 200, fingerprints kept", r.status === 200 && r.body?.pending === 1500, show(r));
  const rotated = await Promise.all(phone.cs.slice(0, 10).map(async (c, i) => ({ h: phone.hashes[i], t: await sealToken(c, phone.pushToken) })));
  r = await call("PATCH", "/v1/channel/hashes", { secret: phone.secret, body: { hashes: rotated } });
  check("PATCH → new sealed tokens for 10 pending fingerprints", r.status === 200 && r.body?.updated === 10 && r.body?.pending === 1500, show(r));
  r = await call("POST", "/v1/channel/hashes", { secret: phone.secret, body: { hashes: Array.from({ length: 549 }, () => ({ h: fingerprint(randomBytes(8)) })) } });
  check("over 2048 pending → 409", r.status === 409, show(r));
  return phone;
}

async function taps(phone) {
  console.log("\n-- taps --");
  let r = await call("GET", `/w?p=xyz&c=1`);
  check("malformed /w → 400", r.status === 400 && r.body?.status === "ERROR", show(r));
  r = await tap(randomBytes(8));
  check("unknown card → 404, no text", r.status === 404 && r.body?.status === "ERROR" && r.body?.reason === "", show(r));
  r = await tap(phone.cs[5]);
  const cbUrl = r.body?.callback ? new URL(r.body.callback) : null;
  check(
    "tap → withdrawRequest (LUD-03)",
    r.status === 200 && r.body?.tag === "withdrawRequest" && /^[0-9a-f]{64}$/.test(r.body?.k1 ?? "") && r.body?.minWithdrawable === 1000 && r.body?.maxWithdrawable === 100000000000 && r.body?.payeeProof === true,
    `${r.ms} ms`,
  );
  check("callback = https://<PUBLIC_HOST>/cb/<session>", cbUrl?.protocol === "https:" && cbUrl?.host === HOST && /^\/cb\/[0-9a-f]{32}$/.test(cbUrl?.pathname ?? ""), r.body?.callback);
  r = await tap(phone.cs[5]);
  check("same tap replayed → 404", r.status === 404, show(r));
  r = await tap(phone.cs[2]);
  check("earlier tap → 404", r.status === 404, show(r));
  const race = await Promise.all([tap(phone.cs[8]), tap(phone.cs[8])]);
  check("two simultaneous identical taps → one withdrawRequest", race.filter((x) => x.status === 200).length === 1, race.map((x) => x.status).join(","));
  const other = await makePhone(2);
  other.cs[0] = phone.cs[20];
  other.hashes[0] = phone.hashes[20];
  await enroll(other);
  r = await tap(phone.cs[20]);
  check("fingerprint shared by two channels → 409, no text", r.status === 409 && r.body?.reason === "", show(r));
  r = await tap(phone.cs[19]);
  check("… nothing was erased: the tap just before → 200", r.status === 200, show(r));
}

async function limits() {
  console.log("\n-- limits --");
  const phone = await makePhone(12);
  await enroll(phone);
  let r;
  for (let i = 0; i < 11; i++) r = await tap(phone.cs[i]);
  check("11th tap of a channel within a minute → 429, no text", r.status === 429 && r.body?.reason === "", show(r));
  r = await call("GET", "/v1/channel", { secret: phone.secret });
  check("… and its fingerprint was not erased", r.body?.pending === 2, show(r));
  r = await call("POST", "/v1/channel/hashes", { secret: phone.secret, body: { hashes: [{ h: fingerprint(randomBytes(8)) }], pad: "x".repeat(600_000) } });
  check("body above 512 KiB → 413", r.status === 413, show(r));
}

async function payments() {
  console.log("\n-- payments (open-app mode) --");
  const phone = await makePhone(40);
  await enroll(phone);
  let pay = await payment(phone, 30);
  check("packet read from /v1/channel/pending and decrypted: {p,c,session,wsToken,relay}", pay.clear.relay === HOST && pay.clear.c === Buffer.from(phone.cs[30]).toString("hex").toUpperCase() && /^[0-9a-f]{32}$/.test(pay.clear.wsToken ?? ""), JSON.stringify(pay.clear).slice(0, 80));
  const again = await call("GET", "/v1/channel/pending", { secret: phone.secret });
  check("… and not twice", again.body?.packets?.length === 0, show(again));
  check("/wait without wsToken → refused before upgrade (403)", (await upgradeStatus(`/wait/${pay.clear.session}`)) === 403);
  check("/wait with another wsToken → 403", (await upgradeStatus(`/wait/${pay.clear.session}?t=${hex(16)}`)) === 403);
  let p = await pay.wait();
  check("second phone on the session → 409", (await upgradeStatus(`/wait/${pay.clear.session}?t=${pay.clear.wsToken}`)) === 409);
  let r = await pay.cb("lnbc1x", hex(32));
  check("/cb with another k1 → 400", r.status === 400, show(r));
  let pending = pay.cb();
  let m = await p.next();
  check("phone receives {pr,k1}", m.pr === "lnbc1smoke" && m.k1 === pay.w.body.k1, JSON.stringify(m));
  check("phone is told the terminal's wait (waitMs, at most 65 s)", Number.isSafeInteger(m.waitMs) && m.waitMs > 60_000 && m.waitMs <= 65_000, String(m.waitMs));
  r = await pay.cb();
  check("second /cb while the first waits → 409", r.status === 409, show(r));
  p.ws.send(JSON.stringify({ ok: true }));
  r = await pending;
  check('terminal → {"status":"OK"}', r.status === 200 && r.body?.status === "OK", `${r.ms} ms`);

  pay = await payment(phone, 31);
  p = await pay.wait();
  pending = pay.cb();
  await p.next();
  p.ws.send(JSON.stringify({ ok: false, reason: "Insufficient card balance." }));
  r = await pending;
  check("phone declines → its reason as it wrote it", r.status === 200 && r.body?.status === "ERROR" && r.body?.reason === "Insufficient card balance.", show(r));

  pay = await payment(phone, 32);
  p = await pay.wait();
  pending = pay.cb();
  await p.next();
  p.ws.close();
  r = await pending;
  check("phone disconnects → error, no text", r.status === 200 && r.body?.status === "ERROR" && r.body?.reason === "", show(r));

  pay = await payment(phone, 33);
  pending = pay.cb();
  await sleep(1000);
  p = await pay.wait();
  m = await p.next();
  p.ws.send(JSON.stringify({ ok: true }));
  r = await pending;
  check("terminal before phone → invoice delivered on connect, OK", m.pr === "lnbc1smoke" && r.body?.status === "OK", `${r.ms} ms`);
  check("a phone that connects late is told what is left of the wait", Number.isSafeInteger(m.waitMs) && m.waitMs > 0 && m.waitMs <= 64_000, String(m.waitMs));

  pay = await payment(phone, 34);
  const metadata = JSON.stringify([["text/plain", "Fine Bakery & Café 🥐"], ["text/identifier", "sbp0123456789@breez.tips"]]);
  const verify = `https://breez.tips/lnurlp/verify/${hex(32)}`;
  const proof = `&metadata=${encodeURIComponent(metadata)}&verify=${encodeURIComponent(verify)}`;
  r = await pay.cb("lnbc1smoke", undefined, "&verify=http://breez.tips/x");
  check("payee proof with a verify URL not in https → 400", r.status === 400, show(r));
  p = await pay.wait();
  pending = pay.cb("lnbc1smoke", undefined, proof);
  m = await p.next();
  p.ws.send(JSON.stringify({ ok: true }));
  r = await pending;
  check("payee proof (metadata, verify) reaches the phone as sent", m.metadata === metadata && m.verify === verify && r.body?.status === "OK", JSON.stringify(m).slice(0, 80));

  if (!SLOW) return;
  console.log("\n-- timers (--slow) --");
  pay = await payment(phone, 36);
  r = await pay.cb();
  check("no phone → error, no text, after ~65 s", r.body?.status === "ERROR" && r.body?.reason === "" && r.ms >= 64_000 && r.ms < 70_000, `${r.ms} ms`);

  pay = await payment(phone, 37);
  const t0 = performance.now();
  p = await pay.wait();
  const closed = await p.closed;
  const ms = Math.round(performance.now() - t0);
  check("phone alone → closed when the session expires (~60 s)", closed.code === 1000 && ms > 55_000 && ms < 65_000, `${ms} ms`);
}

// A phone that listens (/v1/listen): the tap's packet on its socket, and how long it took.
async function listening() {
  console.log("\n-- listening phone (/v1/listen) --");
  const info = await call("GET", "/v1/info");
  const beat = info.body?.listen?.heartbeatSeconds;
  check("/v1/info announces listen", Number.isInteger(beat) && beat >= 30, show(info));
  const phone = await makePhone(2);
  await enroll(phone);
  const token = hex(32);
  const hash = b64url(createHash("sha256").update(Buffer.from(token, "hex")).digest());
  const put = await call("PUT", "/v1/channel", { secret: phone.secret, body: { pubkey: phone.pubkey, listen: hash } });
  check("PUT with the listening token's hash → 200", put.status === 200, show(put));
  const unknown = await new Promise((resolve) => {
    const ws = new WebSocket(`${BASE.replace(/^http/, "ws")}/v1/listen`, { headers: { authorization: `Bearer ${hex(32)}` } });
    ws.addEventListener("open", () => (ws.close(), resolve("opened")));
    ws.addEventListener("error", () => resolve("refused"));
  });
  check("a token no channel names → refused", unknown === "refused", unknown);
  const ws = new WebSocket(`${BASE.replace(/^http/, "ws")}/v1/listen`, { headers: { authorization: `Bearer ${token}` } });
  const inbox = [];
  const waiters = [];
  ws.addEventListener("message", (e) => {
    const m = JSON.parse(e.data);
    waiters.length ? waiters.shift()(m) : inbox.push(m);
  });
  const next = () => Promise.race([inbox.length ? Promise.resolve(inbox.shift()) : new Promise((r) => waiters.push(r)), sleep(5000).then(() => null)]);
  const opened = await new Promise((resolve) => {
    ws.addEventListener("open", () => resolve(true));
    ws.addEventListener("error", () => resolve(false));
  });
  check("listening socket opened", opened);
  const hello = await next();
  check("hello with the heartbeat", hello?.type === "hello" && hello?.heartbeatSeconds === beat, JSON.stringify(hello));
  const t0 = performance.now();
  const w = await tap(phone.cs[0]);
  const wake = await next();
  const ms = Math.round(performance.now() - t0);
  const clear = wake?.cr ? await openPacket(phone.privateKey, wake.cr) : {};
  check("tap → wake packet on the socket, for that session", wake?.type === "wake" && clear.session === w.body?.callback?.split("/cb/")[1], `${ms} ms after /w was sent`);
  ws.close();
}

// Pay links (LUD-19 payLink in a tap's answer): the payer's two calls, the phone woken up in open-app
// mode, its invoice or its refusal back to the payer.
async function payLinks() {
  console.log("\n-- pay links --");
  const info = await call("GET", "/v1/info");
  check("/v1/info announces payLink", info.body?.payLink === true, show(info));
  const phone = await makePhone(4);
  await enroll(phone);
  let r = await tap(phone.cs[0]);
  check("a channel without pay → no payLink", r.status === 200 && r.body?.payLink === undefined, show(r));
  r = await call("PUT", "/v1/channel", { secret: phone.secret, body: { pubkey: phone.pubkey, pay: true } });
  check("PUT with pay: true → 200", r.status === 200, show(r));
  const links = [(await tap(phone.cs[1])).body?.payLink ?? "", (await tap(phone.cs[2])).body?.payLink ?? ""];
  check("tap → payLink lnurlp://<PUBLIC_HOST>/p/<token>", links.every((l) => l.startsWith(`lnurlp://${HOST}/p/`)), links[0].slice(0, 60));
  check("two taps → two different links of one length", links[0] !== links[1] && links[0].length === links[1].length);
  const token = links[0].split("/p/")[1] ?? "";
  r = await call("GET", `/p/${token}`);
  check(
    "GET /p/<token> → the fixed payRequest (LUD-06)",
    r.status === 200 && r.body?.tag === "payRequest" && r.body?.callback === `https://${HOST}/p/${token}/cb` && r.body?.minSendable === 1000 && r.body?.maxSendable === 100000000000 && r.body?.metadata === '[["text/plain","BoltCard"]]',
    show(r),
  );
  const altered = token.slice(0, 20) + (token[20] === "A" ? "B" : "A") + token.slice(21);
  r = await call("GET", `/p/${altered}`);
  check("altered link → 404", r.status === 404, show(r));
  r = await call("GET", `/p/${token}/cb?amount=999`);
  check("amount under 1 sat → 400", r.status === 400, show(r));

  const channel = createHash("sha256").update(Buffer.from(phone.secret, "hex")).digest("hex");
  for (const [answer, expected] of [
    [{ pr: "lnbc210n1smoke" }, { pr: "lnbc210n1smoke", routes: [] }],
    [{ ok: false, reason: "This card cannot receive for now." }, { status: "ERROR", reason: "This card cannot receive for now." }],
  ]) {
    const pending = call("GET", `/p/${token}/cb?amount=21000`);
    const clear = (await pendingPacket(phone, (x) => x.kind === "pay")) ?? {};
    check("callback → pay packet {kind,channel,session,wsToken,relay} for the channel", clear.channel === channel && clear.relay === HOST && /^[0-9a-f]{32}$/.test(clear.wsToken ?? ""), JSON.stringify(clear).slice(0, 80));
    const p = await connect(clear.session, clear.wsToken);
    const m = await p.next();
    check("phone receives {pay:{amountMsat},waitMs} (at most 30 s)", m.pay?.amountMsat === 21000 && m.waitMs > 0 && m.waitMs <= 30_000, JSON.stringify(m));
    p.ws.send(JSON.stringify(answer));
    r = await pending;
    check(`payer → ${JSON.stringify(expected)}`, r.status === 200 && JSON.stringify(r.body) === JSON.stringify(expected), show(r));
  }
}

// A real notification through Expo, to a phone whose token the operator gives. Only a human sees the
// result: the relay does not expose delivery outcomes (they end up in its hourly counters).
async function realPush() {
  console.log("\n-- real notification (--expo-token) --");
  const phone = await makePhone(1);
  phone.pushToken = EXPO_TOKEN;
  const { put } = await enroll(phone);
  check("channel with the real Expo token → 201", put.status === 201, show(put));
  const r = await tap(phone.cs[0]);
  check("tap → withdrawRequest", r.status === 200, show(r));
  console.log("     → check the phone: a notification should appear within seconds.");
  console.log("       None: check the relay's counters (push.*) and that the app's EAS project has enhanced push security off.");
}

try {
  await basics();
  const phone = await channels();
  await taps(phone);
  await limits();
  await payments();
  await listening();
  await payLinks();
  if (EXPO_TOKEN) await realPush();
} catch (e) {
  check("no unexpected error", false, String(e?.stack ?? e));
} finally {
  for (const phone of created) await call("DELETE", "/v1/channel", { secret: phone.secret }).catch(() => {});
}
console.log(failures ? `\n${failures} failure(s)` : "\nOK");
process.exit(failures ? 1 : 0);
