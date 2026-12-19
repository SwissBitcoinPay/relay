// Pay links (LUD-19 payLink in a tap's answer): the link's token, the payer's two LUD-06 calls
// (/p/<token>, /p/<token>/cb) and the phone's invoice through a "pay" session.
import { after, before, describe, test } from "node:test";
import assert from "node:assert/strict";
import { createCipheriv, createDecipheriv, createHash, randomBytes } from "node:crypto";
import { PAY_LINK_METADATA, PAY_LINK_TTL_SECONDS } from "../src/app.ts";
import { openPayLink, sealPayLink } from "../src/crypto.ts";
import { call, connect, enroll, entries, hex, HOST, makePhone, open, type Phone, sleep, start, type Started, tap } from "./helpers.ts";

let r: Started;
before(async () => (r = await start()));
after(() => r.stop());

type PayWake = { kind: string; channel: string; session: string; wsToken: string; relay: string };

const channelOf = (phone: Phone) => createHash("sha256").update(Buffer.from(phone.secret, "hex")).digest().toString("hex");
const tokenOf = (payLink: string) => payLink.split("/p/")[1]!;

/** A phone whose channel takes pay links, its fingerprints uploaded (each with its sealed push token, or none). */
async function payPhone(relay: Started = r, n = 4, pushToken: string | null = null) {
  const phone = await makePhone(n);
  if (pushToken === null) {
    await call(relay.base, "PUT", "/v1/channel", { secret: phone.secret, body: { pubkey: phone.pubkey, pay: true } });
    await call(relay.base, "POST", "/v1/channel/hashes", { secret: phone.secret, body: { hashes: await entries(phone, phone.cs, null) } });
  } else {
    phone.pushToken = pushToken;
    await enroll(relay.base, phone);
    await call(relay.base, "PUT", "/v1/channel", { secret: phone.secret, body: { pubkey: phone.pubkey, pay: true } });
  }
  return phone;
}

/** A tap's pay link token. */
async function linkOf(relay: Started, phone: Phone, i = 0) {
  const w = await tap(relay.base, phone.cs[i]!);
  assert.equal(w.status, 200);
  return tokenOf(w.body.payLink);
}

/** The owner's unclaimed pay packet (tap packets left aside), opened as the app does. */
async function payWake(relay: Started, phone: Phone): Promise<PayWake> {
  for (let i = 0; i < 50; i++) {
    const { body } = await call(relay.base, "GET", "/v1/channel/pending", { secret: phone.secret });
    for (const packet of body.packets) {
      const clear = await open<PayWake>(phone.privateKey, packet);
      if (clear.kind === "pay") return clear;
    }
    await sleep(10);
  }
  throw new Error("no pay packet");
}

/** The payer's callback with `amount` (msat), and the phone's socket on the pay session it wakes. */
async function payment(relay: Started, phone: Phone, token: string, amount = "21000", headers: Record<string, string> = {}) {
  const t = performance.now();
  const pending = call(relay.base, "GET", `/p/${token}/cb?amount=${amount}`, { headers }).then((x) => ({ ...x, ms: performance.now() - t }));
  const wake = await payWake(relay, phone);
  return { pending, wake, wait: () => connect(relay.base, wake.session, wake.wsToken) };
}

// The same AES-256-GCM, written apart from the relay's code.
const AAD = Buffer.from("card-relay v2 pay link");
const sealClear = (key: Uint8Array, clear: Buffer, iv: Uint8Array = randomBytes(12)) => {
  const c = createCipheriv("aes-256-gcm", key, iv).setAAD(AAD);
  return Buffer.concat([iv, c.update(clear), c.final(), c.getAuthTag()]).toString("base64url");
};
const openClear = (key: Uint8Array, token: string) => {
  const b = Buffer.from(token, "base64url");
  const d = createDecipheriv("aes-256-gcm", key, b.subarray(0, 12)).setAAD(AAD);
  d.setAuthTag(b.subarray(-16));
  return Buffer.concat([d.update(b.subarray(12, -16)), d.final()]);
};

// Reference vector, computed with Python's `cryptography` (AESGCM): a link sealed by this version
// must still open in later ones, for as long as it lives.
const VECTOR = {
  key: Buffer.from(Array.from({ length: 32 }, (_, i) => i)),
  channel: Buffer.from(Array.from({ length: 32 }, (_, i) => 0x40 + i)),
  expiresAt: 1798761600,
  pushToken: "ExponentPushToken[AAAAAAAAAAAAAAAAAAAAAA]",
  token:
    "AAECAwQFBgcICQoLRkKXWYahh13KCd7B-qU1I8yG1majLwoqbz-830Y1Xexee5gQL8E73QzUEIPt6VxomyoI2TW9xrRk1mtYWaK0r7F9hzuSkGcgXRXrL67OT7U4islidmNTaP39nsx48LmNy_hZ5qRByCP4DmHNAP6pqUYMNJ-Vv4o",
  noToken:
    "AAECAwQFBgcICQoLRkKXWYahh13KCd7B-qU1I8yG1majLwoqbz-830Y1Xexee5gQL8ESmHSkf-2Ihyg47llgjVrWo9o_lyoZGOP17vA8xnrT0SZhHFSqbu-PDug4islidmNTaP39nsx48LmNy_hZ5qRByC0RdZGpsdb4LwegwCaSiFI",
};

describe("PAY_LINK_METADATA", () => {
  test("the exact string the app commits its invoices to, and its SHA-256", () => {
    assert.equal(PAY_LINK_METADATA, '[["text/plain","BoltCard"]]');
    assert.equal(Buffer.byteLength(PAY_LINK_METADATA), 27);
    assert.equal(createHash("sha256").update(PAY_LINK_METADATA).digest("hex"), "03e39559286b475e3f07bd979738cb68f0408a524eeb398273b1753cacadbbd9");
  });
});

describe("pay link token", () => {
  test("reference vector: opens to the channel, the expiry and the push token (or none)", () => {
    const now = VECTOR.expiresAt - 1;
    assert.deepEqual(openPayLink(VECTOR.key, VECTOR.token, now), { channel: VECTOR.channel, expiresAt: VECTOR.expiresAt, pushToken: VECTOR.pushToken });
    assert.deepEqual(openPayLink(VECTOR.key, VECTOR.noToken, now), { channel: VECTOR.channel, expiresAt: VECTOR.expiresAt, pushToken: null });
  });

  test("sealed as specified: version 1, channel, expiry, token length, token padded to 64 bytes (300 beyond)", () => {
    for (const [pushToken, room] of [[VECTOR.pushToken, 64], [null, 64], ["x".repeat(64), 64], ["x".repeat(65), 300], ["x".repeat(300), 300]] as const) {
      const token = sealPayLink(VECTOR.key, { channel: VECTOR.channel, expiresAt: VECTOR.expiresAt, pushToken });
      const t = Buffer.from(pushToken ?? "");
      const expected = Buffer.alloc(39 + room);
      expected[0] = 1;
      VECTOR.channel.copy(expected, 1);
      expected.writeUInt32BE(VECTOR.expiresAt, 33);
      expected.writeUInt16BE(t.length, 37);
      t.copy(expected, 39);
      assert.deepEqual(openClear(VECTOR.key, token), expected, String(pushToken).slice(0, 20));
      assert.equal(token.length, Math.ceil(((12 + 39 + room + 16) * 4) / 3));
    }
    assert.throws(() => sealPayLink(VECTOR.key, { channel: VECTOR.channel, expiresAt: 1, pushToken: "x".repeat(301) }), RangeError);
  });

  test("another key, an altered byte, another version, an expired link, garbage: nothing opens", () => {
    const now = VECTOR.expiresAt - 1;
    assert.equal(openPayLink(randomBytes(32), VECTOR.token, now), undefined);
    const sealed = Buffer.from(VECTOR.token, "base64url");
    for (const i of [0, 12, 50, sealed.length - 1]) {
      const bad = Buffer.from(sealed);
      bad[i]! ^= 1;
      assert.equal(openPayLink(VECTOR.key, bad.toString("base64url"), now), undefined, `byte ${i}`);
    }
    const clear = openClear(VECTOR.key, VECTOR.token);
    clear[0] = 2;
    assert.equal(openPayLink(VECTOR.key, sealClear(VECTOR.key, clear), now), undefined, "version 2");
    clear[0] = 1;
    clear.writeUInt16BE(65, 37);
    assert.equal(openPayLink(VECTOR.key, sealClear(VECTOR.key, clear), now), undefined, "a length beyond its room");
    assert.equal(openPayLink(VECTOR.key, VECTOR.token, VECTOR.expiresAt), undefined, "expired");
    for (const garbage of [undefined, 42, "", "AAAA", VECTOR.token + "A", VECTOR.token.slice(0, -1)]) assert.equal(openPayLink(VECTOR.key, garbage, now), undefined, String(garbage));
  });
});

describe("asked for by the phone", () => {
  test("/v1/info announces payLink", async () => {
    assert.equal((await call(r.base, "GET", "/v1/info")).body.payLink, true);
  });

  test("PUT /v1/channel `pay`: off at creation, kept when absent, turned off with false; another type → 400", async () => {
    const phone = await makePhone(4);
    await enroll(r.base, phone);
    const put = (body: Record<string, unknown>) => call(r.base, "PUT", "/v1/channel", { secret: phone.secret, body: { pubkey: phone.pubkey, ...body } });
    assert.equal((await tap(r.base, phone.cs[0]!)).body.payLink, undefined, "off at creation");
    for (const pay of ["true", 1, null, {}]) {
      const res = await put({ pay });
      assert.equal(res.status, 400, JSON.stringify(pay));
      assert.deepEqual(res.body, { status: "ERROR", reason: "" });
    }
    assert.equal((await put({ pay: true })).status, 200);
    assert.equal((await put({})).status, 200);
    assert.match((await tap(r.base, phone.cs[1]!)).body.payLink, /^lnurlp:\/\//, "kept when absent");
    assert.equal((await put({ pay: false })).status, 200);
    assert.equal((await tap(r.base, phone.cs[2]!)).body.payLink, undefined);
    const created = await makePhone(0);
    assert.equal((await call(r.base, "PUT", "/v1/channel", { secret: created.secret, body: { pubkey: created.pubkey, pay: true } })).status, 201);
    assert.equal(r.db.payChannel(Buffer.from(channelOf(created), "hex"))?.pay, true, "at creation");
  });
});

describe("GET /w with a pay link", () => {
  test("lnurlp://<PUBLIC_HOST>/p/<token>; the answer is otherwise the same, byte for byte", async () => {
    const plain = await makePhone(1);
    await enroll(r.base, plain);
    const phone = await payPhone(r, 1, "ExponentPushToken[pay]");
    const raw = async (c: Uint8Array) => (await fetch(`${r.base}/w?p=${hex(16)}&c=${Buffer.from(c).toString("hex")}`)).text();
    const [without, withLink] = [await raw(plain.cs[0]!), await raw(phone.cs[0]!)];
    const a = JSON.parse(without);
    const b = JSON.parse(withLink);
    assert.match(b.payLink, new RegExp(`^lnurlp://${HOST.replace(".", "\\.")}/p/[A-Za-z0-9_-]{175}$`));
    const same = without.replace(a.callback, b.callback).replace(a.k1, b.k1);
    assert.equal(withLink, same.slice(0, -1) + `,"payLink":"${b.payLink}"}`);
  });

  test("two taps of one card: two links of one length with nothing in common, with or without a push token", async () => {
    for (const pushToken of ["ExponentPushToken[same]", null]) {
      const phone = await payPhone(r, 2, pushToken);
      const [x, y] = [await linkOf(r, phone, 0), await linkOf(r, phone, 1)];
      assert.equal(x.length, 175);
      assert.equal(y.length, x.length);
      const [bx, by] = [Buffer.from(x, "base64url"), Buffer.from(y, "base64url")];
      assert.notEqual(bx.subarray(0, 12).toString("hex"), by.subarray(0, 12).toString("hex"), "IV");
      assert.notEqual(bx.subarray(12).toString("hex"), by.subarray(12).toString("hex"), "ciphertext");
    }
  });

  test("the link holds the channel, the tap's push token and an expiry an hour later", async () => {
    let t = Date.UTC(2026, 0, 1, 12);
    const s = await start({}, { now: () => t });
    try {
      const phone = await payPhone(s, 1, "ExponentPushToken[held]");
      const link = openPayLink(s.db.payLinkKey, await linkOf(s, phone), t / 1000);
      assert.deepEqual(link, { channel: Buffer.from(channelOf(phone), "hex"), expiresAt: t / 1000 + PAY_LINK_TTL_SECONDS, pushToken: "ExponentPushToken[held]" });
      assert.equal(PAY_LINK_TTL_SECONDS, 3_600);
    } finally {
      await s.stop();
    }
  });
});

describe("GET /p/<token>", () => {
  test("the same payRequest for every link, without waking anyone", async () => {
    const phone = await payPhone(r, 1, "ExponentPushToken[quiet]");
    const sends = r.fake.sends().length;
    const token = await linkOf(r, phone);
    await r.fake.waitFor("/send", sends + 1); // the tap's own push
    await sleep(50);
    await call(r.base, "GET", "/v1/channel/pending", { secret: phone.secret }); // the tap's packet
    const res = await call(r.base, "GET", `/p/${token}`);
    assert.equal(res.status, 200);
    assert.deepEqual(res.body, {
      tag: "payRequest",
      callback: `https://${HOST}/p/${token}/cb`,
      minSendable: 1000,
      maxSendable: 100_000_000_000,
      metadata: '[["text/plain","BoltCard"]]',
    });
    await sleep(50);
    assert.equal(r.fake.sends().length, sends + 1, "no push");
    assert.deepEqual((await call(r.base, "GET", "/v1/channel/pending", { secret: phone.secret })).body, { packets: [] }, "no packet");
  });

  test("a link altered, expired, of a deleted channel or one that no longer takes links → 404 on both calls", async () => {
    let t = Date.UTC(2026, 0, 1, 12);
    const s = await start({}, { now: () => t });
    try {
      const both = async (token: string) => [(await call(s.base, "GET", `/p/${token}`)).status, (await call(s.base, "GET", `/p/${token}/cb?amount=1000`)).status];
      const phone = await payPhone(s, 3);
      const token = await linkOf(s, phone);
      const altered = Buffer.from(token, "base64url");
      altered[40]! ^= 1;
      for (const bad of [altered.toString("base64url"), "x", "A".repeat(175), "A".repeat(500)]) assert.deepEqual(await both(bad), [404, 404], bad.slice(0, 20));
      t += (PAY_LINK_TTL_SECONDS - 1) * 1000;
      assert.equal((await call(s.base, "GET", `/p/${token}`)).status, 200, "the last second");
      t += 1000;
      assert.deepEqual(await both(token), [404, 404], "expired");

      const off = await linkOf(s, phone, 1);
      await call(s.base, "PUT", "/v1/channel", { secret: phone.secret, body: { pubkey: phone.pubkey, pay: false } });
      assert.deepEqual(await both(off), [404, 404], "pay turned off");
      await call(s.base, "PUT", "/v1/channel", { secret: phone.secret, body: { pubkey: phone.pubkey, pay: true } });
      const deleted = await linkOf(s, phone, 2);
      await call(s.base, "DELETE", "/v1/channel", { secret: phone.secret });
      assert.deepEqual(await both(deleted), [404, 404], "channel deleted");
      const res = await call(s.base, "GET", `/p/${deleted}`);
      assert.deepEqual(res.body, { status: "ERROR", reason: "" });
      assert.ok(s.stats.snapshot()["pay.unknown"]! >= 10);
    } finally {
      await s.stop();
    }
  });
});

describe("GET /p/<token>/cb", () => {
  test("wakes the phone with a packet sealed for its current key; its invoice goes back to the payer", async () => {
    const ok = r.stats.snapshot()["pay.ok"] ?? 0;
    const phone = await payPhone(r, 1, "ExponentPushToken[pay]");
    const sends = r.fake.sends().length + 1;
    const token = await linkOf(r, phone);
    await r.fake.waitFor("/send", sends); // the tap's push
    await call(r.base, "GET", "/v1/channel/pending", { secret: phone.secret }); // the tap's packet
    // A new key since the tap: the packet is sealed for it.
    const other = await makePhone(0);
    phone.pubkey = other.pubkey;
    phone.privateKey = other.privateKey;
    await call(r.base, "PUT", "/v1/channel", { secret: phone.secret, body: { pubkey: phone.pubkey } });
    const { pending, wake, wait } = await payment(r, phone, token, "123000");
    assert.deepEqual(Object.keys(wake), ["kind", "channel", "session", "wsToken", "relay"]);
    assert.equal(wake.kind, "pay");
    assert.equal(wake.channel, channelOf(phone));
    assert.match(wake.session, /^[0-9a-f]{32}$/);
    assert.match(wake.wsToken, /^[0-9a-f]{32}$/);
    assert.equal(wake.relay, HOST);
    const push = (await r.fake.waitFor("/send", sends + 1)).at(-1)!.body[0];
    assert.equal(push.to, "ExponentPushToken[pay]", "the push token held by the link");
    assert.deepEqual(await open<PayWake>(phone.privateKey, push.data.cr), wake);

    const socket = await wait();
    const m = await socket.next();
    assert.deepEqual(Object.keys(m), ["pay", "waitMs"]);
    assert.deepEqual(m.pay, { amountMsat: 123000 });
    assert.ok(Number.isSafeInteger(m.waitMs) && m.waitMs > 0 && m.waitMs <= 1000, String(m.waitMs));
    const pr = "lnbc1230n1" + hex(100);
    socket.ws.send(JSON.stringify({ pr }));
    const res = await pending;
    assert.equal(res.status, 200);
    assert.deepEqual(res.body, { pr, routes: [] });
    assert.deepEqual(await socket.closed, { code: 1000, reason: "" });
    assert.equal(r.stats.snapshot()["pay.ok"], ok + 1);
  });

  test("the phone declines → its reason as it wrote it, cut as a tap's", async () => {
    const phone = await payPhone(r, 1);
    const token = await linkOf(r, phone);
    for (const [sent, received] of [
      ["This card cannot receive for now. Its holder must open their app.", "This card cannot receive for now. Its holder must open their app."],
      ["x".repeat(199) + "🥐", "x".repeat(199)],
      [42, ""],
    ] as const) {
      const { pending, wait } = await payment(r, phone, token);
      const socket = await wait();
      await socket.next();
      socket.ws.send(JSON.stringify({ ok: false, reason: sent }));
      const res = await pending;
      assert.equal(res.status, 200);
      assert.deepEqual(res.body, { status: "ERROR", reason: received });
    }
  });

  test("anything but an invoice or a decline is ignored: {ok:true}, a hold, a malformed invoice", async () => {
    const phone = await payPhone(r, 1);
    const { pending, wait } = await payment(r, phone, await linkOf(r, phone));
    const socket = await wait();
    await socket.next();
    for (const m of [{ ok: true }, { hold: true }, { pr: "nope" }, { pr: "lnbc" + "x".repeat(2045) }, { pr: 42 }, "garbage"]) socket.ws.send(JSON.stringify(m));
    socket.ws.send(JSON.stringify({ pr: "LNBC1x" }));
    assert.deepEqual((await pending).body, { pr: "LNBC1x", routes: [] });
  });

  test("the phone's socket closes without an answer, even after a hold → the payer gets an empty reason at once", async () => {
    const disconnected = r.stats.snapshot()["pay.disconnected"] ?? 0;
    const phone = await payPhone(r, 1);
    const { pending, wait } = await payment(r, phone, await linkOf(r, phone));
    const socket = await wait();
    await socket.next();
    socket.ws.send(JSON.stringify({ hold: true }));
    await sleep(20);
    socket.ws.close(1000);
    const res = await pending;
    assert.deepEqual(res.body, { status: "ERROR", reason: "" });
    assert.ok(res.ms < 900, `${res.ms} ms`);
    assert.equal(r.stats.snapshot()["pay.disconnected"], disconnected + 1);
  });

  test("no phone → an empty reason after payWaitMs; the session is gone", async () => {
    const phone = await payPhone(r, 1);
    const { pending, wake } = await payment(r, phone, await linkOf(r, phone));
    const res = await pending;
    assert.deepEqual(res.body, { status: "ERROR", reason: "" });
    assert.ok(res.ms >= 950 && res.ms < 1500, `${res.ms} ms`);
    await sleep(1100);
    assert.equal(r.sessions.get(wake.session), undefined);
    assert.ok(r.stats.snapshot()["pay.timeout"]! >= 1);
  });

  test("a pay session is not a tap's: /cb/<session> → 404", async () => {
    const phone = await payPhone(r, 1);
    const { pending, wake, wait } = await payment(r, phone, await linkOf(r, phone));
    for (const k1 of ["", hex(32)]) assert.equal((await call(r.base, "GET", `/cb/${wake.session}?k1=${k1}&pr=lnbc1x`)).status, 404, k1);
    const socket = await wait();
    await socket.next();
    socket.ws.send(JSON.stringify({ pr: "lnbc1x" }));
    assert.deepEqual((await pending).body, { pr: "lnbc1x", routes: [] });
  });

  test("amount: decimal millisatoshis from 1000 to 100000000000, else 400 before anything happens", async () => {
    const phone = await payPhone(r, 1);
    const token = await linkOf(r, phone);
    const size = r.sessions.size;
    for (const q of ["", "?amount=", "?amount=999", "?amount=100000000001", "?amount=01000", "?amount=1e3", "?amount=1000.0", "?amount=-1000", "?amount=1000&amount=1000", "?amount=0x3e8"]) {
      const res = await call(r.base, "GET", `/p/${token}/cb${q}`);
      assert.equal(res.status, 400, q);
      assert.deepEqual(res.body, { status: "ERROR", reason: "" });
    }
    assert.equal(r.sessions.size, size, "no session");
    for (const amount of ["1000", "100000000000"]) {
      const { pending, wait } = await payment(r, phone, token, amount);
      const socket = await wait();
      assert.equal((await socket.next()).pay.amountMsat, Number(amount));
      socket.ws.send(JSON.stringify({ pr: "lnbc1x" }));
      assert.equal((await pending).status, 200);
    }
  });

  test("shutdown: the waiting payer gets an empty reason, counted as restarting", async () => {
    const s = await start({ payWaitMs: 5000 });
    const phone = await payPhone(s, 1);
    const { pending, wait } = await payment(s, phone, await linkOf(s, phone));
    const socket = await wait();
    await socket.next();
    const closing = s.stop();
    assert.deepEqual((await pending).body, { status: "ERROR", reason: "" });
    assert.equal(s.stats.snapshot()["pay.restarting"], 1);
    await closing;
  });

  test("a DeviceNotRegistered on a link's push stops nothing: the channel's taps are still pushed", async () => {
    const phone = await payPhone(r, 2, "ExponentPushToken[stale]");
    const tapped = r.fake.sends().length + 1;
    const token = await linkOf(r, phone);
    await r.fake.waitFor("/send", tapped);
    const prev = r.fake.state.onSend;
    r.fake.state.onSend = () => ({ status: 200, body: { data: [{ status: "error", details: { error: "DeviceNotRegistered" } }] } });
    try {
      const sends = r.fake.sends().length;
      const { pending } = await payment(r, phone, token);
      await r.fake.waitFor("/send", sends + 1);
      await pending;
    } finally {
      r.fake.state.onSend = prev;
    }
    const sends = r.fake.sends().length;
    await tap(r.base, phone.cs[1]!);
    assert.equal((await r.fake.waitFor("/send", sends + 1)).at(-1)!.body[0].to, "ExponentPushToken[stale]");
  });
});

describe("limits", () => {
  test("per client address, both calls count (RATE_PAY_PER_MINUTE) → 429 with Retry-After", async () => {
    let t = Date.UTC(2026, 0, 1, 12);
    const s = await start({ ratePayPerMinute: 3, trustProxy: "loopback" }, { now: () => t });
    try {
      const phone = await payPhone(s, 1);
      const token = await linkOf(s, phone);
      const from = (ip: string, path: string) => call(s.base, "GET", path, { headers: { "x-forwarded-for": ip } });
      assert.equal((await from("198.51.100.1", `/p/${token}`)).status, 200);
      assert.equal((await from("198.51.100.1", `/p/nope`)).status, 404);
      assert.equal((await from("198.51.100.1", `/p/${token}/cb?amount=1`)).status, 400);
      const res = await from("198.51.100.1", `/p/${token}`);
      assert.equal(res.status, 429);
      assert.ok(Number(res.headers.get("retry-after")) >= 1);
      assert.equal((await from("198.51.100.1", `/p/${token}/cb?amount=1000`)).status, 429);
      assert.equal(s.stats.snapshot()["limited.pay_address"], 2);
      assert.equal((await from("198.51.100.2", `/p/${token}`)).status, 200, "another address");
      t += 60_000;
      assert.equal((await from("198.51.100.1", `/p/${token}`)).status, 200, "a minute later");
    } finally {
      await s.stop();
    }
  });

  test("6 callbacks per channel an hour; beyond → 429 and nobody is woken up", async () => {
    let t = Date.UTC(2026, 0, 1, 12);
    const s = await start({ payWaitMs: 50 }, { now: () => t });
    try {
      const phone = await payPhone(s, 2);
      const token = await linkOf(s, phone);
      for (let i = 0; i < 6; i++) assert.equal((await call(s.base, "GET", `/p/${token}/cb?amount=1000`)).status, 200, `callback ${i}`);
      await sleep(50);
      await call(s.base, "GET", "/v1/channel/pending", { secret: phone.secret });
      const size = s.sessions.size;
      const res = await call(s.base, "GET", `/p/${token}/cb?amount=1000`);
      assert.equal(res.status, 429);
      assert.deepEqual(res.body, { status: "ERROR", reason: "" });
      assert.equal(s.sessions.size, size, "no session");
      await sleep(50);
      assert.deepEqual((await call(s.base, "GET", "/v1/channel/pending", { secret: phone.secret })).body, { packets: [] }, "no packet");
      const other = await payPhone(s, 1);
      assert.equal((await call(s.base, "GET", `/p/${await linkOf(s, other)}/cb?amount=1000`)).status, 200, "other channels unaffected");
      t += 3_600_000;
      // The first link has expired by then: the next tap's.
      assert.equal((await call(s.base, "GET", `/p/${await linkOf(s, phone, 1)}/cb?amount=1000`)).status, 200, "an hour later");
    } finally {
      await s.stop();
    }
  });

  test("the waits are shared with /cb: overall, per channel, per address → 503, nobody woken up", async () => {
    const s = await start({ waitMs: 2000, payWaitMs: 2000, maxWaiting: 4, maxWaitingPerAddress: 2, trustProxy: "loopback" });
    try {
      const phone = await payPhone(s, 4);
      const tokens = [await linkOf(s, phone, 0), await linkOf(s, phone, 1)];
      const w = await tap(s.base, phone.cs[2]!);
      const tapWait = call(s.base, "GET", `/cb/${w.body.callback.split("/cb/")[1]}?k1=${w.body.k1}&pr=lnbc1x`, { headers: { "x-forwarded-for": "198.51.100.1" } });
      const cb = (token: string, ip: string) => call(s.base, "GET", `/p/${token}/cb?amount=1000`, { headers: { "x-forwarded-for": ip } });
      const paying = [cb(tokens[0]!, "198.51.100.1"), cb(tokens[1]!, "198.51.100.2")];
      while (s.sessions.terminalsWaiting < 3) await sleep(10);
      assert.equal((await cb(tokens[0]!, "198.51.100.3")).status, 503, "3 waits for the channel");
      assert.equal(s.stats.snapshot()["pay.busy_channel"], 1);
      const other = await payPhone(s, 2);
      const otherToken = await linkOf(s, other);
      assert.equal((await cb(otherToken, "198.51.100.1")).status, 503, "2 waits from that address");
      assert.equal(s.stats.snapshot()["pay.busy_address"], 1);
      const fourth = cb(otherToken, "198.51.100.4");
      while (s.sessions.terminalsWaiting < 4) await sleep(10);
      assert.equal((await cb(otherToken, "198.51.100.5")).status, 503, "4 waits overall");
      assert.equal(s.stats.snapshot()["pay.busy"], 1);
      for (const x of [tapWait, ...paying, fourth]) assert.deepEqual((await x).body, { status: "ERROR", reason: "" });
    } finally {
      await s.stop();
    }
  });
});
