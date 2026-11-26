// The terminal's first call (/w) and the sealed wake-up packet the owner can fetch (open-app mode).
import { after, before, describe, test } from "node:test";
import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import { call, connect, enroll, fetchPacket, hex, HOST, makePhone, open, sessionOf, sleep, start, tap, type Started } from "./helpers.ts";

let r: Started;
before(async () => (r = await start()));
after(() => r.stop());

describe("GET /w", () => {
  test("malformed p or c → 400", async () => {
    for (const q of ["", "?p=" + hex(16), "?c=" + hex(8), `?p=${hex(15)}&c=${hex(8)}`, `?p=${hex(16)}&c=${hex(9)}`, `?p=${hex(16)}&c=zz${hex(7)}`, `?p=${hex(16)}&c=${hex(8)}&c=${hex(8)}`]) {
      const res = await call(r.base, "GET", "/w" + q);
      assert.equal(res.status, 400, q);
      assert.deepEqual(res.body, { status: "ERROR", reason: "" });
    }
  });

  test("HEAD /w is not a route: it cannot consume a tap", async () => {
    const phone = await makePhone(1);
    await enroll(r.base, phone);
    const res = await fetch(`${r.base}/w?p=${hex(16)}&c=${Buffer.from(phone.cs[0]!).toString("hex")}`, { method: "HEAD" });
    assert.equal(res.status, 404);
    assert.equal((await call(r.base, "GET", "/v1/channel", { secret: phone.secret })).body.pending, 1);
  });

  test("unknown fingerprint → 404 unknown card", async () => {
    const res = await tap(r.base, randomBytes(8));
    assert.equal(res.status, 404);
    assert.deepEqual(res.body, { status: "ERROR", reason: "" });
  });

  test("known fingerprint → LUD-03 withdrawRequest with the callback on PUBLIC_HOST", async () => {
    const phone = await makePhone(2);
    await enroll(r.base, phone);
    const res = await tap(r.base, phone.cs[0]!);
    assert.equal(res.status, 200);
    assert.deepEqual(Object.keys(res.body).sort(), ["callback", "defaultDescription", "k1", "maxWithdrawable", "minWithdrawable", "payeeProof", "tag"]);
    assert.equal(res.body.payeeProof, true);
    assert.equal(res.body.tag, "withdrawRequest");
    assert.match(res.body.callback, new RegExp(`^https://${HOST.replace(".", "\\.")}/cb/[0-9a-f]{32}$`));
    assert.match(res.body.k1, /^[0-9a-f]{64}$/);
    assert.equal(res.body.minWithdrawable, 1000);
    assert.equal(res.body.maxWithdrawable, 100_000_000_000); // 1 BTC
    // Present, as LUD-03 lists it, and empty: the relay writes no text.
    assert.equal(res.body.defaultDescription, "");
  });

  test("anti-replay: the tap and every earlier fingerprint are erased, later ones still work", async () => {
    const phone = await makePhone(10);
    await enroll(r.base, phone);
    assert.equal((await tap(r.base, phone.cs[5]!)).status, 200);
    assert.deepEqual((await call(r.base, "GET", "/v1/channel", { secret: phone.secret })).body, { pending: 4, nextIdx: 10 });
    const replay = await tap(r.base, phone.cs[5]!);
    assert.equal(replay.status, 404);
    assert.deepEqual(replay.body, { status: "ERROR", reason: "" });
    assert.equal((await tap(r.base, phone.cs[2]!)).status, 404, "an earlier tap");
    assert.equal((await tap(r.base, phone.cs[6]!)).status, 200, "the next tap");
  });

  test("two identical taps at the same time → exactly one withdrawRequest", async () => {
    const phone = await makePhone(3);
    await enroll(r.base, phone);
    const results = await Promise.all([tap(r.base, phone.cs[1]!), tap(r.base, phone.cs[1]!), tap(r.base, phone.cs[1]!)]);
    assert.deepEqual(results.map((x) => x.status).sort(), [200, 404, 404]);
  });

  test("collision between two channels → 409 ambiguous tap, nothing erased, nobody woken up", async () => {
    const a = await makePhone(4);
    const b = await makePhone(2);
    b.cs[1] = a.cs[2]!;
    b.hashes[1] = a.hashes[2]!;
    await enroll(r.base, a);
    await enroll(r.base, b);
    const res = await tap(r.base, a.cs[2]!);
    assert.equal(res.status, 409);
    assert.deepEqual(res.body, { status: "ERROR", reason: "" });
    assert.equal((await call(r.base, "GET", "/v1/channel", { secret: a.secret })).body.pending, 4);
    assert.equal((await call(r.base, "GET", "/v1/channel", { secret: b.secret })).body.pending, 2);
    assert.deepEqual((await call(r.base, "GET", "/v1/channel/pending", { secret: a.secret })).body, { packets: [] });
    assert.equal((await tap(r.base, a.cs[1]!)).status, 200, "the tap just before still works");
    assert.equal((await tap(r.base, a.cs[2]!)).status, 409, "the collision stays while both channels hold it");
    assert.equal((await tap(r.base, b.cs[0]!)).status, 200);
  });
});

describe("wake-up packet (open-app mode)", () => {
  test("the owner fetches the sealed packet once; it decrypts to {p,c,session,wsToken,relay}", async () => {
    const phone = await makePhone(2);
    await enroll(r.base, phone);
    const p = hex(16).toUpperCase();
    const res = await tap(r.base, phone.cs[0]!, p);
    const packet = await fetchPacket(r.base, phone);
    assert.deepEqual(Object.keys(packet).sort(), ["ct", "epk", "iv"]);
    assert.equal(Buffer.from(packet.epk, "base64url").length, 65);
    assert.equal(Buffer.from(packet.iv, "base64url").length, 12);
    const clear = await open(phone.privateKey, packet);
    assert.deepEqual(Object.keys(clear).sort(), ["c", "p", "relay", "session", "wsToken"]);
    assert.equal(clear.p, p, "p as sent by the terminal");
    assert.equal(clear.c, Buffer.from(phone.cs[0]!).toString("hex").toUpperCase(), "c as sent by the terminal");
    assert.equal(clear.session, sessionOf(res.body.callback));
    assert.match(clear.wsToken, /^[0-9a-f]{32}$/);
    assert.equal(clear.relay, HOST);
    assert.deepEqual((await call(r.base, "GET", "/v1/channel/pending", { secret: phone.secret })).body, { packets: [] }, "taken once");
  });

  test("another channel's secret sees nothing", async () => {
    const phone = await makePhone(1);
    const other = await makePhone(1);
    await enroll(r.base, phone);
    await enroll(r.base, other);
    await tap(r.base, phone.cs[0]!);
    await fetchPacket(r.base, phone); // published (sealing takes a moment on a slow runner)
    assert.deepEqual((await call(r.base, "GET", "/v1/channel/pending", { secret: other.secret })).body, { packets: [] });
  });

  test("a packet is withdrawn once the phone has connected to its session", async () => {
    const phone = await makePhone(1);
    await enroll(r.base, phone);
    const session = sessionOf((await tap(r.base, phone.cs[0]!)).body.callback);
    await sleep(50);
    // As if the phone had read the packet from the notification (white-box: the token is taken from memory).
    const { ws } = await connect(r.base, session, r.sessions.get(session)!.wsToken);
    assert.deepEqual((await call(r.base, "GET", "/v1/channel/pending", { secret: phone.secret })).body, { packets: [] });
    ws.close();
  });

  test("an unclaimed packet is kept at most for the session lifetime", async () => {
    const short = await start({ sessionTtlMs: 300 });
    try {
      const phone = await makePhone(1);
      await enroll(short.base, phone);
      await tap(short.base, phone.cs[0]!);
      await sleep(450);
      assert.deepEqual((await call(short.base, "GET", "/v1/channel/pending", { secret: phone.secret })).body, { packets: [] });
    } finally {
      await short.stop();
    }
  });

  test("deleting the channel drops its unclaimed packets", async () => {
    const phone = await makePhone(1);
    await enroll(r.base, phone);
    await tap(r.base, phone.cs[0]!);
    await sleep(50);
    await call(r.base, "DELETE", "/v1/channel", { secret: phone.secret });
    await call(r.base, "PUT", "/v1/channel", { secret: phone.secret, body: { pubkey: phone.pubkey } });
    assert.deepEqual((await call(r.base, "GET", "/v1/channel/pending", { secret: phone.secret })).body, { packets: [] });
  });
});
