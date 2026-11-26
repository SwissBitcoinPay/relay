// The invoice relay: terminal on /cb/<session> (LUD-03 callback), phone on /wait/<session>?t=<wsToken>.
import { after, before, describe, test } from "node:test";
import assert from "node:assert/strict";
import { Agent, get as httpGet } from "node:http";
import { call, connect, enroll, fetchPacket, hex, invoiceOf, makePhone, open, sleep, start, type Started, tap, upgradeStatus } from "./helpers.ts";

let r: Started;
before(async () => (r = await start({ waitMs: 1000, sessionTtlMs: 2000 })));
after(() => r.stop());

/** One tap, as the terminal and the phone see it. */
async function payment(relay: Started = r) {
  const phone = await makePhone(1);
  await enroll(relay.base, phone);
  const w = await tap(relay.base, phone.cs[0]!);
  const clear = await open(phone.privateKey, await fetchPacket(relay.base, phone));
  const k1 = w.body.k1 as string;
  const cb = (pr = "lnbc1test", key = k1, extra = "") => {
    const t = performance.now();
    return call(relay.base, "GET", `/cb/${clear.session}?k1=${key}&pr=${pr}${extra}`).then((x) => ({ ...x, ms: performance.now() - t }));
  };
  return { k1, clear, cb, wait: () => connect(relay.base, clear.session, clear.wsToken) };
}

describe("/cb validation", () => {
  test("malformed or unknown session → 404", async () => {
    for (const s of ["zz", hex(15), hex(16).toUpperCase(), hex(16)]) {
      const res = await call(r.base, "GET", `/cb/${s}?k1=${hex(32)}&pr=lnbc1x`);
      assert.equal(res.status, 404, s);
      assert.deepEqual(res.body, { status: "ERROR", reason: "" });
    }
  });

  test("malformed k1/pr or another k1 → 400, and the session stays usable", async () => {
    const { k1, cb, wait } = await payment();
    for (const res of [await cb("nope"), await cb("lnbc" + "x".repeat(2048)), await cb("lnbc1x", "x".repeat(257)), await cb("lnbc1x", hex(32))]) {
      assert.equal(res.status, 400);
      assert.equal(res.body.status, "ERROR");
    }
    const other = await cb("lnbc1x", hex(32));
    assert.equal(other.status, 400);
    assert.deepEqual(other.body, { status: "ERROR", reason: "" });
    const phone = await wait();
    const pending = cb();
    assert.deepEqual(invoiceOf(await phone.next()), { pr: "lnbc1test", k1 });
    phone.ws.send(JSON.stringify({ ok: true }));
    assert.deepEqual((await pending).body, { status: "OK" });
  });

  test("k1 is accepted in upper case", async () => {
    const { k1, cb, wait } = await payment();
    const phone = await wait();
    const pending = cb("lnbc1x", k1.toUpperCase());
    await phone.next();
    phone.ws.send(JSON.stringify({ ok: true }));
    assert.deepEqual((await pending).body, { status: "OK" });
  });
});

describe("payee proof (LUD-06 metadata, LUD-21 verify URL)", () => {
  // A merchant's metadata as breez.tips serves it: quotes, accents, an emoji, and characters that
  // mean something in a query string.
  const metadata = JSON.stringify([["text/plain", "Fine Bakery & Café “1=1” 🥐"], ["text/identifier", "sbp02c6047f94@breez.tips"]]);
  const verify = "https://breez.tips/lnurlp/verify/" + hex(32);
  const proof = `&metadata=${encodeURIComponent(metadata)}&verify=${encodeURIComponent(verify)}`;

  test("forwarded to the phone exactly as the terminal sent it, phone connected first", async () => {
    const { k1, cb, wait } = await payment();
    const phone = await wait();
    const pending = cb("lnbc1proof", k1, proof);
    assert.deepEqual(invoiceOf(await phone.next()), { pr: "lnbc1proof", k1, metadata, verify });
    phone.ws.send(JSON.stringify({ ok: true }));
    assert.deepEqual((await pending).body, { status: "OK" });
  });

  test("forwarded when the phone connects after the terminal", async () => {
    const { k1, cb, wait } = await payment();
    const pending = cb("lnbc1proof", k1, proof);
    await sleep(100);
    const phone = await wait();
    assert.deepEqual(invoiceOf(await phone.next()), { pr: "lnbc1proof", k1, metadata, verify });
    phone.ws.send(JSON.stringify({ ok: false, reason: "new payee" }));
    assert.equal((await pending).body.reason, "new payee");
  });

  test("encoded as URLSearchParams does it (a space as +, a + as %2B), it arrives unchanged", async () => {
    const { k1, clear, wait } = await payment();
    const phone = await wait();
    const withPlus = JSON.stringify([["text/plain", "A+B Café 1+1=2"], ["text/identifier", "a+b@breez.tips"]]);
    const url = new URL(`${r.base}/cb/${clear.session}`);
    for (const [k, v] of Object.entries({ k1, pr: "lnbc1x", metadata: withPlus, verify })) url.searchParams.set(k, v);
    assert.match(url.search, /\+/);
    const pending = call(r.base, "GET", url.pathname + url.search);
    assert.deepEqual(invoiceOf(await phone.next()), { pr: "lnbc1x", k1, metadata: withPlus, verify });
    phone.ws.send(JSON.stringify({ ok: true }));
    assert.deepEqual((await pending).body, { status: "OK" });
  });

  test("each part is optional and travels alone", async () => {
    for (const [extra, expected] of [[`&verify=${encodeURIComponent(verify)}`, { verify }], [`&metadata=${encodeURIComponent(metadata)}`, { metadata }]] as const) {
      const { k1, cb, wait } = await payment();
      const phone = await wait();
      const pending = cb("lnbc1x", k1, extra);
      assert.deepEqual(invoiceOf(await phone.next()), { pr: "lnbc1x", k1, ...expected });
      phone.ws.send(JSON.stringify({ ok: true }));
      assert.deepEqual((await pending).body, { status: "OK" });
    }
  });

  test("malformed proof → 400 before anything happens, and the session stays usable", async () => {
    const { k1, cb, wait } = await payment();
    const bad = [
      "&metadata=",
      `&metadata=${"m".repeat(1025)}`,
      "&metadata=a&metadata=b",
      "&verify=",
      `&verify=https://${"v".repeat(505)}`,
      "&verify=http://breez.tips/lnurlp/verify/x",
      "&verify=javascript:alert(1)",
      `&verify=${encodeURIComponent(verify)}&verify=${encodeURIComponent(verify)}`,
    ];
    for (const extra of bad) {
      const res = await cb("lnbc1x", k1, extra);
      assert.equal(res.status, 400, extra.slice(0, 40));
      assert.deepEqual(res.body, { status: "ERROR", reason: "" });
    }
    // The bounds themselves are accepted.
    const phone = await wait();
    const longest = { metadata: "m".repeat(1024), verify: `https://${"v".repeat(504)}` };
    const pending = cb("lnbc1x", k1, `&metadata=${longest.metadata}&verify=${longest.verify}`);
    assert.deepEqual(invoiceOf(await phone.next()), { pr: "lnbc1x", k1, ...longest });
    phone.ws.send(JSON.stringify({ ok: true }));
    assert.deepEqual((await pending).body, { status: "OK" });
  });

  test("the largest callback, its proof percent-encoded as multi-byte UTF-8, is still served", async () => {
    const { k1, cb, wait } = await payment();
    const phone = await wait();
    // The worst case: a 3-byte UTF-8 character is one code unit but 9 bytes once percent-encoded.
    const big = { metadata: "€".repeat(1024), verify: "https://" + "€".repeat(504) };
    const pending = cb("lnbc" + "x".repeat(2044), k1, `&metadata=${encodeURIComponent(big.metadata)}&verify=${encodeURIComponent(big.verify)}`);
    const m = await phone.next();
    assert.equal(m.metadata, big.metadata);
    assert.equal(m.verify, big.verify);
    phone.ws.send(JSON.stringify({ ok: true }));
    assert.deepEqual((await pending).body, { status: "OK" });
  });
});

describe("/wait is refused before the upgrade", () => {
  test("unknown or malformed session → 404", async () => {
    assert.equal((await upgradeStatus(r.base, `/wait/${hex(16)}?t=${hex(16)}`)).status, 404);
    assert.equal((await upgradeStatus(r.base, `/wait/zz?t=${hex(16)}`)).status, 404);
  });

  test("missing or wrong wsToken → 403 (the terminal knows the session, not the token)", async () => {
    const { clear } = await payment();
    for (const q of ["", "?t=", `?t=${hex(16)}`, `?t=${clear.wsToken.slice(1)}`, `?t=${clear.wsToken}&t=${clear.wsToken}`]) {
      const res = await upgradeStatus(r.base, `/wait/${clear.session}${q}`);
      assert.equal(res.status, 403, q);
      assert.deepEqual(JSON.parse(res.body), { status: "ERROR", reason: "" });
    }
    assert.equal((await upgradeStatus(r.base, `/wait/${clear.session}?t=${clear.wsToken.toUpperCase()}`)).status, 101, "token is hex, any case");
  });

  test("a second phone on the same session → 409", async () => {
    const { clear, wait } = await payment();
    const first = await wait();
    const res = await upgradeStatus(r.base, `/wait/${clear.session}?t=${clear.wsToken}`);
    assert.equal(res.status, 409);
    assert.deepEqual(JSON.parse(res.body), { status: "ERROR", reason: "" });
    first.ws.close();
  });
});

describe("pairing", () => {
  test("phone first: it receives {pr,k1}, answers ok, the terminal gets OK at once", async () => {
    const { k1, cb, wait } = await payment();
    const phone = await wait();
    const pending = cb("lnbc1paid");
    assert.deepEqual(invoiceOf(await phone.next()), { pr: "lnbc1paid", k1 });
    phone.ws.send(JSON.stringify({ ok: true }));
    const res = await pending;
    assert.equal(res.status, 200);
    assert.deepEqual(res.body, { status: "OK" });
    assert.ok(res.ms < 500, `${res.ms} ms`);
    assert.deepEqual(await phone.closed, { code: 1000, reason: "" });
  });

  test("terminal first: the invoice is delivered when the phone connects", async () => {
    const { k1, cb, wait } = await payment();
    const pending = cb("lnbc1early");
    await sleep(100);
    const phone = await wait();
    assert.deepEqual(invoiceOf(await phone.next()), { pr: "lnbc1early", k1 });
    phone.ws.send(JSON.stringify({ ok: true }));
    assert.deepEqual((await pending).body, { status: "OK" });
  });

  test("the phone is told what is left of the terminal's wait: all of it at once, less when it connects late", async () => {
    const first = await payment();
    const early = await first.wait();
    const answered = first.cb();
    const { waitMs: whole } = await early.next();
    assert.ok(whole > 800 && whole <= 1000, `${whole} ms`);
    early.ws.send(JSON.stringify({ ok: true }));
    await answered;

    const second = await payment();
    const pending = second.cb();
    await sleep(400);
    const late = await second.wait();
    const { waitMs: left } = await late.next();
    assert.ok(left > 300 && left < 700, `${left} ms`);
    late.ws.send(JSON.stringify({ ok: true }));
    assert.deepEqual((await pending).body, { status: "OK" });
  });

  test("the phone declines → its reason as it wrote it, nothing added (HTTP 200, LUD-03 error)", async () => {
    const declined = r.stats.snapshot()["session.declined"] ?? 0;
    const { cb, wait } = await payment();
    const phone = await wait();
    const pending = cb();
    await phone.next();
    // The cardholder's app writes in its holder's language.
    const reason = "New merchant: the cardholder must approve it in their sattle.me app, then present the card again.";
    phone.ws.send(JSON.stringify({ ok: false, reason }));
    const res = await pending;
    assert.equal(res.status, 200);
    assert.deepEqual(res.body, { status: "ERROR", reason });
    assert.equal(r.stats.snapshot()["session.declined"], declined + 1);
  });

  test("a reason longer than 200 UTF-16 code units is cut at 200, never inside a surrogate pair", async () => {
    for (const [sent, received] of [
      ["insufficient balance" + "!".repeat(300), "insufficient balance" + "!".repeat(180)],
      // 🥐 is two code units, at 199 and 200: the cut would split it, it is left out whole.
      ["x".repeat(199) + "🥐" + "y", "x".repeat(199)],
      ["x".repeat(198) + "🥐" + "y", "x".repeat(198) + "🥐"],
    ] as const) {
      const { cb, wait } = await payment();
      const phone = await wait();
      const pending = cb();
      await phone.next();
      phone.ws.send(JSON.stringify({ ok: false, reason: sent }));
      assert.deepEqual((await pending).body, { status: "ERROR", reason: received });
    }
  });

  test("a decline without a reason, or with one that is not a string → an empty reason", async () => {
    for (const answer of [{ ok: false }, { ok: false, reason: 42 }, { ok: false, reason: null }, { ok: false, reason: ["x"] }]) {
      const { cb, wait } = await payment();
      const phone = await wait();
      const pending = cb();
      await phone.next();
      phone.ws.send(JSON.stringify(answer));
      assert.deepEqual((await pending).body, { status: "ERROR", reason: "" }, JSON.stringify(answer));
    }
  });

  test("garbage from the phone is ignored", async () => {
    const { cb, wait } = await payment();
    const phone = await wait();
    const pending = cb();
    await phone.next();
    for (const m of ["nope", "null", "{}", '{"ok":"yes"}', "[]"]) phone.ws.send(m);
    phone.ws.send(JSON.stringify({ ok: true }));
    assert.deepEqual((await pending).body, { status: "OK" });
  });

  test("the phone disconnects while the terminal waits → an empty reason, counted as disconnected", async () => {
    const disconnected = r.stats.snapshot()["session.disconnected"] ?? 0;
    const { cb, wait } = await payment();
    const phone = await wait();
    const pending = cb();
    await phone.next();
    phone.ws.close(1000, "bye");
    assert.deepEqual((await pending).body, { status: "ERROR", reason: "" });
    assert.equal(r.stats.snapshot()["session.disconnected"], disconnected + 1);
  });

  test("a socket that holds hands the session over: the next one gets the invoice and answers", async () => {
    const handed = r.stats.snapshot()["session.handed_over"] ?? 0;
    const { k1, cb, wait } = await payment();
    const first = await wait();
    const pending = cb();
    assert.deepEqual(invoiceOf(await first.next()), { pr: "lnbc1test", k1 });
    first.ws.send(JSON.stringify({ hold: true }));
    await sleep(20);
    first.ws.close(1000);
    await first.closed;
    await sleep(50);
    assert.equal(r.stats.snapshot()["session.handed_over"], handed + 1);
    // The terminal still waits; the next socket with the token takes the session.
    const second = await wait();
    const message = await second.next();
    assert.deepEqual(invoiceOf(message), { pr: "lnbc1test", k1 });
    assert.ok(message.waitMs < 1000, "what is left of the wait");
    second.ws.send(JSON.stringify({ ok: true }));
    assert.deepEqual((await pending).body, { status: "OK" });
  });

  test("a hold before the terminal's invoice: the next socket gets it when it comes", async () => {
    const { k1, cb, wait } = await payment();
    const first = await wait();
    first.ws.send(JSON.stringify({ hold: true }));
    await sleep(20);
    first.ws.close(1000);
    await first.closed;
    await sleep(20);
    const pending = cb("lnbc1later");
    await sleep(50);
    const second = await wait();
    assert.deepEqual(invoiceOf(await second.next()), { pr: "lnbc1later", k1 });
    second.ws.send(JSON.stringify({ ok: false, reason: "Approve this merchant" }));
    assert.deepEqual((await pending).body, { status: "ERROR", reason: "Approve this merchant" });
  });

  test("a held session nobody takes back ends at the terminal's wait, as a timeout", async () => {
    const timeouts = r.stats.snapshot()["session.timeout"] ?? 0;
    const { cb, wait } = await payment();
    const phone = await wait();
    const pending = cb();
    await phone.next();
    phone.ws.send(JSON.stringify({ hold: true }));
    await sleep(20);
    phone.ws.close(1000);
    const res = await pending;
    assert.deepEqual(res.body, { status: "ERROR", reason: "" });
    assert.ok(res.ms >= 950, `${res.ms} ms: not answered when the held socket closed`);
    assert.equal(r.stats.snapshot()["session.timeout"], timeouts + 1);
  });

  test("a held socket is still the only one: a second socket is refused while it is open", async () => {
    const { cb, wait } = await payment();
    const phone = await wait();
    const pending = cb();
    await phone.next();
    phone.ws.send(JSON.stringify({ hold: true }));
    await sleep(20);
    await assert.rejects(wait());
    // A hold is no answer: the same socket still answers.
    phone.ws.send(JSON.stringify({ ok: true }));
    assert.deepEqual((await pending).body, { status: "OK" });
  });

  test("a handed-over session's packet is offered to its owner again, for the app opened without the notification", async () => {
    const phone = await makePhone(1);
    await enroll(r.base, phone);
    await tap(r.base, phone.cs[0]!);
    const packet = await fetchPacket(r.base, phone);
    const clear = await open(phone.privateKey, packet);
    const first = await connect(r.base, clear.session, clear.wsToken);
    assert.deepEqual((await call(r.base, "GET", "/v1/channel/pending", { secret: phone.secret })).body, { packets: [] }, "taken by the socket");
    first.ws.send(JSON.stringify({ hold: true }));
    await sleep(20);
    first.ws.close(1000);
    await first.closed;
    await sleep(50);
    assert.deepEqual((await call(r.base, "GET", "/v1/channel/pending", { secret: phone.secret })).body, { packets: [packet] });
  });

  test("no phone → an empty reason after waitMs, counted as a timeout", async () => {
    const timeouts = r.stats.snapshot()["session.timeout"] ?? 0;
    const { cb } = await payment();
    const res = await cb();
    assert.equal(res.status, 200);
    assert.deepEqual(res.body, { status: "ERROR", reason: "" });
    assert.equal(r.stats.snapshot()["session.timeout"], timeouts + 1);
    assert.ok(res.ms >= 950 && res.ms < 1500, `${res.ms} ms`);
  });

  test("a second /cb while the first waits → 409; the first still completes", async () => {
    const { cb, wait } = await payment();
    const phone = await wait();
    const first = cb();
    await phone.next();
    const second = await cb();
    assert.equal(second.status, 409);
    assert.deepEqual(second.body, { status: "ERROR", reason: "" });
    phone.ws.send(JSON.stringify({ ok: true }));
    assert.deepEqual((await first).body, { status: "OK" });
  });

  test("a used session refuses everything: /cb → 409, /wait → 409", async () => {
    const { clear, cb, wait } = await payment();
    const phone = await wait();
    const pending = cb();
    await phone.next();
    phone.ws.send(JSON.stringify({ ok: true }));
    await pending;
    assert.equal((await cb()).status, 409);
    const res = await upgradeStatus(r.base, `/wait/${clear.session}?t=${clear.wsToken}`);
    assert.equal(res.status, 409);
    assert.deepEqual(JSON.parse(res.body), { status: "ERROR", reason: "" });
  });

  test("a phone alone is closed when the session expires; /cb then answers 404", async () => {
    const { cb, wait } = await payment();
    const t = performance.now();
    const phone = await wait();
    assert.deepEqual(await phone.closed, { code: 1000, reason: "" });
    const ms = performance.now() - t;
    assert.ok(ms > 1500 && ms < 2600, `${ms} ms`);
    assert.equal((await cb()).status, 404);
  });

  test("the phone may connect late, as long as the terminal still waits (session prolonged by /cb)", async () => {
    const { k1, cb, wait } = await payment();
    await sleep(1500); // 1.5 s of the 2 s session lifetime gone
    const pending = cb();
    await sleep(700); // past the original 2 s: /cb extended the session by waitMs
    const phone = await wait();
    assert.deepEqual(invoiceOf(await phone.next()), { pr: "lnbc1test", k1 });
    phone.ws.send(JSON.stringify({ ok: true }));
    assert.deepEqual((await pending).body, { status: "OK" });
  });
});

describe("shutdown", () => {
  test("a waiting terminal gets an empty reason, counted as restarting; the phone is closed", async () => {
    const s = await start({ waitMs: 5000, sessionTtlMs: 10000 });
    const { cb, wait } = await payment(s);
    const phone = await wait();
    const pending = cb();
    await phone.next();
    const closing = s.stop();
    assert.deepEqual((await pending).body, { status: "ERROR", reason: "" });
    assert.deepEqual(await phone.closed, { code: 1000, reason: "" });
    assert.equal(s.stats.snapshot()["session.restarting"], 1);
    await closing;
  });

  test("while stopping, answers close their connection (a proxy keep-alive must not hold the stop)", async () => {
    const s = await start({ waitMs: 5000, sessionTtlMs: 10000 });
    const { k1, clear } = await payment(s);
    const agent = new Agent({ keepAlive: true });
    const answer = new Promise<{ body: string; connection?: string }>((resolve, reject) => {
      httpGet(`${s.base}/cb/${clear.session}?k1=${k1}&pr=lnbc1x`, { agent }, (res) => {
        let body = "";
        res.on("data", (d) => (body += d));
        res.on("end", () => resolve({ body, connection: res.headers.connection }));
      }).on("error", reject);
    });
    await sleep(100);
    const t = performance.now();
    await s.stop();
    const res = await answer;
    assert.deepEqual(JSON.parse(res.body), { status: "ERROR", reason: "" });
    assert.equal(res.connection, "close");
    assert.ok(performance.now() - t < 1000, "stopped without waiting for the idle keep-alive connection");
    agent.destroy();
  });
});
