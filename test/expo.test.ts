// Expo Push: the message sent on a tap, tickets, receipts, DeviceNotRegistered, retries — against a
// fake Expo on 127.0.0.1.
import { after, before, describe, test } from "node:test";
import assert from "node:assert/strict";
import { call, connect, enroll, entries, fetchPacket, invoiceOf, makePhone, open, sealToken, sessionOf, sleep, start, type Started, tap } from "./helpers.ts";
import { createExpo, wakeMessage } from "../src/expo.ts";
import { createStats } from "../src/stats.ts";
import { seal } from "../src/crypto.ts";

let r: Started;
before(async () => (r = await start()));
after(() => r.stop());

/** Captures what the relay writes to its log while `fn` runs. */
async function captureLog(fn: () => Promise<void>): Promise<string> {
  const lines: string[] = [];
  const orig = console.log;
  console.log = (...a: unknown[]) => void lines.push(a.map(String).join(" "));
  try {
    await fn();
  } finally {
    console.log = orig;
  }
  return lines.join("\n");
}

describe("the wake-up notification", () => {
  test("one tap → one POST /send: the documented fields, no access token, a packet only the phone opens", async () => {
    const phone = await makePhone(1);
    await enroll(r.base, phone);
    const before = r.fake.sends().length;
    const w = await tap(r.base, phone.cs[0]!);
    const sends = await r.fake.waitFor("/send", before + 1);
    const req = sends.at(-1)!;
    assert.equal(req.headers["content-type"], "application/json");
    assert.equal(req.headers.accept, "application/json");
    assert.equal(req.headers.authorization, undefined, "no Expo access token");
    assert.ok(Array.isArray(req.body) && req.body.length === 1);
    const m = req.body[0];
    assert.deepEqual(Object.keys(m).sort(), ["data", "mutableContent", "priority", "sound", "title", "to", "ttl"]);
    assert.equal(m.to, phone.pushToken);
    assert.equal(m.title, "sattle.me");
    assert.equal(m.mutableContent, true, "the app's extension writes the text in its holder's language");
    assert.equal(m.priority, "high");
    assert.equal(m.ttl, 30);
    assert.equal(m.sound, "default");
    assert.deepEqual(Object.keys(m.data), ["cr"]);
    const clear = await open(phone.privateKey, m.data.cr);
    assert.equal(clear.session, sessionOf(w.body.callback));
    assert.ok(Buffer.byteLength(req.raw) < 4096, `${Buffer.byteLength(req.raw)} bytes`);
  });

  test("the terminal is never kept waiting by Expo", async () => {
    const phone = await makePhone(1);
    await enroll(r.base, phone);
    const prev = r.fake.state.onSend;
    r.fake.state.onSend = () => ({ status: 200, body: { data: [{ status: "ok", id: "slow" }] }, delayMs: 1500 });
    try {
      const t = performance.now();
      const w = await tap(r.base, phone.cs[0]!);
      assert.equal(w.status, 200);
      assert.ok(performance.now() - t < 500, `${performance.now() - t} ms`);
      // Open-app mode does not wait for Expo either.
      await fetchPacket(r.base, phone);
    } finally {
      r.fake.state.onSend = prev;
    }
  });

  test("the largest message (PUBLIC_HOST of 253 characters, longest token) stays under 4 KiB, a tap's or a pay link's", async () => {
    const host = Array.from({ length: 4 }, () => "a".repeat(63)).join(".").slice(0, 253);
    const { publicKey } = await crypto.subtle.generateKey({ name: "ECDH", namedCurve: "P-256" }, true, ["deriveBits"]);
    const pk = new Uint8Array(await crypto.subtle.exportKey("raw", publicKey));
    for (const plaintext of [
      JSON.stringify({ p: "F".repeat(32), c: "F".repeat(16), session: "f".repeat(32), wsToken: "f".repeat(32), relay: host }),
      JSON.stringify({ kind: "pay", channel: "f".repeat(64), session: "f".repeat(32), wsToken: "f".repeat(32), relay: host }),
    ]) {
      const body = JSON.stringify([wakeMessage(`ExponentPushToken[${"x".repeat(256)}]`, await seal(pk, plaintext))]);
      assert.ok(Buffer.byteLength(body) < 4096, `${Buffer.byteLength(body)} bytes`);
    }
  });
});

describe("DeviceNotRegistered", () => {
  test("in the ticket: pushes stop, taps still work in open-app mode, new sealed tokens restore pushes", async () => {
    const phone = await makePhone(3);
    await enroll(r.base, phone);
    const prev = r.fake.state.onSend;
    r.fake.state.onSend = () => ({ status: 200, body: { data: [{ status: "error", message: `"${phone.pushToken}" is not a registered push notification recipient`, details: { error: "DeviceNotRegistered" } }] } });
    try {
      const n = r.fake.sends().length;
      await tap(r.base, phone.cs[0]!);
      await r.fake.waitFor("/send", n + 1);
      await sleep(50);
    } finally {
      r.fake.state.onSend = prev;
    }
    const n = r.fake.sends().length;
    assert.equal((await tap(r.base, phone.cs[1]!)).status, 200);
    await sleep(200);
    assert.equal(r.fake.sends().length, n, "no push to an unregistered token");
    assert.equal((await call(r.base, "GET", "/v1/channel/pending", { secret: phone.secret })).body.packets.length, 2);
    const res = await call(r.base, "PATCH", "/v1/channel/hashes", { secret: phone.secret, body: { hashes: await entries(phone, phone.cs.slice(2), "ExponentPushToken[renewed]") } });
    assert.equal(res.body.updated, 1);
    await tap(r.base, phone.cs[2]!);
    const sends = await r.fake.waitFor("/send", n + 1);
    assert.equal(sends.at(-1)!.body[0].to, "ExponentPushToken[renewed]");
  });

  test("in a receipt: fetched in batches once tickets are old enough, then pushes stop", async () => {
    const s = await start({}, { expo: { receiptDelayMs: 300, receiptIntervalMs: 100 } });
    try {
      const phone = await makePhone(3);
      await enroll(s.base, phone);
      s.fake.state.onSend = () => ({ status: 200, body: { data: [{ status: "ok", id: "ticket-1" }] } });
      s.fake.state.onReceipts = (ids) => ({ status: 200, body: { data: Object.fromEntries(ids.map((id) => [id, { status: "error", message: "x", details: { error: "DeviceNotRegistered" } }])) } });
      await tap(s.base, phone.cs[0]!);
      await s.fake.waitFor("/send");
      await sleep(150);
      assert.equal(s.fake.requests.filter((x) => x.path === "/getReceipts").length, 0, "not before receiptDelay");
      const receipts = await s.fake.waitFor("/getReceipts");
      assert.deepEqual(receipts[0]!.body, { ids: ["ticket-1"] });
      await sleep(50);
      assert.equal(s.expo.pendingReceipts, 0);
      await tap(s.base, phone.cs[1]!);
      await sleep(200);
      assert.equal(s.fake.sends().length, 1, "pushes stopped");
    } finally {
      await s.stop();
    }
  });

  test("a late receipt does not stop pushes once the phone has sent new sealed tokens", async () => {
    const s = await start({}, { expo: { receiptDelayMs: 200, receiptIntervalMs: 50 } });
    try {
      const phone = await makePhone(3);
      await enroll(s.base, phone);
      s.fake.state.onReceipts = (ids) => ({ status: 200, body: { data: Object.fromEntries(ids.map((id) => [id, { status: "error", details: { error: "DeviceNotRegistered" } }])) } });
      await tap(s.base, phone.cs[0]!);
      await s.fake.waitFor("/send");
      await call(s.base, "PATCH", "/v1/channel/hashes", { secret: phone.secret, body: { hashes: await entries(phone, phone.cs, "ExponentPushToken[new]") } });
      await s.fake.waitFor("/getReceipts");
      await sleep(50);
      await tap(s.base, phone.cs[1]!);
      const sends = await s.fake.waitFor("/send", 2);
      assert.equal(sends[1]!.body[0].to, "ExponentPushToken[new]");
    } finally {
      await s.stop();
    }
  });

  test("a late receipt for a deleted channel does not stop pushes of the channel recreated with the same secret", async () => {
    const s = await start({}, { expo: { receiptDelayMs: 200, receiptIntervalMs: 50 } });
    try {
      const phone = await makePhone(3);
      await enroll(s.base, phone);
      s.fake.state.onReceipts = (ids) => ({ status: 200, body: { data: Object.fromEntries(ids.map((id) => [id, { status: "error", details: { error: "DeviceNotRegistered" } }])) } });
      await tap(s.base, phone.cs[0]!);
      await s.fake.waitFor("/send");
      // Start over: same secret, same number of uploads, a new token.
      await call(s.base, "DELETE", "/v1/channel", { secret: phone.secret });
      phone.pushToken = "ExponentPushToken[recreated]";
      await enroll(s.base, phone);
      await s.fake.waitFor("/getReceipts");
      await sleep(50);
      await tap(s.base, phone.cs[1]!);
      const sends = await s.fake.waitFor("/send", 2);
      assert.equal(sends[1]!.body[0].to, "ExponentPushToken[recreated]");
    } finally {
      await s.stop();
    }
  });

  test("other errors never stop pushes", async () => {
    const phone = await makePhone(2);
    await enroll(r.base, phone);
    const prev = r.fake.state.onSend;
    r.fake.state.onSend = () => ({ status: 200, body: { data: [{ status: "error", details: { error: "MessageRateExceeded" } }] } });
    try {
      const n = r.fake.sends().length;
      await tap(r.base, phone.cs[0]!);
      await r.fake.waitFor("/send", n + 1);
    } finally {
      r.fake.state.onSend = prev;
    }
    const n = r.fake.sends().length;
    await tap(r.base, phone.cs[1]!);
    await r.fake.waitFor("/send", n + 1);
  });
});

describe("failures", () => {
  test("Expo unreachable (gone, blocked): taps still work and the payment completes in open-app mode", async () => {
    const s = await start({}, { expo: { baseUrl: "http://127.0.0.1:1" } }); // nothing listens on port 1
    try {
      const phone = await makePhone(1);
      await enroll(s.base, phone);
      const t = performance.now();
      const w = await tap(s.base, phone.cs[0]!);
      assert.equal(w.status, 200);
      assert.ok(performance.now() - t < 500, "the terminal is answered at once");
      const clear = await open(phone.privateKey, await fetchPacket(s.base, phone));
      const ws = await connect(s.base, clear.session, clear.wsToken);
      const pending = call(s.base, "GET", `/cb/${clear.session}?k1=${w.body.k1}&pr=lnbc1offline`);
      assert.deepEqual(invoiceOf(await ws.next()), { pr: "lnbc1offline", k1: w.body.k1 });
      ws.ws.send(JSON.stringify({ ok: true }));
      assert.deepEqual((await pending).body, { status: "OK" });
      await sleep(200); // first attempt + 2 retries, all refused
      assert.equal(s.stats.snapshot()["push.network_error"], 1);
    } finally {
      await captureLog(() => s.stop()); // keeps the flushed counters out of the test output
    }
  });

  /** An Expo client alone, with its counters, against the shared fake. */
  const client = () => {
    const stats = createStats();
    const gone: number[] = [];
    const expo = createExpo({ stats, baseUrl: r.fake.url, retryDelaysMs: [10, 20], onUnregistered: (_c, epoch) => void gone.push(epoch) });
    return { stats, expo, gone };
  };
  const packet = { epk: "e", iv: "i", ct: "c" };

  test("5xx, 429 and dropped connections are retried twice, then counted", async () => {
    const prev = r.fake.state.onSend;
    const script: ("drop" | number)[] = [503, 429, "drop"];
    let i = 0;
    r.fake.state.onSend = () => {
      const step = script[i++];
      if (step === undefined) return { status: 200, body: { data: [{ status: "ok", id: "t" }] } };
      return step === "drop" ? "drop" : { status: step, body: {} };
    };
    try {
      const { stats, expo } = client();
      await expo.notify(Buffer.alloc(32), 1, "ExponentPushToken[a]", packet);
      assert.equal(i, 3, "first attempt + 2 retries");
      assert.deepEqual(stats.snapshot(), { "push.network_error": 1 });
      i = 1; // 429, drop, then ok
      await expo.notify(Buffer.alloc(32), 1, "ExponentPushToken[a]", packet);
      assert.equal(stats.snapshot()["push.ok"], 1);
      await expo.stop();
    } finally {
      r.fake.state.onSend = prev;
    }
  });

  test("a 400 is not retried; UNAUTHORIZED (enhanced push security) is explained once in the log", async () => {
    const prev = r.fake.state.onSend;
    let calls = 0;
    r.fake.state.onSend = () => {
      calls++;
      return { status: 401, body: { errors: [{ code: "UNAUTHORIZED", message: "secret ExponentPushToken[a] mention" }] } };
    };
    try {
      const { stats, expo, gone } = client();
      const out = await captureLog(async () => {
        await expo.notify(Buffer.alloc(32), 1, "ExponentPushToken[a]", packet);
        await expo.notify(Buffer.alloc(32), 1, "ExponentPushToken[a]", packet);
      });
      assert.equal(calls, 2);
      assert.deepEqual(stats.snapshot(), { "push.UNAUTHORIZED": 2 });
      assert.equal(out.split("\n").filter((l) => l.includes("enhanced push security")).length, 1);
      assert.ok(!out.includes("ExponentPushToken"), "never the token");
      assert.deepEqual(gone, []);
      await expo.stop();
    } finally {
      r.fake.state.onSend = prev;
    }
  });

  test("a full tap → push → receipt cycle logs no token, packet, session or k1", async () => {
    const s = await start({}, { expo: { receiptDelayMs: 0, receiptIntervalMs: 50 } });
    const phone = await makePhone(1);
    let w: Awaited<ReturnType<typeof tap>> | undefined;
    const out = await captureLog(async () => {
      await enroll(s.base, phone);
      s.fake.state.onReceipts = (ids) => ({ status: 200, body: { data: Object.fromEntries(ids.map((id) => [id, { status: "error", message: phone.pushToken, details: { error: "DeviceNotRegistered" } }])) } });
      w = await tap(s.base, phone.cs[0]!);
      await s.fake.waitFor("/getReceipts");
      await s.stop(); // flushes the counters
    });
    const cr = s.fake.sends()[0]!.body[0].data.cr;
    for (const secret of [phone.pushToken, phone.secret, cr.ct, cr.epk, sessionOf(w!.body.callback), w!.body.k1]) {
      assert.ok(!out.includes(secret), `log contains ${secret.slice(0, 12)}…`);
    }
    assert.match(out, /"push\.ok":1/);
    assert.match(out, /"receipt\.DeviceNotRegistered":1/);
  });

  test("stopping waits for a notification in flight", async () => {
    const s = await start();
    const phone = await makePhone(1);
    await enroll(s.base, phone);
    s.fake.state.onSend = () => ({ status: 200, body: { data: [{ status: "ok", id: "x" }] }, delayMs: 300 });
    await tap(s.base, phone.cs[0]!);
    await s.fake.waitFor("/send");
    // The counters are flushed last by stop(): the answer from Expo arrived before.
    const out = await captureLog(() => s.stop());
    assert.match(out, /"push\.ok":1/);
  });
});
