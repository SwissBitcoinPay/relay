// Abuse limits without identity, inactive channel purge, the reserved proof of work, and privacy:
// what the relay writes to its log and to its database.
import { describe, test } from "node:test";
import assert from "node:assert/strict";
import { createHash, randomBytes } from "node:crypto";
import { mkdtempSync, readFileSync, readdirSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { b64url, call, connect, type Started, enroll, fetchPacket, fingerprint, hex, makePhone, open, sleep, start, tap, type Phone } from "./helpers.ts";
import { clientUnit } from "../src/limits.ts";
import { POW_PREFIX } from "../src/crypto.ts";

// A mutable clock shared by the relay's limits and its database.
function makeClock() {
  const c = { t: Date.UTC(2026, 0, 1, 12), now: () => c.t };
  return c;
}

/** Resolves once `n` terminals wait on /cb (or rejects after 3 s): no guess at a runner's speed. */
async function waitingAt(r: Started, n: number) {
  const deadline = Date.now() + 3000;
  while (r.sessions.terminalsWaiting < n) {
    if (Date.now() > deadline) throw new Error(`${n} terminals never waited`);
    await sleep(10);
  }
}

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

describe("limits per client address", () => {
  test("every /v1/channel* request counts; beyond the limit → 429 with Retry-After; other routes are not limited", async () => {
    const c = makeClock();
    const r = await start({ rateChannelPerMinute: 5 }, { now: c.now });
    try {
      const phone = await makePhone(1);
      for (let i = 0; i < 5; i++) assert.notEqual((await call(r.base, "GET", "/v1/channel", { secret: phone.secret })).status, 429);
      const res = await call(r.base, "PUT", "/v1/channel", { secret: phone.secret, body: { pubkey: phone.pubkey } });
      assert.equal(res.status, 429);
      assert.deepEqual(res.body, { status: "ERROR", reason: "" });
      assert.ok(Number(res.headers.get("retry-after")) >= 1);
      assert.equal((await call(r.base, "GET", "/v1/channel", { secret: hex(32) })).status, 429, "whatever the secret");
      assert.equal((await call(r.base, "GET", "/v1/info")).status, 200);
      assert.equal((await call(r.base, "GET", `/w?p=${hex(16)}&c=${hex(8)}`)).status, 404);
      c.t += 60_000;
      assert.equal((await call(r.base, "GET", "/v1/channel", { secret: phone.secret })).status, 404, "a new window");
    } finally {
      await r.stop();
    }
  });

  test("a percent-encoded path counts as the route it reaches (/v1/%63hannel is /v1/channel)", async () => {
    const r = await start({ rateChannelPerMinute: 3 });
    try {
      const phone = await makePhone(1);
      assert.equal((await call(r.base, "PUT", "/v1/%63hannel", { secret: phone.secret, body: { pubkey: phone.pubkey } })).status, 201, "routed");
      assert.equal((await call(r.base, "GET", "/v1/channel/%70ending", { secret: phone.secret })).status, 200, "routed");
      assert.equal((await call(r.base, "GET", "/v1/%63hannel", { secret: phone.secret })).status, 200, "routed");
      const beyond = [
        ["GET", "/v1/%63hannel"],
        ["GET", "/v1/channel/%70ending"],
        ["POST", "/v1/%63%68annel/hashes"],
        ["GET", "/v1/channel"],
      ] as const;
      for (const [method, path] of beyond) {
        const res = await call(r.base, method, path, { secret: phone.secret, body: method === "POST" ? { hashes: [{ h: phone.hashes[0] }] } : undefined });
        assert.equal(res.status, 429, path);
      }
      assert.equal(r.stats.snapshot()["limited.address"], beyond.length);
    } finally {
      await r.stop();
    }
  });

  test("X-Forwarded-For is ignored unless the proxy is trusted (TRUST_PROXY)", async () => {
    const direct = await start({ rateChannelPerMinute: 2 });
    try {
      for (let i = 0; i < 2; i++) await call(direct.base, "GET", "/v1/channel", { secret: hex(32), headers: { "x-forwarded-for": `198.51.100.${i}` } });
      const res = await call(direct.base, "GET", "/v1/channel", { secret: hex(32), headers: { "x-forwarded-for": "198.51.100.99" } });
      assert.equal(res.status, 429, "a client cannot dodge the limit with a forged header");
    } finally {
      await direct.stop();
    }
    const behindProxy = await start({ rateChannelPerMinute: 2, trustProxy: "loopback" });
    try {
      const ask = (ip: string) => call(behindProxy.base, "GET", "/v1/channel", { secret: hex(32), headers: { "x-forwarded-for": ip } });
      assert.equal((await ask("198.51.100.1")).status, 404);
      assert.equal((await ask("198.51.100.1")).status, 404);
      assert.equal((await ask("198.51.100.1")).status, 429);
      assert.equal((await ask("198.51.100.2")).status, 404, "another client behind the proxy");
      assert.equal((await ask("2001:db8:1:2::1")).status, 404);
      assert.equal((await ask("2001:db8:1:2:ffff::2")).status, 404);
      assert.equal((await ask("2001:db8:1:2:aaaa:bbbb:cccc:dddd")).status, 429, "same IPv6 /64");
    } finally {
      await behindProxy.stop();
    }
  });

  test("IPv6 addresses are limited by /64, IPv4-mapped addresses as IPv4", () => {
    assert.equal(clientUnit("203.0.113.7"), "203.0.113.7");
    assert.equal(clientUnit("::ffff:203.0.113.7"), "203.0.113.7");
    assert.equal(clientUnit("2001:db8:1:2::1"), "2001:db8:1:2::/64");
    assert.equal(clientUnit("2001:0db8:0001:0002:ffff:ffff:ffff:ffff"), "2001:db8:1:2::/64");
    assert.equal(clientUnit("2001:db8::1"), "2001:db8:0:0::/64");
    assert.equal(clientUnit("::1"), "0:0:0:0::/64");
  });

  test("channel creations per address are limited separately; replacing a channel is not a creation", async () => {
    const r = await start({ rateCreatePerHour: 2 });
    try {
      const phones = [await makePhone(), await makePhone(), await makePhone()];
      const put = (p: Phone) => call(r.base, "PUT", "/v1/channel", { secret: p.secret, body: { pubkey: p.pubkey } });
      assert.equal((await put(phones[0]!)).status, 201);
      assert.equal((await put(phones[1]!)).status, 201);
      const third = await put(phones[2]!);
      assert.equal(third.status, 429);
      assert.ok(Number(third.headers.get("retry-after")) > 60);
      assert.equal((await put(phones[0]!)).status, 200, "replacement still allowed");
      assert.equal((await call(r.base, "GET", "/v1/channel", { secret: phones[2]!.secret })).status, 404, "not created");
    } finally {
      await r.stop();
    }
  });
});

describe("limits per channel and per request", () => {
  test("more than 10 taps a minute on one channel → 429 too many taps, nothing erased", async () => {
    const c = makeClock();
    const r = await start({}, { now: c.now });
    try {
      const phone = await makePhone(12);
      await enroll(r.base, phone);
      for (let i = 0; i < 10; i++) assert.equal((await tap(r.base, phone.cs[i]!)).status, 200, `tap ${i}`);
      const res = await tap(r.base, phone.cs[10]!);
      assert.equal(res.status, 429);
      assert.deepEqual(res.body, { status: "ERROR", reason: "" });
      assert.equal((await call(r.base, "GET", "/v1/channel", { secret: phone.secret })).body.pending, 2, "the refused tap is still pending");
      const other = await makePhone(1);
      await enroll(r.base, other);
      assert.equal((await tap(r.base, other.cs[0]!)).status, 200, "other channels are not affected");
      c.t += 60_000;
      assert.equal((await tap(r.base, phone.cs[10]!)).status, 200, "the same tap, a minute later");
    } finally {
      await r.stop();
    }
  });

  test("more than RATE_TAP_PER_MINUTE taps from one address → 429, nothing erased, other addresses unaffected", async () => {
    const c = makeClock();
    const r = await start({ rateTapPerMinute: 3, trustProxy: "loopback" }, { now: c.now });
    try {
      const phone = await makePhone(5);
      await enroll(r.base, phone);
      const from = (ip: string, card: Uint8Array | null) =>
        call(r.base, "GET", card ? `/w?p=${hex(16)}&c=${Buffer.from(card).toString("hex")}` : "/w?p=nope", { headers: { "x-forwarded-for": ip } });
      assert.equal((await from("198.51.100.1", null)).status, 400, "a malformed tap counts too");
      assert.equal((await from("198.51.100.1", phone.cs[0]!)).status, 200);
      assert.equal((await from("198.51.100.1", phone.cs[1]!)).status, 200);
      const refused = await from("198.51.100.1", phone.cs[2]!);
      assert.equal(refused.status, 429);
      assert.deepEqual(refused.body, { status: "ERROR", reason: "" });
      assert.ok(Number(refused.headers.get("retry-after")) >= 1);
      assert.equal((await call(r.base, "GET", "/v1/channel", { secret: phone.secret })).body.pending, 3, "the refused tap is still pending");
      assert.equal((await from("198.51.100.2", phone.cs[2]!)).status, 200, "another address");
      c.t += 60_000;
      assert.equal((await from("198.51.100.1", phone.cs[3]!)).status, 200, "the same address, a minute later");
    } finally {
      await r.stop();
    }
  });

  test("more than maxWaiting terminals waiting at once → 503 busy, the session untouched; a settled wait frees its place", async () => {
    const r = await start({ maxWaiting: 1, waitMs: 300 });
    try {
      const phone = await makePhone(2);
      await enroll(r.base, phone);
      const cb = async (card: Uint8Array) => {
        const w = await tap(r.base, card);
        const session = w.body.callback.split("/cb/")[1];
        return { session, go: () => call(r.base, "GET", `/cb/${session}?k1=${w.body.k1}&pr=lnbc1x`) };
      };
      const a = await cb(phone.cs[0]!);
      const b = await cb(phone.cs[1]!);
      const first = a.go(); // no phone: it waits until waitMs
      await sleep(50);
      const busy = await b.go();
      assert.equal(busy.status, 503);
      assert.deepEqual(busy.body, { status: "ERROR", reason: "" });
      assert.deepEqual((await first).body, { status: "ERROR", reason: "" });
      // The refused session was left as it was: the same call now goes through to its phone.
      const packets = (await call(r.base, "GET", "/v1/channel/pending", { secret: phone.secret })).body.packets;
      const clear = await Promise.all(packets.map((p: any) => open(phone.privateKey, p)));
      const mine = clear.find((x) => x.session === b.session)!;
      const ws = await connect(r.base, mine.session, mine.wsToken);
      const second = b.go();
      // Raced with the terminal's answer: a place never freed fails here instead of hanging.
      assert.equal((await Promise.race([ws.next(), second])).pr, "lnbc1x");
      ws.ws.send(JSON.stringify({ ok: true }));
      assert.deepEqual((await second).body, { status: "OK" });
    } finally {
      await r.stop();
    }
  });

  test("at most 3 terminals wait on /cb for one channel: beyond → 503, the session untouched; other channels unaffected", async () => {
    const r = await start({ waitMs: 2000 });
    try {
      const phone = await makePhone(5);
      await enroll(r.base, phone);
      const cb = async (relay: Started, card: Uint8Array, headers: Record<string, string> = {}) => {
        const w = await tap(relay.base, card);
        return () => call(relay.base, "GET", `/cb/${w.body.callback.split("/cb/")[1]}?k1=${w.body.k1}&pr=lnbc1x`, { headers });
      };
      const calls = [];
      for (let i = 0; i < 4; i++) calls.push(await cb(r, phone.cs[i]!));
      const waiting = calls.slice(0, 3).map((go) => go()); // no phone: each waits until waitMs
      await waitingAt(r, 3);
      const busy = await calls[3]!();
      assert.equal(busy.status, 503);
      assert.deepEqual(busy.body, { status: "ERROR", reason: "" });
      assert.equal(r.stats.snapshot()["cb.busy_channel"], 1);
      const other = await makePhone(1);
      await enroll(r.base, other);
      const elsewhere = (await cb(r, other.cs[0]!))();
      await Promise.all(waiting);
      assert.deepEqual((await elsewhere).body, { status: "ERROR", reason: "" }, "waited, not refused");
      assert.equal(r.stats.snapshot()["cb.busy_channel"], 1);
      // The places freed, the refused session goes through.
      assert.deepEqual((await calls[3]!()).body, { status: "ERROR", reason: "" });
      assert.equal(r.stats.snapshot()["cb.busy_channel"], 1);
    } finally {
      await r.stop();
    }
  });

  test("terminals waiting on /cb from one address are capped (WAITING_MAX_PER_ADDRESS): beyond → 503; other addresses unaffected", async () => {
    const r = await start({ waitMs: 2000, maxWaitingPerAddress: 1, trustProxy: "loopback" });
    try {
      const phones = [await makePhone(1), await makePhone(1), await makePhone(1)];
      const sessions = [];
      for (const p of phones) {
        await enroll(r.base, p);
        const w = await tap(r.base, p.cs[0]!);
        sessions.push((ip: string) => call(r.base, "GET", `/cb/${w.body.callback.split("/cb/")[1]}?k1=${w.body.k1}&pr=lnbc1x`, { headers: { "x-forwarded-for": ip } }));
      }
      const first = sessions[0]!("198.51.100.1");
      await waitingAt(r, 1);
      const busy = await sessions[1]!("198.51.100.1");
      assert.equal(busy.status, 503);
      assert.equal(r.stats.snapshot()["cb.busy_address"], 1);
      const sameV6 = sessions[1]!("2001:db8:1:2::1");
      await waitingAt(r, 2);
      assert.equal((await sessions[2]!("2001:db8:1:2::ffff")).status, 503, "same IPv6 /64");
      assert.deepEqual((await first).body, { status: "ERROR", reason: "" });
      assert.deepEqual((await sameV6).body, { status: "ERROR", reason: "" }, "another address waits");
    } finally {
      await r.stop();
    }
  });

  test("hashes bodies are capped at 512 KiB (1024 entries with the longest sealed tokens fit), others at 32 KiB", async () => {
    const r = await start();
    try {
      const phone = await makePhone(0);
      await enroll(r.base, phone);
      const full = Array.from({ length: 1024 }, () => ({ h: fingerprint(randomBytes(8)), t: b64url(randomBytes(328)) }));
      assert.equal((await call(r.base, "POST", "/v1/channel/hashes", { secret: phone.secret, body: { hashes: full } })).status, 200);
      const res = await call(r.base, "POST", "/v1/channel/hashes", { secret: phone.secret, raw: JSON.stringify({ hashes: full, pad: "x".repeat(80_000) }) });
      assert.equal(res.status, 413);
      assert.deepEqual(res.body, { status: "ERROR", reason: "" });
      // Every other route, unknown paths included (their body is parsed before the 404), keeps 32 KiB.
      const pad = JSON.stringify({ pubkey: phone.pubkey, pad: "x".repeat(40_000) });
      assert.equal((await call(r.base, "PUT", "/v1/channel", { secret: phone.secret, raw: pad })).status, 413);
      assert.equal((await call(r.base, "POST", "/nowhere", { raw: pad })).status, 413);
    } finally {
      await r.stop();
    }
  });

  test("a WebSocket message above 4 KiB closes the phone's socket", async () => {
    const r = await start();
    try {
      const phone = await makePhone(1);
      await enroll(r.base, phone);
      const w = await tap(r.base, phone.cs[0]!);
      const clear = await open(phone.privateKey, await fetchPacket(r.base, phone));
      const ws = await connect(r.base, clear.session, clear.wsToken);
      const pending = call(r.base, "GET", `/cb/${clear.session}?k1=${w.body.k1}&pr=lnbc1x`);
      await ws.next();
      ws.ws.send(JSON.stringify({ ok: false, reason: "x".repeat(5000) }));
      assert.equal((await ws.closed).code, 1009);
      assert.deepEqual((await pending).body, { status: "ERROR", reason: "" });
    } finally {
      await r.stop();
    }
  });
});

describe("inactive channels", () => {
  test("erased after 3 years (1,095 days) without tap or update; a read is not activity", async () => {
    const c = makeClock();
    const r = await start({}, { now: c.now });
    try {
      const idle = await makePhone(2);
      const tapped = await makePhone(2);
      const refilled = await makePhone(0);
      for (const p of [idle, tapped, refilled]) await enroll(r.base, p);
      c.t += 200 * 86_400_000;
      await tap(r.base, tapped.cs[0]!);
      await call(r.base, "POST", "/v1/channel/hashes", { secret: refilled.secret, body: { hashes: [{ h: fingerprint(randomBytes(8)) }] } });
      c.t += 895 * 86_400_000; // day 1095 for idle
      r.purge();
      assert.equal((await call(r.base, "GET", "/v1/channel", { secret: idle.secret })).status, 200, "1095 days: kept");
      c.t += 86_400_000; // day 1096
      r.purge();
      assert.equal((await call(r.base, "GET", "/v1/channel", { secret: idle.secret })).status, 404, "erased");
      assert.equal((await tap(r.base, idle.cs[1]!)).status, 404, "with its fingerprints");
      assert.equal((await call(r.base, "GET", "/v1/channel", { secret: tapped.secret })).status, 200);
      assert.equal((await call(r.base, "GET", "/v1/channel", { secret: refilled.secret })).status, 200);
      c.t += 200 * 86_400_000; // day 1296: reads only since day 200, 1096 days ago
      r.purge();
      assert.equal((await call(r.base, "GET", "/v1/channel", { secret: tapped.secret })).status, 404);
      assert.equal(r.db.state(Buffer.alloc(32)), undefined);
    } finally {
      await r.stop();
    }
  });
});

describe("proof of work (reserved, off by default)", () => {
  const digest = (secret: string, nonce: string) =>
    createHash("sha256").update(POW_PREFIX).update(createHash("sha256").update(Buffer.from(secret, "hex")).digest()).update(Buffer.from(nonce, "hex")).digest();
  const valid = (secret: string, nonce: string, bits: number) => digest(secret, nonce).readUInt32BE(0) >>> (32 - bits) === 0;
  const find = (secret: string, bits: number, want: boolean) => {
    for (;;) {
      const nonce = hex(16);
      if (valid(secret, nonce, bits) === want) return nonce;
    }
  };

  test("off: /v1/info is exactly {protocol, version, listen} and no nonce is asked", async () => {
    const r = await start();
    try {
      assert.deepEqual(Object.keys((await call(r.base, "GET", "/v1/info")).body).sort(), ["handOver", "listen", "payLink", "protocol", "version"]);
    } finally {
      await r.stop();
    }
  });

  test("on (CHANNEL_POW_BITS=10): advertised, required to create, not to replace", async () => {
    const r = await start({ powBits: 10 });
    try {
      assert.equal((await call(r.base, "GET", "/v1/info")).body.powBits, 10);
      const phone = await makePhone();
      const body = { pubkey: phone.pubkey };
      const put = (nonce?: string) => call(r.base, "PUT", "/v1/channel", { secret: phone.secret, body, headers: nonce ? { "x-pow-nonce": nonce } : {} });
      assert.equal((await put()).status, 400);
      assert.equal((await put("zz")).status, 400, "malformed");
      assert.equal((await put(find(phone.secret, 10, false))).status, 400, "not a solution");
      let elsewhere = find(hex(32), 10, true);
      while (valid(phone.secret, elsewhere, 10)) elsewhere = find(hex(32), 10, true);
      assert.equal((await put(elsewhere)).status, 400, "a solution for another channel");
      const ok = await put(find(phone.secret, 10, true));
      assert.equal(ok.status, 201);
      assert.equal((await put()).status, 200);
    } finally {
      await r.stop();
    }
  });
});

describe("privacy", () => {
  test("neither the log nor the database file holds an address, secret, push token, packet, session, k1, invoice, payee proof, p, c, pay link, amount or reason", async () => {
    const dir = mkdtempSync(join(tmpdir(), "relay-"));
    const secrets: string[] = [];
    let r: Awaited<ReturnType<typeof start>> | undefined;
    const out = await captureLog(async () => {
      r = await start({ dbPath: join(dir, "relay.sqlite"), rateChannelPerMinute: 30, trustProxy: "loopback" });
      const phone = await makePhone(6);
      await enroll(r.base, phone);
      await call(r.base, "PUT", "/v1/channel", { secret: phone.secret, body: { pubkey: phone.pubkey, pay: true } });
      secrets.push(phone.secret, phone.pushToken, "203.0.113.77", "127.0.0.1");
      await call(r.base, "GET", "/v1/channel", { secret: phone.secret, headers: { "x-forwarded-for": "203.0.113.77" } });
      for (let i = 0; i < 3; i++) {
        const p = hex(16).toUpperCase();
        const w = await tap(r.base, phone.cs[i]!, p);
        const packet = await fetchPacket(r.base, phone);
        const clear = await open(phone.privateKey, packet);
        const pr = `lnbc${hex(20)}`;
        // Hex needles: they read the same decoded or percent-encoded, so a logged query string is caught too.
        const [shop, address, verifyId] = [hex(8), hex(8), hex(32)];
        const metadata = `[["text/plain","Shop ${shop}"],["text/identifier","sbp${address}@breez.tips"]]`;
        const verify = `https://breez.tips/lnurlp/verify/${verifyId}`;
        secrets.push(p, clear.c, clear.session, clear.wsToken, w.body.k1, pr, shop, address, verifyId, packet.ct, packet.epk, w.body.payLink.split("/p/")[1]);
        const ws = await connect(r.base, clear.session, clear.wsToken);
        const proof = `&metadata=${encodeURIComponent(metadata)}&verify=${encodeURIComponent(verify)}`;
        const pending = call(r.base, "GET", `/cb/${clear.session}?k1=${w.body.k1}&pr=${pr}${proof}`);
        await ws.next();
        ws.ws.send(JSON.stringify(i === 1 ? { ok: false, reason: "no funds" } : { ok: true }));
        await pending;
        // The tap's pay link, paid once and declined once.
        const link = w.body.payLink.split("/p/")[1];
        for (const [j, answer] of [{ pr: `lnbc${hex(20)}` }, { ok: false, reason: `Cannot receive ${hex(8)}` }].entries()) {
          const amount = String(1000 * (100_000 + randomBytes(2).readUInt16BE()));
          await call(r.base, "GET", `/p/${link}`);
          const paid = call(r.base, "GET", `/p/${link}/cb?amount=${amount}`);
          // Its packet, as the push brings it: the newest of kind "pay" (each tap and callback pushes once).
          let wake: { kind?: string; session: string; wsToken: string } | undefined;
          for (const x of (await r.fake.waitFor("/send", 3 * i + 2 + j)).toReversed()) {
            wake = await open<{ kind?: string; session: string; wsToken: string }>(phone.privateKey, x.body[0].data.cr);
            if (wake.kind === "pay") break;
          }
          const socket = await connect(r.base, wake!.session, wake!.wsToken);
          await socket.next();
          socket.ws.send(JSON.stringify(answer));
          await paid;
          secrets.push(amount, wake!.session, wake!.wsToken, answer.pr ?? answer.reason!);
        }
      }
      await tap(r.base, phone.cs[1]!); // replay
      await call(r.base, "GET", `/w?p=zz&c=${hex(8)}`);
      await call(r.base, "PUT", "/v1/channel", { secret: phone.secret, raw: "{" });
      await sleep(100);
      await r.stop(); // flushes the hourly counters
    });
    const files = readdirSync(dir).map((f) => readFileSync(join(dir, f)).toString("latin1"));
    rmSync(dir, { recursive: true });
    for (const s of secrets) {
      assert.ok(!out.includes(s) && !out.includes(s.toLowerCase()), `log contains ${s.slice(0, 12)}…`);
      for (const f of files) assert.ok(!f.includes(s) && !f.includes(s.toLowerCase()), `database contains ${s.slice(0, 12)}…`);
    }
    assert.ok(r!.fake.sends().every((x) => x.body[0].to === secrets[1]), "the token was still used for every push");
    assert.equal(r!.fake.sends().length, 9, "one push per paid tap, one per pay link callback");
    const stats = JSON.parse(out.split("\n").find((l) => l.includes('"stats"'))!).counts;
    assert.equal(stats["tap.ok"], 3);
    assert.equal(stats["tap.unknown"], 1);
    assert.equal(stats["session.ok"], 2);
    assert.equal(stats["session.declined"], 1);
    assert.equal(stats["channel.created"], 1);
    assert.equal(stats["pay.request"], 6);
    assert.equal(stats["pay.ok"], 3);
    assert.equal(stats["pay.declined"], 3);
  });
});
