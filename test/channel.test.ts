// Owner routes: /v1/info, /healthz and /v1/channel*, authenticated by the channel secret alone.
import { after, before, describe, test } from "node:test";
import assert from "node:assert/strict";
import { b64url, bare, call, enroll, entries, fingerprint, hex, makePhone, sealToken, start, tap, type Started } from "./helpers.ts";
import { randomBytes } from "node:crypto";

let r: Started;
before(async () => (r = await start()));
after(() => r.stop());

describe("info", () => {
  test("GET /v1/info → protocol 2 and the package version", async () => {
    const res = await call(r.base, "GET", "/v1/info");
    assert.equal(res.status, 200);
    assert.equal(res.body.protocol, 2);
    assert.match(res.body.version, /^\d+\.\d+\.\d+/);
  });

  test("GET /healthz → 200", async () => {
    assert.equal((await call(r.base, "GET", "/healthz")).status, 200);
  });

  test("unknown route → 404 in the LNURL error shape", async () => {
    const res = await call(r.base, "GET", "/nope");
    assert.equal(res.status, 404);
    assert.deepEqual(res.body, { status: "ERROR", reason: "" });
  });
});

describe("authentication", () => {
  const routes: [string, string][] = [
    ["PUT", "/v1/channel"],
    ["POST", "/v1/channel/hashes"],
    ["PATCH", "/v1/channel/hashes"],
    ["GET", "/v1/channel"],
    ["GET", "/v1/channel/pending"],
    ["DELETE", "/v1/channel"],
  ];
  for (const [method, path] of routes) {
    test(`${method} ${path} without a valid secret → 401`, async () => {
      for (const authorization of [undefined, "Bearer " + hex(31), "Bearer " + "zz".repeat(32), "Basic " + hex(32), hex(32)]) {
        const res = await call(r.base, method, path, { headers: authorization ? { authorization } : {}, body: ["PUT", "POST", "PATCH"].includes(method) ? {} : undefined });
        assert.equal(res.status, 401, `${authorization}`);
        assert.equal(res.body.status, "ERROR");
        assert.equal(res.headers.get("www-authenticate"), "Bearer");
      }
    });
  }
});

describe("PUT /v1/channel", () => {
  test("validates pubkey; refuses a push token in clear", async () => {
    const phone = await makePhone();
    const compressed = Buffer.from(phone.pubkey, "base64url");
    compressed[0] = 0x02;
    const offCurve = Buffer.alloc(65, 1);
    offCurve[0] = 0x04;
    const bad: unknown[] = [
      {},
      { pubkey: "AAAA" },
      { pubkey: b64url(compressed) },
      { pubkey: b64url(offCurve) },
      { pubkey: phone.pubkey + "A" },
      { pubkey: 42 },
      { pubkey: phone.pubkey, pushToken: phone.pushToken },
      { pubkey: phone.pubkey, pushToken: null },
      [],
    ];
    for (const body of bad) {
      const res = await call(r.base, "PUT", "/v1/channel", { secret: phone.secret, body });
      assert.equal(res.status, 400, JSON.stringify(body));
      assert.equal(res.body.status, "ERROR");
    }
    const notJson = await call(r.base, "PUT", "/v1/channel", { secret: phone.secret, raw: "{nope" });
    assert.equal(notJson.status, 400);
    assert.equal(notJson.body.status, "ERROR");
    const wrongType = await call(r.base, "PUT", "/v1/channel", { secret: phone.secret, raw: "<x/>", headers: { "content-type": "application/xml" } });
    assert.equal(wrongType.status, 415);
    assert.equal(wrongType.body.status, "ERROR");
    assert.equal((await call(r.base, "GET", "/v1/channel", { secret: phone.secret })).status, 404, "nothing was created");
  });

  test("201 on creation, 200 on replacement; fingerprints and nextIdx survive a replacement", async () => {
    const phone = await makePhone(3);
    let res = await call(r.base, "PUT", "/v1/channel", { secret: phone.secret, body: { pubkey: phone.pubkey } });
    assert.equal(res.status, 201);
    assert.deepEqual(res.body, { pending: 0, nextIdx: 0 });
    await call(r.base, "POST", "/v1/channel/hashes", { secret: phone.secret, body: { hashes: await entries(phone) } });
    const other = await makePhone();
    res = await call(r.base, "PUT", "/v1/channel", { secret: phone.secret, body: { pubkey: other.pubkey } });
    assert.equal(res.status, 200);
    assert.deepEqual(res.body, { pending: 3, nextIdx: 3 });
  });

  test("the secret is hex, case-insensitive: same channel", async () => {
    const phone = await makePhone();
    await enroll(r.base, phone);
    const res = await call(r.base, "GET", "/v1/channel", { secret: phone.secret.toUpperCase() });
    assert.equal(res.status, 200);
    assert.equal(res.body.pending, phone.hashes.length);
  });

  test("two secrets, two independent channels", async () => {
    const a = await makePhone(2);
    const b = await makePhone(5);
    await enroll(r.base, a);
    await enroll(r.base, b);
    assert.equal((await call(r.base, "GET", "/v1/channel", { secret: a.secret })).body.pending, 2);
    assert.equal((await call(r.base, "GET", "/v1/channel", { secret: b.secret })).body.pending, 5);
  });
});

describe("POST and PATCH /v1/channel/hashes", () => {
  test("validates the list of entries {h, t?}", async () => {
    const phone = await makePhone();
    await enroll(r.base, phone);
    const h = phone.hashes[0]!;
    const t = await sealToken(phone.cs[0]!, phone.pushToken);
    // Non-canonical: same 16 bytes, but the unused trailing bits are set.
    const last = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    const nonCanonical = h.slice(0, 21) + last[(last.indexOf(h[21]!) | 0b11) % 64];
    const bad: unknown[] = [
      {},
      { hashes: [] },
      { hashes: "x" },
      { hashes: Array.from({ length: 1025 }, () => ({ h: fingerprint(randomBytes(8)) })) },
      { hashes: [h] }, // bare strings
      { hashes: [{ h: h + "A" }] },
      { hashes: [{ h: h.slice(1) }] },
      { hashes: [{ h: h.replace(/.$/, "=") }] },
      { hashes: [{ h: 1 }] },
      { hashes: [{ t }] },
      { hashes: [{ h }, null] },
      { hashes: [[h]] },
      { hashes: [{ h, t: null }] },
      { hashes: [{ h, t: b64url(randomBytes(28)) }] }, // shorter than IV + 1 byte + tag
      { hashes: [{ h, t: b64url(randomBytes(329)) }] }, // longer than a 300-byte token
      { hashes: [{ h, t: t + "=" }] },
      { hashes: [{ h: nonCanonical }] },
    ];
    for (const body of bad) {
      for (const method of ["POST", "PATCH"]) {
        const res = await call(r.base, method, "/v1/channel/hashes", { secret: phone.secret, body });
        assert.equal(res.status, 400, `${method} ${JSON.stringify(body).slice(0, 80)}`);
      }
    }
    for (const n of [29, 328]) {
      const res = await call(r.base, "POST", "/v1/channel/hashes", { secret: phone.secret, body: { hashes: [{ h: fingerprint(randomBytes(8)), t: b64url(randomBytes(n)) }] } });
      assert.equal(res.status, 200, `sealed token of ${n} bytes`);
    }
  });

  test("unknown channel → 404", async () => {
    for (const method of ["POST", "PATCH"]) {
      const res = await call(r.base, method, "/v1/channel/hashes", { secret: hex(32), body: { hashes: [{ h: fingerprint(randomBytes(8)) }] } });
      assert.equal(res.status, 404);
      assert.deepEqual(res.body, { status: "ERROR", reason: "" });
    }
  });

  test("1024 entries with sealed tokens fit in one call", async () => {
    const phone = await makePhone(1024);
    phone.pushToken = `ExponentPushToken[${"x".repeat(256)}]`; // the longest token accepted
    await enroll(r.base, phone);
    assert.deepEqual((await call(r.base, "GET", "/v1/channel", { secret: phone.secret })).body, { pending: 1024, nextIdx: 1024 });
  });

  test("PATCH replaces sealed tokens of pending fingerprints only, and never adds one", async () => {
    const phone = await makePhone(4);
    await enroll(r.base, phone);
    assert.equal((await tap(r.base, phone.cs[1]!)).status, 200); // erases 0 and 1
    const fresh = await entries(phone, phone.cs, "ExponentPushToken[new]");
    const res = await call(r.base, "PATCH", "/v1/channel/hashes", { secret: phone.secret, body: { hashes: [...fresh, fresh[3]] } });
    assert.equal(res.status, 200);
    assert.deepEqual(res.body, { pending: 2, nextIdx: 4, updated: 2 }, "a repeated entry is counted once");
    assert.equal((await tap(r.base, phone.cs[0]!)).status, 404, "an erased fingerprint did not come back");
  });

  test("POST appends after nextIdx; 1024 per call; a repeated fingerprint is not counted twice", async () => {
    const phone = await makePhone(0);
    await enroll(r.base, phone);
    const batch = bare(Array.from({ length: 1024 }, () => fingerprint(randomBytes(8))));
    let res = await call(r.base, "POST", "/v1/channel/hashes", { secret: phone.secret, body: { hashes: batch } });
    assert.deepEqual(res.body, { pending: 1024, nextIdx: 1024 });
    res = await call(r.base, "POST", "/v1/channel/hashes", { secret: phone.secret, body: { hashes: batch.slice(0, 10) } });
    assert.deepEqual(res.body, { pending: 1024, nextIdx: 1034 });
  });

  test("at most 2048 pending: the call that would exceed it is refused whole (409)", async () => {
    const phone = await makePhone(0);
    await enroll(r.base, phone);
    const mk = (n: number) => bare(Array.from({ length: n }, () => fingerprint(randomBytes(8))));
    assert.equal((await call(r.base, "POST", "/v1/channel/hashes", { secret: phone.secret, body: { hashes: mk(1024) } })).status, 200);
    assert.equal((await call(r.base, "POST", "/v1/channel/hashes", { secret: phone.secret, body: { hashes: mk(1023) } })).status, 200);
    const res = await call(r.base, "POST", "/v1/channel/hashes", { secret: phone.secret, body: { hashes: mk(2) } });
    assert.equal(res.status, 409);
    assert.equal(res.body.status, "ERROR");
    assert.deepEqual((await call(r.base, "GET", "/v1/channel", { secret: phone.secret })).body, { pending: 2047, nextIdx: 2047 });
    assert.equal((await call(r.base, "POST", "/v1/channel/hashes", { secret: phone.secret, body: { hashes: mk(1) } })).status, 200);
  });
});

describe("GET and DELETE /v1/channel", () => {
  test("GET unknown → 404; GET known → {pending, nextIdx}", async () => {
    assert.equal((await call(r.base, "GET", "/v1/channel", { secret: hex(32) })).status, 404);
    assert.equal((await call(r.base, "GET", "/v1/channel/pending", { secret: hex(32) })).status, 404);
    const phone = await makePhone(4);
    await enroll(r.base, phone);
    assert.deepEqual((await call(r.base, "GET", "/v1/channel", { secret: phone.secret })).body, { pending: 4, nextIdx: 4 });
  });

  test("DELETE erases the channel and its fingerprints, and is idempotent", async () => {
    const phone = await makePhone(2);
    await enroll(r.base, phone);
    let res = await call(r.base, "DELETE", "/v1/channel", { secret: phone.secret });
    assert.equal(res.status, 200);
    assert.deepEqual(res.body, { status: "OK" });
    assert.equal((await call(r.base, "GET", "/v1/channel", { secret: phone.secret })).status, 404);
    assert.equal((await tap(r.base, phone.cs[0]!)).status, 404, "its fingerprints are gone");
    res = await call(r.base, "DELETE", "/v1/channel", { secret: phone.secret });
    assert.equal(res.status, 200);
    // Recreating the same channel starts from scratch.
    res = await call(r.base, "PUT", "/v1/channel", { secret: phone.secret, body: { pubkey: phone.pubkey } });
    assert.equal(res.status, 201);
    assert.deepEqual(res.body, { pending: 0, nextIdx: 0 });
  });
});
