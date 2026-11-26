// The push token sealed per fingerprint: the reference vector for the app, and what the relay does with
// tokens it cannot open.
import { after, before, describe, test } from "node:test";
import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import { openToken } from "../src/crypto.ts";
import { isExpoPushToken } from "../src/expo.ts";
import { b64url, call, fetchPacket, fingerprint, makePhone, sealToken, sleep, start, tap, type Started } from "./helpers.ts";

// Reference vector, also computed with Python's `cryptography` (HKDF, AESGCM): the app must match it.
const VECTOR = {
  c: "4E8A9D1C2B3F6A70",
  iv: "000102030405060708090a0b",
  token: "ExponentPushToken[AAAAAAAAAAAAAAAAAAAAAA]",
  key: "0d2826e3eeb47f9ced26b5f2f1dab23acb95b564d1e011241cf558432d25cbbd",
  t: "AAECAwQFBgcICQoL861nRxTgw6gXCBcmtICKaqBSQXQNa-o2DtJiVLIXP2dCtnZzN767qRPyXzAsDVzMXa9AGc6_iIlN",
};

describe("sealed push token", () => {
  test("reference vector: sealing gives t, the relay opens t with c (hex in any case)", async () => {
    assert.equal(await sealToken(Buffer.from(VECTOR.c, "hex"), VECTOR.token, Buffer.from(VECTOR.iv, "hex")), VECTOR.t);
    const sealed = Buffer.from(VECTOR.t, "base64url");
    assert.equal(await openToken(VECTOR.c, sealed), VECTOR.token);
    assert.equal(await openToken(VECTOR.c.toLowerCase(), sealed), VECTOR.token);
    // The intermediate AES key, for implementers: HKDF-SHA256(ikm = c, empty salt, info).
    const ikm = await crypto.subtle.importKey("raw", Buffer.from(VECTOR.c, "hex"), "HKDF", false, ["deriveBits"]);
    const info = new TextEncoder().encode("card-relay v2 push token");
    const key = await crypto.subtle.deriveBits({ name: "HKDF", hash: "SHA-256", salt: new Uint8Array(0), info }, ikm, 256);
    assert.equal(Buffer.from(key).toString("hex"), VECTOR.key);
  });

  test("an opened token is used only if it is an Expo push token, 1 to 256 characters in brackets", () => {
    for (const t of ["ExponentPushToken[a]", "ExpoPushToken[a]", `ExponentPushToken[${"x".repeat(256)}]`]) assert.ok(isExpoPushToken(t), t);
    const bad = ["ExponentPushToken[]", `ExponentPushToken[${"x".repeat(257)}]`, "fcm-token", "ExponentPushToken[a b]", "ExponentPushToken[a]x", " ExponentPushToken[a]"];
    for (const t of bad) assert.ok(!isExpoPushToken(t), t);
  });

  test("another c, or a single altered byte, opens nothing", async () => {
    const sealed = Buffer.from(VECTOR.t, "base64url");
    assert.equal(await openToken("4E8A9D1C2B3F6A71", sealed), undefined);
    for (const i of [0, 12, sealed.length - 1]) {
      const bad = Buffer.from(sealed);
      bad[i]! ^= 1;
      assert.equal(await openToken(VECTOR.c, bad), undefined, `byte ${i}`);
    }
  });
});

describe("tokens the relay cannot use", () => {
  let r: Started;
  before(async () => (r = await start()));
  after(() => r.stop());

  const enrollWith = async (t: (c: Uint8Array) => Promise<string | undefined>) => {
    const phone = await makePhone(1);
    await call(r.base, "PUT", "/v1/channel", { secret: phone.secret, body: { pubkey: phone.pubkey } });
    const c = phone.cs[0]!;
    const token = await t(c);
    const entry = token === undefined ? { h: fingerprint(c) } : { h: fingerprint(c), t: token };
    assert.equal((await call(r.base, "POST", "/v1/channel/hashes", { secret: phone.secret, body: { hashes: [entry] } })).status, 200);
    return phone;
  };

  const cases: [string, (c: Uint8Array) => Promise<string | undefined>, string][] = [
    ["no token", async () => undefined, "push.no_token"],
    ["a token sealed for another tap", async () => sealToken(randomBytes(8), "ExponentPushToken[x]"), "push.bad_token"],
    ["random bytes", async () => b64url(randomBytes(60)), "push.bad_token"],
    ["something else than an Expo token", async (c) => sealToken(c, "https://evil.example/push"), "push.bad_token"],
  ];
  for (const [label, t, counter] of cases) {
    test(`${label}: no push, the tap still works in open-app mode (${counter})`, async () => {
      const phone = await enrollWith(t);
      const before = r.stats.snapshot()[counter] ?? 0;
      const sends = r.fake.sends().length;
      assert.equal((await tap(r.base, phone.cs[0]!)).status, 200);
      await fetchPacket(r.base, phone);
      await sleep(50);
      assert.equal(r.fake.sends().length, sends);
      assert.equal(r.stats.snapshot()[counter], before + 1);
    });
  }
});
