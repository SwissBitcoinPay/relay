// Encoding helpers, input decoders, the wake-up packet encryption (ECIES) and the pay link tokens.
// The relay never holds a long-lived private key: the ECDH key below is generated for one
// packet and forgotten as soon as the packet is sealed.
import { createCipheriv, createDecipheriv, createHash, randomBytes, timingSafeEqual } from "node:crypto";

const subtle = globalThis.crypto.subtle;
const enc = new TextEncoder();
const utf8 = new TextDecoder("utf-8", { fatal: true });

export const ECIES_INFO = "card-relay v2";
export const TOKEN_INFO = "card-relay v2 push token";
// A sealed push token: 12-byte IV, ciphertext of a token of 1 to 300 bytes, 16-byte GCM tag.
export const SEALED_TOKEN_MIN = 12 + 1 + 16;
export const SEALED_TOKEN_MAX = 12 + 300 + 16;
export const PAY_LINK_AAD = "card-relay v2 pay link";
// A pay link's clear text: version (1 byte), channel id (32), expiry (4), push token length (2), then
// the push token in a room of 64 bytes, or of 300 (the longest a sealed token holds) beyond 64.
const PAY_LINK_HEAD = 1 + 32 + 4 + 2;
const PAY_LINK_ROOMS = [64, 300] as const;

export type Packet = { epk: string; iv: string; ct: string };

export const b64url = (b: Uint8Array): string => Buffer.from(b).toString("base64url");
export const sha256 = (b: Uint8Array): Buffer => createHash("sha256").update(b).digest();
export const randomHex = (bytes: number): string => randomBytes(bytes).toString("hex");

/** Strict base64url: exact length and canonical form (re-encoding gives the same string). */
export function fromB64url(s: unknown, bytes: number): Buffer | undefined {
  return fromB64urlRange(s, bytes, bytes);
}

/** Strict base64url of a variable length, between `min` and `max` bytes, canonical. */
export function fromB64urlRange(s: unknown, min: number, max: number): Buffer | undefined {
  if (typeof s !== "string" || s.length > Math.ceil((max * 4) / 3) || !/^[A-Za-z0-9_-]+$/.test(s)) return undefined;
  const b = Buffer.from(s, "base64url");
  return b.length >= min && b.length <= max && b.toString("base64url") === s ? b : undefined;
}

/** Channel secret from `Authorization: Bearer <64 hex>`; the channel id is SHA-256 of its 32 bytes. */
export function channelIdFromAuth(header: unknown): Buffer | undefined {
  const m = typeof header === "string" ? /^Bearer ([0-9a-fA-F]{64})$/.exec(header) : null;
  return m ? sha256(Buffer.from(m[1]!, "hex")) : undefined;
}

/**
 * A phone's listening token from `Authorization: Bearer <64 hex>` on /v1/listen, as its SHA-256:
 * what its channels hold (`listen`). The same form as a channel secret, never the same value.
 */
export const listenIdFromAuth = channelIdFromAuth;

/** Tap fingerprint: SHA-256 of the 8 raw bytes of `c` (not of its hex string), first 16 bytes. */
export const tapHash = (cHex: string): Buffer => sha256(Buffer.from(cHex, "hex")).subarray(0, 16);

/** Constant-time comparison of two strings of public, fixed length. */
export function sameSecret(a: string, b: string): boolean {
  const x = Buffer.from(a);
  const y = Buffer.from(b);
  return x.length === y.length && timingSafeEqual(x, y);
}

/** Uncompressed P-256 point (65 bytes, 0x04 prefix) that WebCrypto accepts as an ECDH public key. */
export async function decodePubkey(raw: unknown): Promise<Buffer | undefined> {
  const pk = fromB64url(raw, 65);
  if (!pk || pk[0] !== 0x04) return undefined;
  try {
    await subtle.importKey("raw", pk, { name: "ECDH", namedCurve: "P-256" }, false, []);
    return pk;
  } catch {
    return undefined;
  }
}

/**
 * ECIES to the phone's key: ephemeral ECDH P-256, HKDF-SHA256(salt = epk as 65 raw bytes,
 * info = "card-relay v2") to an AES-256-GCM key, 12-byte random IV, no AAD. The ephemeral key is
 * bound by the salt: a substituted epk derives another key and the tag fails.
 */
export async function seal(pubkey: Uint8Array, plaintext: string): Promise<Packet> {
  const phone = await subtle.importKey("raw", pubkey, { name: "ECDH", namedCurve: "P-256" }, false, []);
  const eph = await subtle.generateKey({ name: "ECDH", namedCurve: "P-256" }, false, ["deriveBits"]);
  const epk = new Uint8Array(await subtle.exportKey("raw", eph.publicKey));
  const shared = await subtle.deriveBits({ name: "ECDH", public: phone }, eph.privateKey, 256);
  const hkdf = await subtle.importKey("raw", shared, "HKDF", false, ["deriveKey"]);
  const key = await subtle.deriveKey(
    { name: "HKDF", hash: "SHA-256", salt: epk, info: enc.encode(ECIES_INFO) },
    hkdf,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt"],
  );
  const iv = globalThis.crypto.getRandomValues(new Uint8Array(12));
  const ct = await subtle.encrypt({ name: "AES-GCM", iv }, key, enc.encode(plaintext));
  return { epk: b64url(epk), iv: b64url(iv), ct: b64url(new Uint8Array(ct)) };
}

export const POW_PREFIX = "card-relay pow v2";

/**
 * Reserved proof of work for channel creation (off unless CHANNEL_POW_BITS > 0): the client finds a
 * 16-byte nonce such that SHA-256("card-relay pow v2" ‖ channel id ‖ nonce) starts with `bits` zero bits.
 * Bound to the channel, so a solution cannot serve twice.
 */
export function powValid(channelId: Uint8Array, nonceHex: unknown, bits: number): boolean {
  if (bits <= 0) return true;
  if (typeof nonceHex !== "string" || !/^[0-9a-fA-F]{32}$/.test(nonceHex)) return false;
  const h = createHash("sha256").update(POW_PREFIX).update(channelId).update(Buffer.from(nonceHex, "hex")).digest();
  for (let i = 0; i < bits; i++) if (h[i >> 3]! & (0x80 >> (i & 7))) return false;
  return true;
}

/**
 * Opens the push token the phone sealed with a fingerprint: HKDF-SHA256(ikm = the 8 raw bytes of c,
 * empty salt, info = "card-relay v2 push token") gives an AES-256-GCM key; sealed = IV (12 bytes) ‖
 * ciphertext ‖ tag. The relay learns c, hence the token, only when the card is really tapped: at
 * rest, its database links no channel to a device. Undefined if the token does not open.
 */
export async function openToken(cHex: string, sealed: Uint8Array): Promise<string | undefined> {
  try {
    const ikm = await subtle.importKey("raw", Buffer.from(cHex, "hex"), "HKDF", false, ["deriveKey"]);
    const key = await subtle.deriveKey(
      { name: "HKDF", hash: "SHA-256", salt: new Uint8Array(0), info: enc.encode(TOKEN_INFO) },
      ikm,
      { name: "AES-GCM", length: 256 },
      false,
      ["decrypt"],
    );
    const pt = await subtle.decrypt({ name: "AES-GCM", iv: sealed.subarray(0, 12) }, key, sealed.subarray(12));
    return utf8.decode(pt);
  } catch {
    return undefined;
  }
}

/** What a pay link holds: the channel to wake, until when (Unix seconds), this tap's push token. */
export type PayLink = { channel: Buffer; expiresAt: number; pushToken: string | null };

/**
 * A pay link's token (/p/<token>): what the relay needs to wake the channel's phone when the link is
 * paid, held by whoever holds the link instead of by the relay. AES-256-GCM under the relay's own
 * key (db.ts payLinkKey), 12-byte random IV, AAD "card-relay v2 pay link"; clear text = version
 * (1) ‖ channel id (32) ‖ expiry (uint32 BE, Unix seconds) ‖ push token length (uint16 BE, 0 for
 * none) ‖ the token (UTF-8) ‖ zeros up to 64 bytes of token (300 beyond 64). Sent as
 * base64url(IV ‖ ciphertext ‖ tag): two links of a channel have one length and nothing in common.
 */
export function sealPayLink(key: Uint8Array, { channel, expiresAt, pushToken }: PayLink): string {
  const token = Buffer.from(pushToken ?? "", "utf8");
  const room = PAY_LINK_ROOMS.find((n) => token.length <= n);
  if (room === undefined) throw new RangeError("push token longer than 300 bytes");
  const clear = Buffer.alloc(PAY_LINK_HEAD + room);
  clear[0] = 1;
  clear.set(channel, 1);
  clear.writeUInt32BE(expiresAt, 33);
  clear.writeUInt16BE(token.length, 37);
  clear.set(token, PAY_LINK_HEAD);
  const iv = randomBytes(12);
  const cipher = createCipheriv("aes-256-gcm", key, iv).setAAD(enc.encode(PAY_LINK_AAD));
  return b64url(Buffer.concat([iv, cipher.update(clear), cipher.final(), cipher.getAuthTag()]));
}

/** Opens a pay link's token. Undefined if it does not open, is of another version or has expired. */
export function openPayLink(key: Uint8Array, token: unknown, nowSeconds: number): PayLink | undefined {
  const sealed = fromB64urlRange(token, 12 + PAY_LINK_HEAD + PAY_LINK_ROOMS[0] + 16, 12 + PAY_LINK_HEAD + PAY_LINK_ROOMS[1] + 16);
  if (!sealed) return undefined;
  try {
    const decipher = createDecipheriv("aes-256-gcm", key, sealed.subarray(0, 12)).setAAD(enc.encode(PAY_LINK_AAD));
    decipher.setAuthTag(sealed.subarray(-16));
    const clear = Buffer.concat([decipher.update(sealed.subarray(12, -16)), decipher.final()]);
    const length = clear.readUInt16BE(37);
    const expiresAt = clear.readUInt32BE(33);
    if (clear[0] !== 1 || length > clear.length - PAY_LINK_HEAD || expiresAt <= nowSeconds) return undefined;
    const pushToken = length ? utf8.decode(clear.subarray(PAY_LINK_HEAD, PAY_LINK_HEAD + length)) : null;
    return { channel: clear.subarray(1, 33), expiresAt, pushToken };
  } catch {
    return undefined;
  }
}
