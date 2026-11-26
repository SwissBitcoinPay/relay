// Abuse limits without identity: fixed-window counters held in memory only. Keys are client
// addresses or channel ids, hashed with a key drawn at startup, so even the process memory holds
// no address in clear; everything is forgotten at the end of each window and on restart.
import { createHmac, randomBytes } from "node:crypto";
import { isIPv6 } from "node:net";

export function createLimiter(opts: { max: number; windowMs: number; now?: () => number }) {
  const now = opts.now ?? Date.now;
  const key = randomBytes(32);
  let counts = new Map<string, number>();
  let windowEnd = 0;

  return {
    /**
     * Counts one hit for `subject`. Returns 0 if allowed, or the seconds until the window resets.
     * `max` 0 disables the limit.
     */
    hit(subject: string | Buffer): number {
      if (opts.max === 0) return 0;
      const t = now();
      if (t >= windowEnd) {
        counts = new Map();
        windowEnd = t + opts.windowMs;
      }
      const k = createHmac("sha256", key).update(subject).digest("base64url").slice(0, 22);
      const n = (counts.get(k) ?? 0) + 1;
      counts.set(k, n);
      return n > opts.max ? Math.max(1, Math.ceil((windowEnd - t) / 1000)) : 0;
    },
  };
}

export type Limiter = ReturnType<typeof createLimiter>;

/**
 * Names a client's unit (clientUnit) for what it holds open (listening sockets, terminals waiting on
 * /cb): an HMAC under a key drawn at startup, as the limiter's keys, so memory holds no address.
 */
export function createUnitTag(): (ip: string) => string {
  const key = randomBytes(32);
  return (ip) => createHmac("sha256", key).update(clientUnit(ip)).digest("base64url").slice(0, 22);
}

/**
 * The unit an address is limited by: the IPv4 address, or the /64 prefix of an IPv6 address (one
 * customer usually holds a whole /64, and could otherwise rotate addresses at will).
 */
export function clientUnit(ip: string): string {
  const v4 = /^::ffff:(\d+\.\d+\.\d+\.\d+)$/i.exec(ip);
  if (v4) return v4[1]!;
  if (!isIPv6(ip)) return ip;
  const [head = "", tail = ""] = ip.split("::");
  const h = head ? head.split(":") : [];
  const t = tail ? tail.split(":") : [];
  const groups = ip.includes("::") ? [...h, ...Array<string>(8 - h.length - t.length).fill("0"), ...t] : h;
  return groups.slice(0, 4).map((g) => parseInt(g, 16).toString(16)).join(":") + "::/64";
}
