// Runtime configuration, read once from the environment and validated at startup.
// Nothing here is secret: a relay needs no key, no account and no credential.

export type Config = {
  /** Public host name (optionally :port) written into callbacks and wake-up packets. */
  publicHost: string;
  port: number;
  dbPath: string;
  /**
   * Addresses (IP, CIDR, or proxy-addr names such as "uniquelocal") of the reverse proxy whose
   * X-Forwarded-For gives the client address. Unset: the socket address is used.
   */
  trustProxy: string | false;
  /** Requests per minute and per client address on /v1/channel* (0: no limit). */
  rateChannelPerMinute: number;
  /** Channel creations per hour and per client address (0: no limit). */
  rateCreatePerHour: number;
  /** Taps (GET /w) per minute and per client address (0: no limit). */
  rateTapPerMinute: number;
  /** Requests to a pay link (GET /p/<token> and its callback) per minute and per client address (0: no limit). */
  ratePayPerMinute: number;
  /** Proof of work required to create a channel, in leading zero bits (0: off, the default). */
  powBits: number;
  /**
   * How long the terminal waits on /cb for the phone's answer (LUD-03 callback): the phone gets a
   * minute to have its holder confirm, and this much more for the answer to come back. The phone is
   * told what is left of it with the invoice (`waitMs`), and answers before.
   */
  waitMs: number;
  /**
   * How long a payer waits on a pay link's callback (/p/<token>/cb) for the invoice of the card's
   * phone: the phone makes it without asking its holder. The phone is told what is left of it
   * (`waitMs`), and answers before.
   */
  payWaitMs: number;
  /** How long a session created by /w stays usable before /cb arrives. */
  sessionTtlMs: number;
  /** Terminals waiting on /cb at once; beyond, /cb answers 503 busy. Bounds the memory they hold. */
  maxWaiting: number;
  /** Terminals waiting on /cb at once from one client address (IPv6: /64); beyond, 503 (0: no limit). */
  maxWaitingPerAddress: number;
  /** Phones listening on /v1/listen at once; beyond, a new one gets 503 busy. Bounds their memory. */
  maxListeners: number;
  /** Phones listening at once from one client address (IPv6: /64); beyond, 503 (0: no limit). */
  maxListenersPerAddress: number;
  /** Listening sockets opened per minute and per client address (0: no limit). */
  rateListenPerMinute: number;
  /**
   * How often the relay pings each listening phone and sends it a heartbeat: what keeps the mobile
   * network's NAT from closing an idle connection, and what tells the phone that its connection
   * still lives. Each one wakes the phone's radio: the longer, the less battery it costs.
   */
  listenHeartbeatMs: number;
};

// A DNS name (labels of letters, digits and hyphens) with an optional port. No scheme, no path.
const HOST = /^(?=.{1,253}(?::|$))[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*(?::\d{1,5})?$/;

export function parsePublicHost(raw: string | undefined): string {
  const host = (raw ?? "").trim().toLowerCase();
  if (!HOST.test(host)) throw new Error("PUBLIC_HOST must be a host name such as relay.example.com (no scheme, no path)");
  return host;
}

function int(raw: string | undefined, fallback: number, name: string): number {
  if (raw === undefined || raw === "") return fallback;
  const n = Number(raw);
  if (!Number.isSafeInteger(n) || n < 0) throw new Error(`${name} must be a non-negative integer`);
  return n;
}

/**
 * Bounds of LISTEN_HEARTBEAT_SECONDS. Below 30 s a phone's radio would hardly ever rest; above an
 * hour, most mobile networks would have closed the idle connection long before (SIGCOMM 2011,
 * "An Untold Story of Middleboxes in Cellular Networks": 25 of 73 carriers within 30 minutes).
 */
export const LISTEN_HEARTBEAT_MIN_S = 30;
export const LISTEN_HEARTBEAT_MAX_S = 3600;

function heartbeatSeconds(raw: string | undefined): number {
  const s = int(raw, 240, "LISTEN_HEARTBEAT_SECONDS");
  if (s < LISTEN_HEARTBEAT_MIN_S || s > LISTEN_HEARTBEAT_MAX_S) {
    throw new Error(`LISTEN_HEARTBEAT_SECONDS must be between ${LISTEN_HEARTBEAT_MIN_S} and ${LISTEN_HEARTBEAT_MAX_S}`);
  }
  return s;
}

export function loadConfig(env: NodeJS.ProcessEnv = process.env): Config {
  return {
    publicHost: parsePublicHost(env.PUBLIC_HOST),
    port: int(env.PORT, 8080, "PORT"),
    dbPath: env.DB_PATH || "data/relay.sqlite",
    trustProxy: env.TRUST_PROXY?.trim() || false,
    rateChannelPerMinute: int(env.RATE_CHANNEL_PER_MINUTE, 120, "RATE_CHANNEL_PER_MINUTE"),
    rateCreatePerHour: int(env.RATE_CREATE_PER_HOUR, 30, "RATE_CREATE_PER_HOUR"),
    rateTapPerMinute: int(env.RATE_TAP_PER_MINUTE, 100, "RATE_TAP_PER_MINUTE"),
    ratePayPerMinute: int(env.RATE_PAY_PER_MINUTE, 100, "RATE_PAY_PER_MINUTE"),
    powBits: Math.min(int(env.CHANNEL_POW_BITS, 0, "CHANNEL_POW_BITS"), 32),
    waitMs: 65_000,
    payWaitMs: 30_000,
    sessionTtlMs: 60_000,
    maxWaiting: 2_000,
    maxWaitingPerAddress: int(env.WAITING_MAX_PER_ADDRESS, 200, "WAITING_MAX_PER_ADDRESS"),
    maxListeners: int(env.LISTEN_MAX, 5_000, "LISTEN_MAX"),
    maxListenersPerAddress: int(env.LISTEN_MAX_PER_ADDRESS, 500, "LISTEN_MAX_PER_ADDRESS"),
    rateListenPerMinute: int(env.RATE_LISTEN_PER_MINUTE, 120, "RATE_LISTEN_PER_MINUTE"),
    // 4 minutes by default: under the shortest idle timeouts measured on mobile networks (one US
    // carrier closed idle TCP after 255 s, SIGCOMM 2011; 270 s on a French one, wirelessmoves 2020).
    listenHeartbeatMs: heartbeatSeconds(env.LISTEN_HEARTBEAT_SECONDS) * 1000,
  };
}
