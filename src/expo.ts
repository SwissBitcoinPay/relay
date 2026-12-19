// Wake-up notifications through the Expo Push Service, without access token: the relay only needs
// the phone's Expo push token, which it reads only at a tap (sealed per fingerprint, see crypto.ts).
// Expo forwards to APNs or FCM; neither Expo nor Apple nor Google can read the packet, which is
// sealed for the phone's key.
// https://docs.expo.dev/push-notifications/sending-notifications/
import type { Packet } from "./crypto.ts";
import { log } from "./log.ts";
import type { Stats } from "./stats.ts";

export const EXPO_PUSH_API = "https://exp.host/--/api/v2/push";
/**
 * The wake-up's title, in no language: the relay writes no words of one. The phone's app writes the
 * notification's text in its holder's language before it shows (iOS: its notification service
 * extension, woken by `mutableContent`); this title shows only where it could not.
 */
export const NOTIFICATION_TITLE = "sattle.me";
// Apple and Google refuse a notification payload above 4096 bytes ("MessageTooBig").
const MAX_PAYLOAD = 4096;

type Ticket = { status?: unknown; id?: unknown; details?: { error?: unknown } };
// What a ticket remembers until its receipt: the channel and its push epoch at the tap (null: a push
// whose DeviceNotRegistered stops nothing). Not the token.
type Sent = { channel: Buffer | null; epoch: number; at: number };

// Expo push token, as returned by getExpoPushTokenAsync: ExponentPushToken[…] (or ExpoPushToken[…]).
export const isExpoPushToken = (t: string) => /^Expo(?:nent)?PushToken\[[\x21-\x5a\x5c\x5e-\x7e]{1,256}\]$/.test(t);

export type ExpoOptions = {
  stats: Stats;
  /** Called when Expo reports the token as DeviceNotRegistered: stop notifying this channel. */
  onUnregistered: (channel: Buffer, epoch: number) => void;
  baseUrl?: string;
  /** Delays before each retry after a network error, a 429 or a 5xx. */
  retryDelaysMs?: number[];
  /** Age at which a ticket's receipt is fetched (Expo recommends 15 minutes). */
  receiptDelayMs?: number;
  receiptIntervalMs?: number;
  /** Bound on remembered tickets; the oldest are forgotten first. */
  maxTickets?: number;
  now?: () => number;
};

/**
 * The message for one wake-up, as sent to Expo. `mutableContent`: iOS hands the notification to the
 * app's notification service extension before it shows it (aps `mutable-content`).
 */
export function wakeMessage(token: string, packet: Packet) {
  return { to: token, title: NOTIFICATION_TITLE, data: { cr: packet }, priority: "high", ttl: 30, sound: "default", mutableContent: true };
}

const errorCode = (t: Ticket | undefined): string => (typeof t?.details?.error === "string" ? t.details.error : "unknown");
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

export function createExpo(opts: ExpoOptions) {
  const base = opts.baseUrl ?? EXPO_PUSH_API;
  const retries = opts.retryDelaysMs ?? [1000, 2000];
  const receiptDelay = opts.receiptDelayMs ?? 15 * 60_000;
  const maxTickets = opts.maxTickets ?? 10_000;
  const now = opts.now ?? Date.now;
  const { stats } = opts;
  // Tickets awaiting their receipt: ticket id → channel and epoch. Memory only, at most ~15 minutes.
  const tickets = new Map<string, Sent>();
  let warnedUnauthorized = false;

  // Expo's own error texts quote the push token: only error codes are ever counted or logged.
  const requestFailed = async (r: Response, what: string) => {
    const body = (await r.json().catch(() => null)) as { errors?: { code?: unknown }[] } | null;
    const code = typeof body?.errors?.[0]?.code === "string" ? body.errors[0].code : `http_${r.status}`;
    stats.count(`${what}.${code}`);
    if (code === "UNAUTHORIZED" && !warnedUnauthorized) {
      warnedUnauthorized = true;
      log({ event: "expo unauthorized", hint: "the app's EAS project has enhanced push security enabled: no third-party relay can notify it" });
    }
  };

  // POST with a 5 s timeout per attempt; network errors, 429 and 5xx are retried (bounded: ~18 s at most).
  async function post(path: string, body: string): Promise<Response | undefined> {
    for (let attempt = 0; ; attempt++) {
      try {
        const r = await fetch(base + path, {
          method: "POST",
          headers: { accept: "application/json", "content-type": "application/json" },
          body,
          signal: AbortSignal.timeout(5000),
        });
        if ((r.status !== 429 && r.status < 500) || attempt >= retries.length) return r;
        await r.body?.cancel();
      } catch {
        if (attempt >= retries.length) return undefined;
      }
      await sleep(retries[attempt]!);
    }
  }

  function remember(id: string, sent: Sent) {
    if (tickets.size >= maxTickets) {
      tickets.delete(tickets.keys().next().value!);
      stats.count("expo.ticket_dropped");
    }
    tickets.set(id, sent);
  }

  /**
   * Sends one wake-up. Never throws: every outcome ends up in a counter. `channel` null: the token
   * may be stale (a pay link's), so its DeviceNotRegistered is only counted.
   */
  async function notify(channel: Buffer | null, epoch: number, token: string, packet: Packet): Promise<void> {
    const body = JSON.stringify([wakeMessage(token, packet)]);
    if (Buffer.byteLength(body) > MAX_PAYLOAD) return stats.count("push.too_big");
    const r = await post("/send", body);
    if (!r) return stats.count("push.network_error");
    if (!r.ok) return requestFailed(r, "push");
    const json = (await r.json().catch(() => null)) as { data?: Ticket[] | Ticket } | null;
    // One message sent as an array: one ticket back (accept a bare object as well).
    const ticket = Array.isArray(json?.data) ? json.data[0] : json?.data;
    if (ticket?.status === "ok" && typeof ticket.id === "string") {
      stats.count("push.ok");
      remember(ticket.id, { channel, epoch, at: now() });
      return;
    }
    const code = errorCode(ticket);
    stats.count(`push.${code}`);
    if (code === "DeviceNotRegistered" && channel) opts.onUnregistered(channel, epoch);
  }

  let checking: Promise<void> | undefined;
  /** Fetches the receipts of tickets older than receiptDelay, 1000 at most per call (Expo's limit). */
  function checkReceipts(): Promise<void> {
    checking ??= fetchReceipts()
      .catch(() => stats.count("receipt.error"))
      .finally(() => (checking = undefined));
    return checking;
  }

  async function fetchReceipts(): Promise<void> {
    // Expo keeps receipts 24 h: a ticket still here after a day of failed fetches is useless.
    for (const [id, sent] of tickets) {
      if (sent.at > now() - 24 * 3_600_000) break;
      tickets.delete(id);
      stats.count("receipt.expired");
    }
    const due: [string, Sent][] = [];
    const cutoff = now() - receiptDelay;
    for (const e of tickets) if (e[1].at <= cutoff && due.push(e) >= 1000) break;
    if (due.length === 0) return;
    const r = await post("/getReceipts", JSON.stringify({ ids: due.map(([id]) => id) }));
    if (!r) return stats.count("receipt.network_error");
    if (!r.ok) return requestFailed(r, "receipt");
    const json = (await r.json().catch(() => null)) as { data?: Record<string, Ticket> } | null;
    const receipts = json?.data && typeof json.data === "object" ? json.data : {};
    for (const [id, sent] of due) {
      tickets.delete(id);
      const receipt = Object.hasOwn(receipts, id) ? receipts[id] : undefined;
      if (!receipt) stats.count("receipt.missing");
      else if (receipt.status === "ok") stats.count("receipt.ok");
      else {
        const code = errorCode(receipt);
        stats.count(`receipt.${code}`);
        if (code === "DeviceNotRegistered" && sent.channel) opts.onUnregistered(sent.channel, sent.epoch);
      }
    }
  }

  const timer = setInterval(() => void checkReceipts(), opts.receiptIntervalMs ?? 60_000);
  timer.unref();

  return {
    notify,
    checkReceipts,
    get pendingReceipts() {
      return tickets.size;
    },
    /**
     * Stops fetching receipts and waits for a fetch in progress (it may still write to the database).
     * Receipts not fetched yet are forgotten: a later tap reports an unregistered token again.
     */
    async stop() {
      clearInterval(timer);
      await checking;
    },
  };
}
