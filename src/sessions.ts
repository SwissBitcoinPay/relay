// In-memory pairing of one payment: the terminal on /cb/<session> (HTTP, LUD-03 callback) and the
// phone on /wait/<session> (WebSocket). Sessions are created by /w, used once, and never written to
// disk: a restart ends them cleanly ("relay restarting") and the cardholder taps again.
import type { WebSocket } from "ws";
import type { Packet } from "./crypto.ts";

export type Result = { status: number; body: { status: "OK" } | { status: "ERROR"; reason: string } };
/** The terminal's invoice, with the payee proof it may add (LUD-06 metadata, LUD-21 verify URL). */
export type Invoice = { pr: string; metadata?: string; verify?: string };
/**
 * A terminal waiting on /cb: its invoice for the phone, until when it waits (performance.now()), and
 * its address unit (an opaque tag).
 */
type Waiting = {
  invoice: Invoice & { k1: string };
  until: number;
  unit: string;
  resolve: (r: Result) => void;
  timer: NodeJS.Timeout;
};
export type Session = {
  k1: string;
  wsToken: string;
  /** Hex channel id, to withdraw the session's unclaimed wake-up packet. */
  channel: string;
  ws?: WebSocket;
  /**
   * The phone's socket asked to hand the session over (`{"hold":true}`): its close leaves the
   * session to the next socket with the token, instead of failing the terminal.
   */
  held?: boolean;
  /** The sealed wake-up packet, offered again to the owner when a held socket closes. */
  packet?: Packet;
  /** Whether the packet may still be offered (sessionTtlMs after /w). */
  offerOpen: boolean;
  waiting?: Waiting;
  done: boolean;
  expiry: NodeJS.Timeout;
  /** Ends the packet's availability to the owner sessionTtlMs after /w, whatever happens to the session. */
  offerExpiry: NodeJS.Timeout;
};

export const OK: Result = { status: 200, body: { status: "OK" } };
/**
 * LNURL error shape. 200 for an outcome of the protocol (the terminal reads the body), 4xx/5xx
 * otherwise. The relay writes no text of its own: `reason` is empty, the HTTP status and the moment
 * tell what happened. The only words a terminal is ever shown are the cardholder's app's, forwarded
 * as it wrote them (`declined`), in the cardholder's language.
 */
export const lnError = (status = 200): Result => ({ status, body: { status: "ERROR", reason: "" } });

/** The longest reason forwarded from the phone, in UTF-16 code units. */
export const MAX_REASON = 200;

/**
 * The phone's reason as the terminal receives it: as written, cut at MAX_REASON without splitting
 * a surrogate pair; empty when it is not a string.
 */
export const declined = (reason: unknown): Result => {
  if (typeof reason !== "string") return lnError();
  let cut = reason.slice(0, MAX_REASON);
  const last = cut.charCodeAt(cut.length - 1);
  if (reason.length > MAX_REASON && last >= 0xd800 && last <= 0xdbff) cut = cut.slice(0, -1);
  return { status: 200, body: { status: "ERROR", reason: cut } };
};

/** How a session ended for its terminal, as counted (session.ok, session.declined…). */
type Outcome = "ok" | "declined" | "disconnected" | "timeout" | "restarting";

/**
 * What the phone receives: the terminal's invoice as is (absent fields are left out), and how many
 * milliseconds the terminal still waits for the answer (`waitMs`), as of the moment it is sent: a
 * phone that connects late has less time. The phone answers within it, or not at all: a payment
 * that leaves after the terminal stopped waiting would be paid while the terminal shows a failure.
 */
const invoiceMessage = ({ invoice: { pr, k1, metadata, verify }, until }: Waiting) =>
  JSON.stringify({ pr, k1, metadata, verify, waitMs: Math.max(0, Math.floor(until - performance.now())) });

export function createSessions(opts: { waitMs: number; sessionTtlMs: number; count?: (name: string) => void }) {
  const count = opts.count ?? (() => {});
  const sessions = new Map<string, Session>();
  // Wake-up packets not yet claimed, per channel: what an open app can fetch without a notification.
  const unclaimed = new Map<string, Map<string, Packet>>();
  // Sessions whose `waiting` is set: incremented where it is set, decremented in settle, where it is cleared.
  let terminalsWaiting = 0;
  // The same, per channel and per address unit (absent at 0).
  const perChannel = new Map<string, number>();
  const perUnit = new Map<string, number>();
  const add = (m: Map<string, number>, k: string, d: number) => {
    const n = (m.get(k) ?? 0) + d;
    if (n > 0) m.set(k, n);
    else m.delete(k);
  };

  const unclaim = (s: Session, id: string) => {
    const m = unclaimed.get(s.channel);
    if (m?.delete(id) && m.size === 0) unclaimed.delete(s.channel);
  };

  // Offers the session's packet to its owner (GET /v1/channel/pending), while the offer is open.
  const reoffer = (s: Session, id: string) => {
    if (!s.packet || !s.offerOpen) return;
    let m = unclaimed.get(s.channel);
    if (!m) unclaimed.set(s.channel, (m = new Map()));
    m.set(id, s.packet);
  };

  // Answers the waiting terminal, once. From then on a second /cb or a late phone gets 409.
  const settle = (s: Session, r: Result, outcome: Outcome) => {
    if (!s.waiting) return;
    clearTimeout(s.waiting.timer);
    const { resolve, unit } = s.waiting;
    s.waiting = undefined;
    terminalsWaiting--;
    add(perChannel, s.channel, -1);
    add(perUnit, unit, -1);
    s.done = true;
    count(`session.${outcome}`);
    resolve(r);
  };

  // The only exit: settle a waiting terminal, close the phone's socket, forget everything.
  const drop = (id: string, why: "expired" | "restarting") => {
    const s = sessions.get(id);
    if (!s) return;
    sessions.delete(id);
    clearTimeout(s.expiry);
    clearTimeout(s.offerExpiry);
    unclaim(s, id);
    if (!s.waiting && !s.done) count("session.unused"); // the terminal never called /cb
    settle(s, lnError(), why === "restarting" ? "restarting" : "timeout");
    try {
      s.ws?.close(1000);
    } catch {}
  };

  return {
    get: (id: string) => sessions.get(id),
    get size() {
      return sessions.size;
    },
    /** Terminals waiting on /cb for the phone's answer. */
    get terminalsWaiting() {
      return terminalsWaiting;
    },
    /** Terminals waiting on /cb for a phone of this channel (hex id). */
    waitingFor: (channel: string) => perChannel.get(channel) ?? 0,
    /** Terminals waiting on /cb from this address unit. */
    waitingFrom: (unit: string) => perUnit.get(unit) ?? 0,

    create(id: string, init: { k1: string; wsToken: string; channel: string }): void {
      const s: Session = {
        ...init,
        done: false,
        offerOpen: true,
        expiry: setTimeout(() => drop(id, "expired"), opts.sessionTtlMs),
        offerExpiry: setTimeout(() => {
          s.offerOpen = false;
          unclaim(s, id);
        }, opts.sessionTtlMs),
      };
      sessions.set(id, s);
    },

    /** Keeps the sealed packet for the channel owner while the session is alive and unclaimed. */
    offer(id: string, packet: Packet): void {
      const s = sessions.get(id);
      if (!s || s.ws || s.done) return;
      s.packet = packet;
      reoffer(s, id);
    },

    /** Hands the owner its unclaimed packets, once. */
    takeUnclaimed(channel: string): Packet[] {
      const m = unclaimed.get(channel);
      unclaimed.delete(channel);
      return m ? [...m.values()] : [];
    },

    forgetChannel(channel: string): void {
      unclaimed.delete(channel);
    },

    /** The phone's socket, after the token check. Returns false if another phone got there first. */
    attach(id: string, ws: WebSocket): boolean {
      const s = sessions.get(id);
      if (!s || s.ws || s.done) return false;
      s.ws = ws;
      s.held = false;
      unclaim(s, id);
      if (s.waiting) ws.send(invoiceMessage(s.waiting));
      ws.on("message", (raw) => {
        if (s.ws !== ws || s.done) return;
        let reply: { ok?: unknown; reason?: unknown; hold?: unknown };
        try {
          reply = JSON.parse(String(raw));
        } catch {
          return;
        }
        // The phone hands the session over (an iPhone's notification service extension, to the
        // app its holder opens): before or after the terminal's invoice, until it answers.
        if (reply?.hold === true) {
          s.held = true;
          return;
        }
        if (!s.waiting) return;
        if (reply?.ok === true) settle(s, OK, "ok");
        else if (reply?.ok === false) settle(s, declined(reply.reason), "declined");
      });
      const gone = () => {
        if (s.ws !== ws) return;
        s.ws = undefined;
        if (s.held && !s.done) {
          // Handed over: the terminal keeps waiting (its own timer ends it), and the next socket
          // with the token gets the invoice with what is left of the wait.
          s.held = false;
          count("session.handed_over");
          reoffer(s, id);
          return;
        }
        settle(s, lnError(), "disconnected");
      };
      ws.on("close", gone);
      ws.on("error", gone);
      return true;
    },

    /**
     * The terminal's invoice: forwarded to the phone now or when it connects (with what is left of
     * the wait, invoiceMessage), answered within waitMs. The caller has checked that the session is
     * neither waiting nor done. The relay checks nothing of the payee proof: the phone does, against
     * the service that issued the invoice.
     */
    async callback(id: string, { pr, metadata, verify }: Invoice, unit: string): Promise<Result> {
      const s = sessions.get(id)!;
      // The session lives waitMs more (+1 s so that the timeout answers first).
      clearTimeout(s.expiry);
      s.expiry = setTimeout(() => drop(id, "expired"), opts.waitMs + 1000);
      // The executor runs synchronously: `waiting` is set before any other request is handled.
      const result = await new Promise<Result>((resolve) => {
        const waiting: Waiting = {
          invoice: { pr, k1: s.k1, metadata, verify },
          until: performance.now() + opts.waitMs,
          unit,
          resolve,
          timer: setTimeout(() => settle(s, lnError(), "timeout"), opts.waitMs),
        };
        s.waiting = waiting;
        terminalsWaiting++;
        add(perChannel, s.channel, 1);
        add(perUnit, unit, 1);
        if (s.ws && s.ws.readyState === s.ws.OPEN) s.ws.send(invoiceMessage(waiting));
      });
      unclaim(s, id);
      try {
        s.ws?.close(1000);
      } catch {}
      s.ws = undefined;
      return result;
    },

    /** Graceful shutdown: every waiting terminal gets a JSON answer, not a cut connection. */
    dropAll(): void {
      for (const id of [...sessions.keys()]) drop(id, "restarting");
    },
  };
}

export type Sessions = ReturnType<typeof createSessions>;
