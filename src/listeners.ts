// Phones listening on /v1/listen: an Android phone that receives its wake-ups through its own
// connection to the relay rather than through Expo (no Google services, or by its holder's choice).
// One WebSocket per phone, named by the SHA-256 of its listening token (hex), in memory only. A tap of
// one of its channels is sent there at once, beside the push, if any: {"type":"wake","cr":<packet>}.
//
// Every heartbeatMs each socket gets a ping, and a phone that did not answer the previous one is
// dropped; then {"type":"heartbeat"}. That traffic keeps the mobile network's NAT from closing the
// idle connection, and the heartbeat tells the phone its connection still lives: it cannot see the
// pings (its WebSocket client, OkHttp, answers them by itself).
import type { WebSocket } from "ws";
import type { Packet } from "./crypto.ts";

/** `unit`: the client's address unit, as an opaque tag (limits.ts createUnitTag). */
type Listener = { ws: WebSocket; alive: boolean; unit: string };

export function createListeners(opts: { heartbeatMs: number; count?: (name: string) => void }) {
  const count = opts.count ?? (() => {});
  const sockets = new Map<string, Listener>();
  // Sockets per address unit: incremented in attach, decremented in forget.
  const perUnit = new Map<string, number>();
  const hello = JSON.stringify({ type: "hello", heartbeatSeconds: Math.round(opts.heartbeatMs / 1000) });
  const heartbeat = JSON.stringify({ type: "heartbeat" });

  // The only way out of `sockets`. False if `l` is no longer the socket listed for `key`.
  const forget = (key: string, l: Listener): boolean => {
    if (sockets.get(key) !== l) return false;
    sockets.delete(key);
    const n = (perUnit.get(l.unit) ?? 1) - 1;
    if (n > 0) perUnit.set(l.unit, n);
    else perUnit.delete(l.unit);
    return true;
  };

  const beat = () => {
    for (const [key, l] of sockets) {
      if (!l.alive) {
        // No pong since the last beat: a phone gone without closing (out of coverage, its NAT
        // mapping dropped). Its memory is freed; the phone reconnects when it notices.
        count("listen.dead");
        forget(key, l);
        l.ws.terminate();
        continue;
      }
      l.alive = false;
      try {
        l.ws.ping();
        l.ws.send(heartbeat);
      } catch {}
    }
  };
  const timer = setInterval(beat, opts.heartbeatMs);
  timer.unref();

  return {
    get size() {
      return sockets.size;
    },
    has: (key: string) => sockets.has(key),
    keys: () => [...sockets.keys()],

    /**
     * Whether a phone may listen with `key` from `unit`: "busy" when `max` phones already listen,
     * "address" when `maxPerUnit` already listen from its unit (0: no limit). A phone that connects
     * again takes no new place: its former socket is not counted.
     */
    admits(key: string, unit: string, max: number, maxPerUnit: number): "ok" | "busy" | "address" {
      const previous = sockets.get(key);
      if (sockets.size - (previous ? 1 : 0) >= max) return "busy";
      const here = (perUnit.get(unit) ?? 0) - (previous?.unit === unit ? 1 : 0);
      if (maxPerUnit > 0 && here >= maxPerUnit) return "address";
      return "ok";
    },

    /** A phone's socket, once the relay checked its token. A phone that reconnects replaces its old socket. */
    attach(key: string, ws: WebSocket, unit: string): void {
      const previous = sockets.get(key);
      if (previous) {
        count("listen.replaced");
        forget(key, previous);
        try {
          previous.ws.close(4000);
        } catch {}
      }
      const l: Listener = { ws, alive: true, unit };
      sockets.set(key, l);
      perUnit.set(unit, (perUnit.get(unit) ?? 0) + 1);
      count("listen.open");
      ws.on("pong", () => {
        l.alive = true;
      });
      const gone = () => forget(key, l);
      ws.on("close", gone);
      ws.on("error", gone);
      // The phone sends nothing on this socket: its messages are not read (4 KiB at most, as /wait).
      ws.send(hello);
    },

    /** Closes the socket listening with `key`, if any, with `code`. True if there was one. */
    drop(key: string, code: number): boolean {
      const l = sockets.get(key);
      if (!l || !forget(key, l)) return false;
      try {
        l.ws.close(code);
      } catch {}
      return true;
    },

    /** Sends a tap's wake-up packet to the phone that listens with this key. False: not connected. */
    deliver(key: string, packet: Packet): boolean {
      const l = sockets.get(key);
      if (!l || l.ws.readyState !== l.ws.OPEN) return false;
      l.ws.send(JSON.stringify({ type: "wake", cr: packet }));
      return true;
    },

    /** Graceful stop: every phone is told the relay restarts (1012), and reconnects later. */
    closeAll(): void {
      clearInterval(timer);
      for (const l of sockets.values()) {
        try {
          l.ws.close(1012);
        } catch {}
      }
      sockets.clear();
      perUnit.clear();
    },
  };
}

export type Listeners = ReturnType<typeof createListeners>;
