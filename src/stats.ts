// Anonymous technical counters, the only trace of activity: summed in memory and written as one
// log line per period, then reset. No identifier, no per-event line, no timestamp finer than the period.
import { log } from "./log.ts";

export function createStats(periodMs = 3_600_000) {
  let counts: Record<string, number> = {};
  const flush = () => {
    if (Object.keys(counts).length === 0) return;
    log({ event: "stats", periodMinutes: Math.round(periodMs / 60_000), counts });
    counts = {};
  };
  const timer = setInterval(flush, periodMs);
  timer.unref();
  return {
    count(name: string, n = 1) {
      counts[name] = (counts[name] ?? 0) + n;
    },
    snapshot: () => ({ ...counts }),
    /** Writes what is left and stops. */
    stop() {
      clearInterval(timer);
      flush();
    },
  };
}

export type Stats = ReturnType<typeof createStats>;
