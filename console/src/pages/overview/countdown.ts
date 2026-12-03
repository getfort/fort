// A ticking clock for countdowns and ages.
import { useEffect, useState } from "react";

/** `Date.now()`, refreshed every `intervalMs`. */
export function useNow(intervalMs = 1_000): number {
  const [now, setNow] = useState(() => Date.now());
  useEffect(() => {
    const timer = setInterval(() => { setNow(Date.now()); }, intervalMs);
    return () => { clearInterval(timer); };
  }, [intervalMs]);
  return now;
}

/** `13:42` until `deadline`, `1:02:05` past an hour, or "expired". */
export function formatRemaining(deadline: number, now: number): string {
  const left = Math.ceil((deadline - now) / 1_000);
  if (left <= 0) return "expired";
  const h = Math.floor(left / 3_600);
  const m = Math.floor((left % 3_600) / 60);
  const s = String(left % 60).padStart(2, "0");
  return h > 0 ? `${h}:${String(m).padStart(2, "0")}:${s}` : `${m}:${s}`;
}

/** A key that changes every `intervalMs` and whenever `signature` changes: reads keyed on it are
 *  refreshed on a bounded cadence, and at once when what they depend on changes. */
export function useRefreshKey(signature: string, intervalMs = 15_000): string {
  const [tick, setTick] = useState(0);
  useEffect(() => {
    const timer = setInterval(() => { setTick((n) => n + 1); }, intervalMs);
    return () => { clearInterval(timer); };
  }, [intervalMs]);
  return `${tick}|${signature}`;
}
