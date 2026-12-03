import "./approvals-kit.css";

import { useEffect, useState } from "react";

import { Icon } from "./icons.js";

/** Props of [`Countdown`]. */
export interface CountdownProps {
  /** The deadline, in ms since the epoch. */
  readonly deadlineMs: number;
  /** The whole window, for the bar under a large countdown; no bar when absent. */
  readonly windowMs?: number;
  readonly size?: "sm" | "lg";
  /** Under this many ms left the countdown turns red (default 5 min). */
  readonly urgentMs?: number;
  /** Shown once the deadline has passed. */
  readonly expiredText?: string;
}

const URGENT_MS = 5 * 60_000;

/** `13:42`, or `1:02:05` past an hour. */
function remaining(ms: number): string {
  const s = Math.max(0, Math.floor(ms / 1000));
  const two = (n: number) => String(n).padStart(2, "0");
  const h = Math.floor(s / 3600);
  const m = Math.floor((s % 3600) / 60);
  return h > 0 ? `${h}:${two(m)}:${two(s % 60)}` : `${m}:${two(s % 60)}`;
}

/** The current time, updated once a second. */
function useNow(): number {
  const [now, setNow] = useState(() => Date.now());
  useEffect(() => {
    const t = setInterval(() => {
      setNow(Date.now());
    }, 1000);
    return () => {
      clearInterval(t);
    };
  }, []);
  return now;
}

/** Time left until a deadline, ticking each second: amber, then red when it's close. */
export function Countdown({ deadlineMs, windowMs, size = "sm", urgentMs = URGENT_MS, expiredText = "expired" }: CountdownProps) {
  const left = deadlineMs - useNow();
  const tone = left <= 0 ? "expired" : left <= urgentMs ? "urgent" : "running";
  return (
    <span className={`fort-countdown fort-countdown--${size} fort-countdown--${tone}`}>
      <span className="fort-countdown__time">
        {size === "sm" && <Icon name="clock" size={13} />}
        <span role="timer">{left <= 0 ? expiredText : remaining(left)}</span>
      </span>
      {windowMs !== undefined && windowMs > 0 && (
        <progress className="fort-countdown__bar" max={windowMs} value={Math.max(0, Math.min(left, windowMs))} aria-hidden="true" />
      )}
    </span>
  );
}
