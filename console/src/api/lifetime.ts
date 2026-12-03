// A terminal document-local fence. The generation is equality metadata, never authentication.
import { Code, ConnectError } from "@connectrpc/connect";

import { parseSessionGeneration, type SessionGeneration } from "./session.js";

export type EndCause = "replacement" | "signed_out" | "expired" | "invalid" | "dispose";
export interface SessionLifetime {
  readonly generation: SessionGeneration;
  readonly signal: AbortSignal;
  isCurrent(): boolean;
  assertCurrent(): void;
  runIfCurrent(effect: () => void): boolean;
  invalidate(cause: EndCause): void;
}
export function createSessionLifetime(generation: SessionGeneration): SessionLifetime {
  if (parseSessionGeneration(generation) === undefined) throw new Error("Invalid session generation");
  const abort = new AbortController();
  const assertCurrent = () => {
    if (abort.signal.aborted) throw new ConnectError("Session ended", Code.Canceled);
  };
  return {
    generation, signal: abort.signal,
    isCurrent: () => !abort.signal.aborted,
    assertCurrent,
    runIfCurrent: (effect) => {
      if (abort.signal.aborted) return false;
      effect();
      return true;
    },
    invalidate: () => { abort.abort(); },
  };
}

/** Reject promptly even when a test transport or an already queued result ignores abort. */
export function untilAborted<T>(pending: Promise<T>, signal: AbortSignal): Promise<T> {
  return new Promise<T>((resolve, reject) => {
    const abort = () => { reject(new ConnectError("Session ended", Code.Canceled)); };
    signal.addEventListener("abort", abort, { once: true });
    if (signal.aborted) abort();
    void pending.then(resolve, reject).finally(() => { signal.removeEventListener("abort", abort); });
  });
}
