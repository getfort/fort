import { useSessionLifetime } from "../../api/clients.js";
// One identity write at a time. Identity writes carry no `request_id`, so a second click while a
// call is in flight is dropped here: a double click sends one call. A success bumps the page's
// refresh key, which every Access read is keyed on.
import { createContext, createElement, type ReactNode, useCallback, useContext, useEffect, useMemo, useRef, useState } from "react";

import { toFortError } from "../../api/errors.js";
import { errorText } from "./errorText.js";

interface Refresh {
  readonly key: number;
  readonly bump: () => void;
}

const RefreshContext = createContext<Refresh>({ key: 0, bump: () => undefined });

/** Holds the refresh key for everything below it. */
export function RefreshProvider({ children }: { readonly children: ReactNode }) {
  const lifetime = useSessionLifetime();
  const [key, setKey] = useState(0);
  const bump = useCallback(() => { lifetime.runIfCurrent(() => { setKey((k) => k + 1); }); }, [lifetime]);
  const value = useMemo(() => ({ key, bump }), [key, bump]);
  return createElement(RefreshContext.Provider, { value }, children);
}

/** The current refresh key: put it in `useRpc` keys so reads follow writes. */
export function useRefreshKey(): number {
  return useContext(RefreshContext).key;
}

/** Bumps the refresh key by hand, for a write whose refresh waits (see `useAction`'s `defer`). */
export function useRefreshBump(): () => void {
  return useContext(RefreshContext).bump;
}

/** The state of one write control. */
export interface Action<A extends readonly unknown[], R> {
  /** Runs the call unless one is in flight; the answer, or `undefined` when refused. */
  readonly run: (...args: A) => Promise<R | undefined>;
  readonly busy: boolean;
  /** The refusal in plain words. */
  readonly error: string | undefined;
}

/** Wraps `call` as a write control. With `defer`, a success does not refresh: the caller bumps
 *  the key itself later (IssueToken waits until its one-time dialog closes, so no re-read can
 *  unmount the dialog while it holds the secret). */
export function useAction<A extends readonly unknown[], R>(call: (...args: A) => Promise<R>, opts?: { readonly defer?: boolean }): Action<A, R> {
  const lifetime = useSessionLifetime();
  const defer = opts?.defer === true;
  const { bump } = useContext(RefreshContext);
  const inFlight = useRef(false);
  const latest = useRef(call);
  useEffect(() => {
    latest.current = call;
  });
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string>();
  const run = useCallback(
    async (...args: A): Promise<R | undefined> => {
      if (!lifetime.isCurrent() || inFlight.current) return undefined;
      inFlight.current = true;
      setBusy(true);
      setError(undefined);
      try {
        const result = await latest.current(...args);
        if (!lifetime.isCurrent()) return undefined;
        if (!defer) bump();
        return lifetime.isCurrent() ? result : undefined;
      } catch (e) {
        if (lifetime.isCurrent()) setError(errorText(toFortError(e)));
        return undefined;
      } finally {
        if (lifetime.isCurrent()) { inFlight.current = false; setBusy(false); }
      }
    },
    [bump, defer, lifetime],
  );
  return { run, busy, error };
}
