// Calls an RPC when `key` changes and keeps the latest answer or error. The call is aborted
// when the component unmounts or `key` changes.
import { useEffect, useRef, useState } from "react";

import { useSessionLifetime } from "./clients.js";
import { type SessionLifetime } from "./lifetime.js";
import { type FortError, toFortError } from "./errors.js";

/** The state of one call. */
export interface RpcState<T> {
  readonly data: T | undefined;
  readonly error: FortError | undefined;
}

/** Runs `call` once per distinct `key`. */
export function useRpc<T>(key: string, call: (signal: AbortSignal) => Promise<T>): RpcState<T> {
  const lifetime = useSessionLifetime();
  const [state, setState] = useState<RpcState<T> & { readonly owner: SessionLifetime }>({ owner: lifetime, data: undefined, error: undefined });
  const latest = useRef(call);
  useEffect(() => {
    latest.current = call;
  });
  useEffect(() => {
    const abort = new AbortController();
    const signal = AbortSignal.any([abort.signal, lifetime.signal]);
    latest.current(signal).then(
      (data) => {
        if (!signal.aborted && lifetime.isCurrent()) setState({ owner: lifetime, data, error: undefined });
      },
      (error: unknown) => {
        if (!signal.aborted && lifetime.isCurrent()) setState({ owner: lifetime, data: undefined, error: toFortError(error) });
      },
    );
    return () => {
      abort.abort();
    };
  }, [key, lifetime]);
  return state.owner === lifetime && lifetime.isCurrent() ? state : { data: undefined, error: undefined };
}
