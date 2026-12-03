// What the session banner shows; computed by SessionGate (design/17 §3.2, §4).
import { createContext, useContext } from "react";

/** The banner state. */
export type BannerState =
  | { readonly kind: "none" }
  | { readonly kind: "expiring"; readonly msLeft: number }
  | { readonly kind: "changed" };

export const BannerContext = createContext<BannerState>({ kind: "none" });

/** The banner state for the shell. */
export function useBanner(): BannerState {
  return useContext(BannerContext);
}

/** The banner shows this long before the session's first deadline. */
export const WARN_BEFORE_MS = 5 * 60_000;
