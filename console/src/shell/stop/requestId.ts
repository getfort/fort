// API-007: one UUIDv4 `request_id` per dialog opening, reused by every retry and double click.
import { useState } from "react";

/** A fresh id each time `open` turns true, stable until the dialog closes. */
export function useDialogRequestId(open: boolean): string {
  const [state, setState] = useState(() => ({ open, id: open ? crypto.randomUUID() : "" }));
  if (state.open !== open) {
    // Adjusting state while rendering (react.dev "storing information from previous renders").
    const next = { open, id: open ? crypto.randomUUID() : "" };
    setState(next);
    return next.id;
  }
  return state.id;
}

/** After a submit the fields keep what was sent: a retry resends the same request (API-007). */
export const SENT = "sent; a retry uses the same request and reason";
export const ignore = () => undefined;
