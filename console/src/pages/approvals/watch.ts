// The live queue: `WatchApprovals` (design/17 §3.4 step 6). A snapshot, `snapshot_end`, then
// changes, including decisions made in Slack. After a drop it resumes from the last token.
import type { Client } from "@connectrpc/connect";
import { useEffect, useState } from "react";

import { type FortError, toFortError } from "../../api/errors.js";
import {
  type Approval,
  ApprovalService,
  ApprovalState,
  type WatchApprovalsResponse,
} from "../../gen/fort/v1/approval_service_pb.js";
import { msOf } from "./format.js";

/** What the watch has delivered so far. */
export interface WatchState {
  readonly approvals: ReadonlyMap<string, Approval>;
  readonly resumeToken: string;
  readonly synced: boolean;
  /** A full snapshot or replay/catch-up recovery barrier completed on this connection. */
  readonly fresh: boolean;
  readonly reconnecting: boolean;
  readonly error: FortError | undefined;
  /** Rows of the snapshot this stream is sending, until its `snapshot_end`. */
  readonly snapshot: ReadonlyMap<string, Approval> | null;
}

/** @internal (tests) */
export const EMPTY_WATCH: WatchState = {
  approvals: new Map(), resumeToken: "", synced: false, fresh: false,
  reconnecting: false, error: undefined, snapshot: null,
};

/** A new stream opened: what it sends before `snapshot_end` is a snapshot. @internal (tests) */
export function beginStream(state: WatchState): WatchState {
  return { ...state, fresh: false, snapshot: new Map() };
}

/** A snapshot replaces cached rows. A resume-eligible heartbeat confirms queued replay and
 *  catch-up, preserving the cache; it is not a fence for all concurrent live revisions.
 *  @internal (tests) */
export function applyWatchEvent(state: WatchState, res: WatchApprovalsResponse, resumeRecoveryEligible = false): WatchState {
  const resumeToken = res.resumeToken !== "" ? res.resumeToken : state.resumeToken;
  const next = { ...state, resumeToken, reconnecting: false };
  switch (res.event.case) {
    case "upsert": {
      const a = res.event.value;
      const approvals = new Map(state.approvals).set(a.id, a);
      const snapshot = state.snapshot === null ? null : new Map(state.snapshot).set(a.id, a);
      return { ...next, approvals, snapshot };
    }
    case "snapshotEnd":
      return { ...next, approvals: state.snapshot ?? state.approvals, synced: true, fresh: true, error: undefined, snapshot: null };
    case "heartbeat":
      return resumeRecoveryEligible ? { ...next, fresh: true, error: undefined, snapshot: null } : next;
    default:
      return next;
  }
}

/** Pending approvals (newest request first) and decided ones (newest decision first). */
export function splitQueue(approvals: ReadonlyMap<string, Approval>): {
  readonly pending: readonly Approval[];
  readonly decided: readonly Approval[];
} {
  const all = [...approvals.values()];
  const by = (pick: (a: Approval) => number | undefined) => (x: Approval, y: Approval) => (pick(y) ?? 0) - (pick(x) ?? 0);
  return {
    pending: all.filter((a) => a.state === ApprovalState.PENDING).sort(by((a) => msOf(a.requestedTime))),
    decided: all
      .filter((a) => a.state !== ApprovalState.PENDING && a.state !== ApprovalState.UNSPECIFIED)
      .sort(by((a) => msOf(a.decidedTime) ?? msOf(a.expiresTime))),
  };
}

const RETRY_MIN_MS = 1_000;
const RETRY_MAX_MS = 30_000;

function endStream(state: WatchState, error: FortError | undefined): WatchState {
  return { ...state, fresh: false, reconnecting: true, error: error ?? state.error };
}

function waitForRetry(ms: number, signal: AbortSignal): Promise<void> {
  return new Promise((resolve) => {
    if (signal.aborted) { resolve(); return; }
    const done = () => {
      clearTimeout(timer);
      signal.removeEventListener("abort", done);
      resolve();
    };
    const timer = setTimeout(done, ms);
    signal.addEventListener("abort", done, { once: true });
  });
}

/** One client lifetime, retaining rows and diagnostics while its connections retry. */
export function useApprovalWatch(client: Client<typeof ApprovalService>): WatchState {
  const [current, setCurrent] = useState({ client, state: EMPTY_WATCH });
  useEffect(() => {
    const abort = new AbortController();
    let token = "";
    let hasCompletedBaseline = false;
    // A read of the signal that the compiler doesn't narrow across awaits.
    const aborted = () => abort.signal.aborted;
    const update = (change: (state: WatchState) => WatchState) => {
      setCurrent((previous) => aborted() ? previous : {
        client, state: change(previous.client === client ? previous.state : EMPTY_WATCH),
      });
    };
    void (async () => {
      let delay = RETRY_MIN_MS;
      while (!abort.signal.aborted) {
        const requestedResumeToken = token;
        let resumeRecoveryEligible = requestedResumeToken !== "" && hasCompletedBaseline;
        update(beginStream);
        let error: FortError | undefined;
        try {
          for await (const res of client.watchApprovals({ resumeToken: requestedResumeToken }, { signal: abort.signal })) {
            if (aborted()) return;
            token = res.resumeToken !== "" ? res.resumeToken : token;
            // Snapshot fallback rows have empty tokens, unlike replay/catch-up deltas.
            if (res.event.case === "upsert" && res.resumeToken === "") resumeRecoveryEligible = false;
            const eligible = resumeRecoveryEligible;
            if (res.event.case === "heartbeat") resumeRecoveryEligible = false;
            if (res.event.case === "snapshotEnd") hasCompletedBaseline = true;
            delay = RETRY_MIN_MS;
            update((state) => applyWatchEvent(state, res, eligible));
          }
        } catch (e) {
          if (aborted()) return;
          error = toFortError(e);
        }
        if (aborted()) return;
        update((state) => endStream(state, error));
        await waitForRetry(delay, abort.signal);
        delay = Math.min(delay * 2, RETRY_MAX_MS);
      }
    })();
    return () => {
      abort.abort();
    };
  }, [client]);
  return current.client === client ? current.state : EMPTY_WATCH;
}
