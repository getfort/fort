// The console's half of a step-up (design/17 §3.4, D2). It begins a decision and watches it; it
// can never complete one (CON-001). fortd alone holds the device code and applies the decision
// when the IdP returns tokens. The only ApprovalService calls here are BeginDecision,
// GetChallenge and CancelChallenge.
import { durationFromMs } from "@bufbuild/protobuf/wkt";
import { useCallback, useEffect, useRef, useState } from "react";

import { useClient, useSessionLifetime } from "../../api/clients.js";
import { type FortError, toFortError } from "../../api/errors.js";
import {
  type Approval,
  ApprovalService,
  type BeginDecisionResponse,
  ChallengeState,
  type Decision,
  type GetChallengeResponse,
  type GrantScope,
} from "../../gen/fort/v1/approval_service_pb.js";
import { msOf } from "./format.js";

/** What the person chose. */
export interface DecisionRequest {
  readonly approvalId: string;
  readonly decision: Decision;
  readonly scope: GrantScope;
  readonly comment: string;
}

/** The URL the console opens, and whether it may open it. */
export interface Verification {
  readonly url: string;
  /** Only an absolute `https:` URL is ever opened (design/17 §3.8). */
  readonly openable: boolean;
  /** False when the IdP sent no `verification_uri_complete`: the person types the code. */
  readonly complete: boolean;
  /** Present (true) for the console's own password confirmation page, a relative path. */
  readonly local?: true;
}

/** The only local confirmation address the console opens: its own page for one challenge. */
const LOCAL_CONFIRMATION = /^\/auth\/local\/confirm\/[0-9A-HJKMNP-TV-Z]{26}$/;

/** True for exactly `/auth/local/confirm/<26-character id>`. @internal (tests) */
export function isLocalConfirmationPath(value: string): boolean {
  return LOCAL_CONFIRMATION.test(value);
}

/** True for an absolute `https:` URL. @internal (tests) */
export function isHttpsUrl(value: string): boolean {
  try {
    return new URL(value).protocol === "https:";
  } catch {
    return false;
  }
}

/** `verification_uri_complete`, or `verification_uri` when an IdP omits it (M0 L-K4, C-26). */
export function pickVerification(res: BeginDecisionResponse): Verification {
  if (res.localConfirmationUri !== "") {
    // A password confirmation: only the console's own page for this challenge is ever opened.
    return { url: res.localConfirmationUri, openable: isLocalConfirmationPath(res.localConfirmationUri), complete: true, local: true };
  }
  const complete = res.verificationUriComplete !== "";
  const url = complete ? res.verificationUriComplete : res.verificationUri;
  return { url, openable: isHttpsUrl(url), complete };
}

/** Opens `url` in a new window with no opener and no referrer. With `noopener` the browser
 *  returns null whether or not the window opened, so nothing is inferred from the result. */
function openVerification(v: Verification): void {
  if (v.openable) window.open(v.url, "_blank", "noopener,noreferrer");
}

/** Where the step-up is. */
export type StepUpPhase =
  | { readonly kind: "idle" }
  | { readonly kind: "starting" }
  | { readonly kind: "waiting"; readonly begin: BeginDecisionResponse; readonly lostContact: boolean }
  | { readonly kind: "completed"; readonly begin: BeginDecisionResponse; readonly approval: Approval | undefined }
  | { readonly kind: "failed"; readonly begin: BeginDecisionResponse; readonly failure: string }
  | { readonly kind: "cancelled"; readonly begin: BeginDecisionResponse }
  | { readonly kind: "error"; readonly error: FortError; readonly begin: BeginDecisionResponse | undefined };

const LONG_POLL_MS = 25_000;
const MIN_POLL_GAP_MS = 1_000;
const RETRY_MS = 2_000;

const sleep = (ms: number, signal: AbortSignal) =>
  new Promise<void>((resolve) => {
    const t = setTimeout(resolve, ms);
    signal.addEventListener("abort", () => { clearTimeout(t); resolve(); }, { once: true });
  });

/** The terminal phase for a challenge answer, or undefined while it is still waiting. */
function settled(begin: BeginDecisionResponse, res: Pick<GetChallengeResponse, "state" | "failure" | "approval">): StepUpPhase | undefined {
  switch (res.state) {
    case ChallengeState.COMPLETED:
      return { kind: "completed", begin, approval: res.approval };
    case ChallengeState.FAILED:
      return { kind: "failed", begin, failure: res.failure };
    case ChallengeState.CANCELLED:
      return { kind: "cancelled", begin };
    default:
      return undefined;
  }
}

/** Runs one step-up at a time: `start` on a click, `cancel`, `reopen`, `reset` after the outcome. */
export function useStepUp() {
  const lifetime = useSessionLifetime();
  const client = useClient(ApprovalService);
  const [phase, setPhase] = useState<StepUpPhase>({ kind: "idle" });
  // A cancel that failed: the challenge is still running, so the dialog keeps watching it and
  // offers Cancel again.
  const [cancelError, setCancelError] = useState<FortError | undefined>(undefined);
  // The running step-up; set synchronously so a double click begins only once.
  const run = useRef<{ begin: BeginDecisionResponse | undefined; poll: AbortController } | null>(null);
  const mounted = useRef(true);

  useEffect(() => {
    mounted.current = true;
    const abort = () => { run.current?.poll.abort(); };
    lifetime.signal.addEventListener("abort", abort, { once: true });
    if (!lifetime.isCurrent()) abort();
    return () => {
      lifetime.signal.removeEventListener("abort", abort);
      mounted.current = false;
      // Stop watching; the challenge itself keeps running in fortd until it ends.
      run.current?.poll.abort();
    };
  }, [lifetime]);

  const show = useCallback((p: StepUpPhase) => {
    if (mounted.current && lifetime.isCurrent()) setPhase(p);
  }, [lifetime]);

  const poll = useCallback(
    async (begin: BeginDecisionResponse, signal: AbortSignal) => {
      const expires = msOf(begin.expiresTime) ?? 0;
      // A read of the signal that the compiler doesn't narrow across awaits.
      const aborted = () => signal.aborted;
      while (!signal.aborted && lifetime.isCurrent()) {
        const asked = Date.now();
        try {
          const res = await client.getChallenge(
            { challengeId: begin.challengeId, wait: durationFromMs(LONG_POLL_MS) },
            { signal, timeoutMs: LONG_POLL_MS + 10_000 },
          );
          if (aborted() || !lifetime.isCurrent()) return;
          const done = settled(begin, res);
          if (done !== undefined) {
            show(done);
            return;
          }
          show({ kind: "waiting", begin, lostContact: false });
          if (Date.now() - asked < MIN_POLL_GAP_MS) await sleep(MIN_POLL_GAP_MS, signal);
        } catch (e) {
          if (aborted() || !lifetime.isCurrent()) return;
          if (Date.now() >= expires) {
            show({ kind: "error", error: toFortError(e), begin });
            return;
          }
          show({ kind: "waiting", begin, lostContact: true });
          await sleep(RETRY_MS, signal);
        }
      }
    },
    [client, show, lifetime],
  );

  const start = useCallback(
    (req: DecisionRequest) => {
      if (!lifetime.isCurrent() || run.current !== null) return;
      const current = { begin: undefined as BeginDecisionResponse | undefined, poll: new AbortController() };
      run.current = current;
      show({ kind: "starting" });
      void (async () => {
        let begin: BeginDecisionResponse;
        try {
          begin = await client.beginDecision(
            { approvalId: req.approvalId, decision: req.decision, grantScope: req.scope, comment: req.comment },
            { signal: current.poll.signal },
          );
        } catch (e) {
          if (!current.poll.signal.aborted) show({ kind: "error", error: toFortError(e), begin: undefined });
          return;
        }
        if (!lifetime.isCurrent() || current.poll.signal.aborted) return;
        current.begin = begin;
        openVerification(pickVerification(begin));
        show({ kind: "waiting", begin, lostContact: false });
        await poll(begin, current.poll.signal);
      })();
    },
    [client, poll, show, lifetime],
  );

  const cancel = useCallback(() => {
    if (!lifetime.isCurrent()) return;
    const current = run.current;
    const begin = current?.begin;
    if (current === null || begin === undefined) return;
    current.poll.abort();
    const next = new AbortController();
    current.poll = next;
    const isCurrent = () => lifetime.isCurrent() && !next.signal.aborted;
    setCancelError(undefined);
    void (async () => {
      try {
        const res = await client.cancelChallenge({ challengeId: begin.challengeId }, { signal: next.signal });
        if (!isCurrent()) return;
        if (res.state === ChallengeState.CANCELLED) {
          show({ kind: "cancelled", begin });
        } else if (res.state === ChallengeState.COMPLETED || res.state === ChallengeState.FAILED) {
          // It ended before the cancel arrived; fortd left it unchanged. Read the outcome once.
          const final = await client.getChallenge({ challengeId: begin.challengeId }, { signal: next.signal });
          if (!isCurrent()) return;
          show(settled(begin, final) ?? { kind: "cancelled", begin });
        } else {
          await poll(begin, next.signal);
        }
      } catch (e) {
        if (!isCurrent()) return;
        // fortd may still apply the decision; keep watching and let the person cancel again.
        if (mounted.current) setCancelError(toFortError(e));
        show({ kind: "waiting", begin, lostContact: false });
        await poll(begin, next.signal);
      }
    })();
  }, [client, poll, show, lifetime]);

  const reopen = useCallback(() => {
    if (!lifetime.isCurrent()) return;
    const begin = run.current?.begin;
    if (begin !== undefined) openVerification(pickVerification(begin));
  }, [lifetime]);

  const reset = useCallback(() => {
    if (!lifetime.isCurrent()) return;
    run.current?.poll.abort();
    run.current = null;
    setCancelError(undefined);
    show({ kind: "idle" });
  }, [show, lifetime]);

  return { phase, cancelError, start, cancel, reopen, reset };
}
