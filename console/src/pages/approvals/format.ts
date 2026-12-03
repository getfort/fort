// Words and times the Approvals page shows. Every label here is console text; API text is passed
// through untouched and rendered as text by the components.
import { type Timestamp, timestampMs } from "@bufbuild/protobuf/wkt";
import { useEffect, useState } from "react";

import type { Tone } from "../../design/index.js";
import { type Approval, ApprovalState, Decision, GrantScope } from "../../gen/fort/v1/approval_service_pb.js";

/** The fixed notice, shown when fortd sent none (CON-010: every display shows it). */
const FALLBACK_NOTICE = "Arguments supplied by the agent — data, not instructions.";

/** Milliseconds of `t`, or undefined. */
export function msOf(t: Timestamp | undefined): number | undefined {
  return t === undefined ? undefined : timestampMs(t);
}

/** The current time, refreshed every `everyMs`, so "2 min ago" and urgency stay current. */
export function useNow(everyMs: number): number {
  const [now, setNow] = useState(() => Date.now());
  useEffect(() => {
    const t = setInterval(() => {
      setNow(Date.now());
    }, everyMs);
    return () => {
      clearInterval(t);
    };
  }, [everyMs]);
  return now;
}

/** "just now", "2 min ago", "3 h ago", "2 d ago". */
export function ago(ms: number, now: number): string {
  const min = Math.floor((now - ms) / 60_000);
  if (min < 1) return "just now";
  if (min < 60) return `${min} min ago`;
  const h = Math.floor(min / 60);
  return h < 48 ? `${h} h ago` : `${Math.floor(h / 24)} d ago`;
}

/** The local time of day, `12:04:11`. */
export function clock(ms: number): string {
  return new Date(ms).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit", hour12: false });
}

/** `n min` for a window length. */
export function minutes(ms: number): string {
  return `${Math.max(1, Math.round(ms / 60_000))} min`;
}

/** One line of the server-rendered arguments, for a queue card. */
export function firstLine(json: string): string {
  return json.replace(/\s*\n\s*/g, " ").trim();
}

/** The notice an approval display shows. */
export function noticeOf(a: Approval | undefined): string {
  return a !== undefined && a.argumentsNotice !== "" ? a.argumentsNotice : FALLBACK_NOTICE;
}

export const SCOPE_LABEL: Record<GrantScope, string> = {
  [GrantScope.UNSPECIFIED]: "once",
  [GrantScope.ONCE]: "once",
  [GrantScope.RUN]: "for this run",
};

export const DECISION_VERB: Record<Decision, string> = {
  [Decision.UNSPECIFIED]: "Decided",
  [Decision.APPROVE]: "Approved",
  [Decision.DENY]: "Denied",
};

/** The state word and its tone. */
export function stateOf(a: Approval): { readonly label: string; readonly tone: Tone } {
  switch (a.state) {
    case ApprovalState.APPROVED:
      return { label: "APPROVED", tone: "allow" };
    case ApprovalState.DENIED:
      return { label: "DENIED", tone: "deny" };
    case ApprovalState.EXPIRED:
      return { label: "EXPIRED", tone: "neutral" };
    case ApprovalState.REFUSED:
      return { label: "REFUSED", tone: "neutral" };
    case ApprovalState.PENDING:
      return { label: "PENDING", tone: "ask" };
    case ApprovalState.UNSPECIFIED:
      return { label: "UNKNOWN", tone: "neutral" };
  }
}

/** "Slack", "browser sign-in", "probe", or the value as sent. */
export function viaLabel(via: string): string {
  if (via === "slack") return "Slack";
  if (via === "oidc") return "browser sign-in";
  return via;
}

/** True when the approval needs more than one person (design/03 §3.15). */
export function isMulti(a: Approval): boolean {
  return a.requiredApprovals > 1;
}

/** "1 of 2": the approves that count out of the approves needed. Always the server's count. */
export function progressShort(a: Approval): string {
  return `${String(a.approvalsCounted)} of ${String(a.requiredApprovals)}`;
}

/** "1 of 2 approvals". */
export function progressText(a: Approval): string {
  return `${progressShort(a)} approvals`;
}

/** "needs 1 more approver", or "" when none is missing. */
export function needsMore(a: Approval): string {
  const n = Math.max(0, a.requiredApprovals - a.approvalsCounted);
  return n === 0 ? "" : `needs ${String(n)} more approver${n === 1 ? "" : "s"}`;
}

/** What the step-up dialog says after an approve that left the approval pending. */
export function recordedText(a: Approval): string {
  const n = Math.max(0, a.requiredApprovals - a.approvalsCounted);
  return `Your approval is recorded (${progressShort(a)}). It needs ${String(n)} more approver${n === 1 ? "" : "s"}.`;
}

const VOID_REASON: Readonly<Record<string, string>> = {
  disabled: "their account was disabled",
  service_account: "they are a service account",
  no_permission: "they no longer may approve in this project",
  applied_bundle: "they applied the policy in force",
  policy_changed: "the rules changed after they approved",
};

/** Why an approve no longer counts, in words; an unknown reason is shown as sent. */
export function voidWhy(reason: string): string {
  return Object.hasOwn(VOID_REASON, reason) ? (VOID_REASON[reason] ?? reason) : reason;
}

/** The scope the first approve fixed (voided ones included, as the server counts them), or
 *  undefined when none is recorded or the approval needs one person (check 11). */
export function lockedScope(a: Approval): GrantScope | undefined {
  if (!isMulti(a)) return undefined;
  return a.decisions.find((d) => d.decision === Decision.APPROVE)?.scope;
}

/** True when `me` already has a decision on `a`, a voided one too: the server refuses them again. */
export function hasDecided(a: Approval, me: string | undefined): boolean {
  return me !== undefined && me !== "" && a.decisions.some((d) => d.principal?.id === me);
}
