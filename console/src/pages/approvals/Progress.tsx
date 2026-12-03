// A two-person approval's progress (design/17 §3.4, APR-025): the count, each recorded decision
// and who is still needed. Every value is text; the count is the server's `approvals_counted`.
import { type Approval, ApprovalState } from "../../gen/fort/v1/approval_service_pb.js";
import { ago, clock, DECISION_VERB, msOf, needsMore, progressText, SCOPE_LABEL, viaLabel, voidWhy } from "./format.js";

/** Props of [`Progress`]. */
export interface ProgressProps {
  readonly approval: Approval;
  readonly now: number;
}

/** The progress block of an approval that needs more than one approver. */
export function Progress({ approval, now }: ProgressProps) {
  const more = approval.state === ApprovalState.PENDING ? needsMore(approval) : "";
  return (
    <div className="fort-apr-history fort-apr-progress">
      <div className="fort-apr-eyebrow">Approvals</div>
      <div className="fort-apr-progress__head">
        <span className="fort-apr-steps" aria-hidden="true">
          {Array.from({ length: approval.requiredApprovals }, (_, i) => (
            <span key={i} className={`fort-apr-step${i < approval.approvalsCounted ? " fort-apr-step--on" : ""}`} />
          ))}
        </span>
        <strong>{progressText(approval)}</strong>
        {more !== "" && <span className="fort-apr-muted">{more}</span>}
      </div>
      <ul className="fort-apr-list">
        {approval.decisions.map((d, i) => {
          const at = msOf(d.time);
          const who = d.principal?.display || d.principal?.id || "someone";
          return (
            // Decisions are an ordered log with no id of their own.
            <li key={i} className="fort-apr-history__row">
              <span className={d.voided ? "fort-apr-void" : undefined}>
                {DECISION_VERB[d.decision]} {SCOPE_LABEL[d.scope]} by {who} via {viaLabel(d.via)}
                {at !== undefined && `, ${clock(at)} (${ago(at, now)})`}
              </span>
              {d.voided && (
                <span className="fort-apr-muted">
                  no longer counts{d.voidReason !== "" ? `: ${voidWhy(d.voidReason)}` : ""}
                </span>
              )}
              {d.comment !== "" && <span className="fort-apr-quote">“{d.comment}”</span>}
            </li>
          );
        })}
      </ul>
    </div>
  );
}
