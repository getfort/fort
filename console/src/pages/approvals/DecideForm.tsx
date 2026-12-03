// Scope, comment, Deny and Approve (design/17 §3.4 step 2). The buttons only begin a step-up.
import { useState } from "react";

import { Button, ChoiceCard, Icon, TextField } from "../../design/index.js";
import { type Approval, Decision, GrantScope } from "../../gen/fort/v1/approval_service_pb.js";
import type { DecisionRequest } from "./stepup.js";

/** Props of [`DecideForm`]. */
export interface DecideFormProps {
  readonly approval: Approval;
  /** False hides Deny and Approve (cosmetic; fortd decides, CON-009). */
  readonly allowed: boolean;
  /** True when the signed-in person already decided this approval (fortd refuses a second try). */
  readonly decided: boolean;
  /** The scope the first approve fixed on a two-person approval; only it is offered (check 11). */
  readonly lockedScope?: GrantScope;
  /** True while a step-up is running. */
  readonly busy: boolean;
  readonly onDecide: (req: DecisionRequest) => void;
}

const COMMENT_MAX = 512;

/** The decision controls under an approval. */
export function DecideForm({ approval, allowed, decided, lockedScope, busy, onDecide }: DecideFormProps) {
  const [scope, setScope] = useState<GrantScope>(GrantScope.ONCE);
  const [comment, setComment] = useState("");
  const run = lockedScope !== undefined ? lockedScope === GrantScope.RUN : scope === GrantScope.RUN && approval.widenAllowed;
  const open = allowed && !decided;
  const decide = (decision: Decision) => {
    onDecide({
      approvalId: approval.id,
      decision,
      scope: decision === Decision.APPROVE && run ? GrantScope.RUN : GrantScope.ONCE,
      comment: comment.trim(),
    });
  };
  return (
    <div className="fort-apr-decide">
      {decided && <p className="fort-apr-notice-line">You already decided this approval.</p>}
      {open && (
        <>
          <div className="fort-apr-label">Approve for</div>
          <div className="fort-apr-choices" role="radiogroup" aria-label="Approve for">
            {lockedScope !== GrantScope.RUN && (
              <ChoiceCard
                name={`scope-${approval.id}`}
                value="once"
                checked={!run}
                title="This call once"
                detail={lockedScope === undefined ? "Only these exact arguments, one time." : "Fixed by the first approver."}
                onSelect={() => {
                  setScope(GrantScope.ONCE);
                }}
              />
            )}
            {lockedScope !== GrantScope.ONCE && (
              <ChoiceCard
                name={`scope-${approval.id}`}
                value="run"
                checked={run}
                disabled={lockedScope === undefined && !approval.widenAllowed}
                title="Rest of this run"
                detail={
                  lockedScope !== undefined
                    ? "Fixed by the first approver."
                    : approval.widenAllowed
                      ? `Matching calls until generation ${String(approval.generation)} ends.`
                      : "This rule doesn't allow it."
                }
                onSelect={() => {
                  setScope(GrantScope.RUN);
                }}
              />
            )}
          </div>
          <TextField
            label="Comment"
            hint="optional, stored in the ledger"
            multiline
            maxLength={COMMENT_MAX}
            placeholder="Why you're approving or denying this call…"
            value={comment}
            onChange={setComment}
          />
        </>
      )}
      <div className="fort-apr-decide__foot">
        <span className="fort-apr-lock" aria-hidden="true">
          <Icon name="lock" />
        </span>
        <span className="fort-apr-decide__why">
          <strong>{approval.oidcOnly ? "Step-up: browser sign-in required" : "Step-up: browser sign-in, or Slack"}</strong>
          <span className="fort-apr-muted">You can't approve a request you caused.</span>
          {!allowed && !decided && <span className="fort-apr-muted">You can't decide approvals in this project.</span>}
        </span>
        {open && (
          <span className="fort-apr-decide__buttons">
            <Button
              variant="danger"
              icon={<Icon name="close" />}
              disabled={busy}
              onClick={() => {
                decide(Decision.DENY);
              }}
            >
              Deny
            </Button>
            <Button
              variant="primary"
              icon={<Icon name="check" />}
              disabled={busy}
              onClick={() => {
                decide(Decision.APPROVE);
              }}
            >
              {run ? "Approve for this run" : "Approve once"}
            </Button>
          </span>
        )}
      </div>
    </div>
  );
}
