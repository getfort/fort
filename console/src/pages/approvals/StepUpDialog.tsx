// The step-up dialog (stepup.png, with design/17 §3.4's copy). It shows what the person is
// confirming and the code, opens the IdP's page, and waits for fortd to report the outcome.
import { describe as describeError, type FortError } from "../../api/errors.js";
import { Button, Countdown, Dialog, Icon, MonoId, Notice, Pill, Spinner } from "../../design/index.js";
import { type Approval, ApprovalState } from "../../gen/fort/v1/approval_service_pb.js";
import { DECISION_VERB, firstLine, isMulti, msOf, noticeOf, recordedText, SCOPE_LABEL, stateOf } from "./format.js";
import { failureGuidance, refusalGuidance } from "./guidance.js";
import { pickVerification, type StepUpPhase } from "./stepup.js";

/** Props of [`StepUpDialog`]. */
export interface StepUpDialogProps {
  /** The approval as the page showed it; replaced by the one `BeginDecision` returned. */
  readonly approval: Approval;
  readonly phase: StepUpPhase;
  /** Set when a cancel failed; the step-up is still running. */
  readonly cancelError?: FortError | undefined;
  readonly onCancel: () => void;
  readonly onReopen: () => void;
  readonly onClose: () => void;
}

/** The host of `url`, or a generic name when it doesn't parse. */
function hostOf(url: string): string {
  try {
    return new URL(url).host || "your company sign-in";
  } catch {
    return "your company sign-in";
  }
}

function TheCall({ approval }: { readonly approval: Approval }) {
  return (
    <div className="fort-apr-stepup__call">
      <Notice tone="warn" icon={<Icon name="shield" size={14} />}>
        {noticeOf(approval)}
      </Notice>
      <div className="fort-apr-stepup__args">
        <span className="fort-apr-ellipsis">{firstLine(approval.argumentsJson)}</span>
        <MonoId value={approval.grantHashPrefix} />
      </div>
    </div>
  );
}

function Outcome({ phase }: { readonly phase: StepUpPhase }) {
  switch (phase.kind) {
    case "completed": {
      const a = phase.approval;
      return (
        <div className="fort-apr-stepup__result fort-apr-stepup__result--ok" role="status">
          <Icon name="check" />
          <div>
            <strong>Decision recorded</strong>
            <div>
              {a === undefined
                ? "Fort applied the decision after your sign-in."
                : a.state === ApprovalState.PENDING && isMulti(a)
                  ? recordedText(a)
                  : `${DECISION_VERB[a.decision]} ${SCOPE_LABEL[a.grantScope]}. Fort applied it after your sign-in.`}
            </div>
            {a !== undefined && <Pill tone={stateOf(a).tone}>{stateOf(a).label}</Pill>}
          </div>
        </div>
      );
    }
    case "failed":
      return (
        <div className="fort-apr-stepup__result fort-apr-stepup__result--bad" role="alert">
          <Icon name="close" />
          <div>
            <strong>Step-up failed</strong>
            <div>{failureGuidance(phase.failure)}</div>
            <div>
              Failure code: <span className="fort-apr-mono">{phase.failure}</span>
            </div>
          </div>
        </div>
      );
    case "cancelled":
      return (
        <div className="fort-apr-stepup__result" role="status">
          <div>
            <strong>Step-up cancelled</strong>
            <div>Nothing was decided. The request stays pending until someone decides or it expires.</div>
          </div>
        </div>
      );
    case "error": {
      const advice = refusalGuidance(phase.error.reason);
      return <Notice tone="error">{advice === undefined ? describeError(phase.error) : `${describeError(phase.error)} ${advice}`}</Notice>;
    }
    default:
      return null;
  }
}

/** The dialog for one step-up. */
export function StepUpDialog({ approval, phase, cancelError, onCancel, onReopen, onClose }: StepUpDialogProps) {
  if (phase.kind === "idle") return null;
  const begin = phase.kind === "starting" ? undefined : phase.begin;
  const shown = begin?.approval ?? approval;
  const v = begin !== undefined ? pickVerification(begin) : undefined;
  const local = v?.local === true;
  const host = v !== undefined && !local ? hostOf(v.url) : "your company sign-in";
  const waiting = phase.kind === "waiting";
  const expires = msOf(begin?.expiresTime);
  const footer = waiting ? (
    <>
      <Button variant="ghost" onClick={onCancel}>
        Cancel
      </Button>
      {v?.openable === true && (
        <Button icon={<Icon name="external" />} onClick={onReopen}>
          Reopen window
        </Button>
      )}
    </>
  ) : phase.kind === "starting" ? (
    <span className="fort-apr-muted">Starting the sign-in…</span>
  ) : (
    <Button variant="primary" onClick={onClose}>
      Done
    </Button>
  );
  return (
    <Dialog
      open
      title="Confirm it's you."
      eyebrow="Step-up · browser sign-in"
      icon={<Icon name="lock" size={20} />}
      onClose={waiting ? onCancel : phase.kind === "starting" ? () => undefined : onClose}
      footer={footer}
    >
      <p className="fort-apr-stepup__lead">
        {local
          ? "Confirm this decision with your Fort password on the confirmation page. Fort applies it only after you confirm there — an assistant or script can't finish this step."
          : `Confirm this decision at ${host}. Fort applies it only after you confirm there — an assistant or script can't finish this step.`}
      </p>
      <TheCall approval={shown} />
      {begin !== undefined && (
        <div className="fort-apr-stepup__binding">
          <div className="fort-apr-eyebrow">You are signing for</div>
          <div className="fort-apr-mono fort-apr-strong">{begin.bindingSummary}</div>
        </div>
      )}
      {begin !== undefined && v !== undefined && local && (waiting || phase.kind === "error") && (
        <div className="fort-apr-stepup__code">
          <div className="fort-apr-stepup__how">
            {v.openable ? (
              <a href={v.url} target="_blank" rel="noopener noreferrer">
                Confirm with your password
              </a>
            ) : (
              <span>Fort won't open this link: it isn't the console's confirmation page.</span>
            )}
          </div>
        </div>
      )}
      {begin !== undefined && v !== undefined && !local && (waiting || phase.kind === "error") && (
        <div className="fort-apr-stepup__code">
          <div>
            <div className="fort-apr-eyebrow">Code</div>
            <div className="fort-apr-stepup__user-code">{begin.userCode}</div>
          </div>
          <div className="fort-apr-stepup__how">
            {!v.openable ? (
              <>
                <span>Fort won't open this link: it isn't an https: address.</span>
                <span className="fort-apr-mono">{v.url}</span>
              </>
            ) : v.complete ? (
              <>
                <span>Check that the sign-in page shows this code. No window? Open this address:</span>
                <span className="fort-apr-mono">{v.url}</span>
              </>
            ) : (
              <>
                <span>Enter this code on the sign-in page:</span>
                <span className="fort-apr-mono">{v.url}</span>
              </>
            )}
          </div>
        </div>
      )}
      {waiting && (
        <div className="fort-apr-stepup__wait">
          <Spinner label="Waiting for sign-in" />
          <div className="fort-apr-stepup__wait-text">
            <strong>{local ? "Waiting for your password confirmation…" : `Waiting for your sign-in at ${host}…`}</strong>
            <span>fortd applies the decision when {local ? "you confirm" : "sign-in completes"}.</span>
          </div>
          {expires !== undefined && (
            <span className="fort-apr-stepup__left">
              <Countdown deadlineMs={expires} urgentMs={60_000} /> left
            </span>
          )}
        </div>
      )}
      {waiting && phase.lostContact && <Notice tone="info">Lost contact with Fort. Retrying…</Notice>}
      {waiting && cancelError !== undefined && (
        <Notice tone="error">{`Fort couldn't cancel the sign-in: ${describeError(cancelError)} It is still running; try Cancel again.`}</Notice>
      )}
      {phase.kind === "starting" && (
        <div className="fort-apr-stepup__wait">
          <Spinner label="Starting the sign-in" />
          <strong>Asking Fort to start the sign-in…</strong>
        </div>
      )}
      <Outcome phase={phase} />
    </Dialog>
  );
}
