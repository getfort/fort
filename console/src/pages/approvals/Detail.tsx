// The right column: one approval as fortd rendered it (design/17 §3.4 step 1, APR-008, APR-017).
import type { ReactNode } from "react";

import { describe as describeError, type FortError } from "../../api/errors.js";
import { CodeBlock, Countdown, Icon, MonoId, Notice, Pill } from "../../design/index.js";
import { type Approval, ApprovalState } from "../../gen/fort/v1/approval_service_pb.js";
import { DecideForm } from "./DecideForm.js";
import { ago, clock, DECISION_VERB, hasDecided, isMulti, lockedScope, minutes, msOf, noticeOf, SCOPE_LABEL, stateOf, viaLabel } from "./format.js";
import { Progress } from "./Progress.js";
import type { DecisionRequest } from "./stepup.js";

/** Props of [`Detail`]. */
export interface DetailProps {
  readonly approval: Approval | undefined;
  readonly error: FortError | undefined;
  readonly canDecide: boolean;
  /** The signed-in person's principal id, to tell whether they already decided. */
  readonly me?: string | undefined;
  readonly busy: boolean;
  readonly now: number;
  /** A project's name from its id (the id when unknown). */
  readonly projectName: (id: string) => string;
  readonly onDecide: (req: DecisionRequest) => void;
}

function Fact({ label, children }: { readonly label: string; readonly children: ReactNode }) {
  return (
    <div className="fort-apr-fact">
      <div className="fort-apr-eyebrow">{label}</div>
      <div className="fort-apr-fact__value">{children}</div>
    </div>
  );
}

function Outcome({ approval, now }: { readonly approval: Approval; readonly now: number }) {
  const { label, tone } = stateOf(approval);
  const who = approval.decidedBy?.display ?? "";
  const at = msOf(approval.decidedTime);
  return (
    <div className="fort-apr-outcome">
      <Pill tone={tone}>{label}</Pill>
      <span>
        {approval.state === ApprovalState.APPROVED || approval.state === ApprovalState.DENIED
          ? `${DECISION_VERB[approval.decision]} ${SCOPE_LABEL[approval.grantScope]}${who !== "" ? ` by ${who}` : ""}${approval.decidedVia !== "" ? ` via ${viaLabel(approval.decidedVia)}` : ""}${at !== undefined ? `, ${ago(at, now)}` : ""}.`
          : approval.state === ApprovalState.EXPIRED
            ? "Nobody decided in time; the request expired."
            : `Fort refused the request${approval.refusalReason !== "" ? ` (${approval.refusalReason.replaceAll("_", " ")})` : ""}.`}
      </span>
    </div>
  );
}

/** `lockedScope` as a prop, only when there is one. */
function locked(a: Approval) {
  const scope = lockedScope(a);
  return scope === undefined ? {} : { lockedScope: scope };
}

/** The approval detail, or why there is none. */
export function Detail({ approval, error, canDecide, me, busy, now, projectName, onDecide }: DetailProps) {
  if (approval === undefined) {
    return (
      <section className="fort-apr-detail fort-apr-detail--empty" aria-label="Approval">
        {error !== undefined ? <Notice tone="error">{describeError(error)}</Notice> : <p className="fort-apr-empty">Pick a request to see it here.</p>}
      </section>
    );
  }
  const requested = msOf(approval.requestedTime);
  const expires = msOf(approval.expiresTime);
  const span = requested !== undefined && expires !== undefined ? expires - requested : undefined;
  const pending = approval.state === ApprovalState.PENDING;
  return (
    <section className="fort-apr-detail" aria-label={`Approval ${approval.id}`}>
      <header className="fort-apr-detail__head">
        <div className="fort-apr-detail__titles">
          <div className="fort-apr-eyebrow">
            Approval · <MonoId value={approval.id} />
          </div>
          <h2 className="fort-apr-detail__title">
            <span className="fort-apr-call__server">{approval.toolServer} / </span>
            <span>{approval.tool}</span>
          </h2>
          <div className="fort-apr-muted">
            Requested by <strong className="fort-apr-strong">{approval.agentName}</strong> in project <span className="fort-apr-mono">{projectName(approval.projectId)}</span> · generation {String(approval.generation)}
            {requested !== undefined && ` · ${ago(requested, now)} · ${clock(requested)}`}
          </div>
        </div>
        {pending && expires !== undefined && (
          <div className="fort-apr-detail__clock">
            <div className="fort-apr-eyebrow">Expires in</div>
            <Countdown deadlineMs={expires} size="lg" {...(span !== undefined ? { windowMs: span } : {})} />
            {span !== undefined && <div className="fort-apr-muted fort-apr-small">of a {minutes(span)} window</div>}
          </div>
        )}
      </header>
      {error !== undefined && <Notice tone="error">{describeError(error)}</Notice>}
      <div className="fort-apr-args">
        <Notice tone="warn" icon={<Icon name="shield" size={14} />}>
          {noticeOf(approval)}
        </Notice>
        <CodeBlock label="Arguments" text={approval.argumentsJson} />
        {approval.argumentsTruncated && (
          <p className="fort-apr-muted fort-apr-small">Truncated by Fort. The full call: fort approval get {approval.id} --raw</p>
        )}
      </div>
      <div className="fort-apr-facts">
        <Fact label={approval.ruleIds.length > 1 ? "Rules" : "Rule"}>
          {approval.ruleIds.map((r) => (
            <div key={r} className="fort-apr-mono">
              {r}
            </div>
          ))}
        </Fact>
        <Fact label="Reason">
          <span className="fort-apr-mono">{approval.reasonCode}</span>
        </Fact>
        <Fact label="Grant hash">
          <span className="fort-apr-mono">
            <strong>{approval.grantHashPrefix}</strong>
            <span className="fort-apr-muted">{approval.grantHash.startsWith(approval.grantHashPrefix) ? approval.grantHash.slice(approval.grantHashPrefix.length) : ""}</span>
          </span>
        </Fact>
      </div>
      {isMulti(approval) ? (
        <Progress approval={approval} now={now} />
      ) : (
        approval.decisions.length > 0 && (
        <div className="fort-apr-history">
          <div className="fort-apr-eyebrow">Earlier decisions</div>
          <ul className="fort-apr-list">
            {approval.decisions.map((d, i) => (
              // Decisions are an ordered log with no id of their own.
              <li key={i} className="fort-apr-history__row">
                <span>
                  {DECISION_VERB[d.decision]} {SCOPE_LABEL[d.scope]} by {d.principal?.display ?? "someone"} via {viaLabel(d.via)}
                </span>
                {d.comment !== "" && <span className="fort-apr-quote">“{d.comment}”</span>}
              </li>
            ))}
          </ul>
        </div>
        )
      )}
      {pending ? (
        <DecideForm key={approval.id} approval={approval} allowed={canDecide} decided={hasDecided(approval, me)} {...locked(approval)} busy={busy} onDecide={onDecide} />
      ) : (
        <Outcome approval={approval} now={now} />
      )}
    </section>
  );
}
