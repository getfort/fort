// The left column: pending approvals and decided ones, live from the watch (design/17 §3.4).
import { useState } from "react";

import { describe as describeError, type FortError } from "../../api/errors.js";
import { Countdown, Icon, MonoId, Notice, Pill, Tabs } from "../../design/index.js";
import { type Approval, ApprovalState } from "../../gen/fort/v1/approval_service_pb.js";
import { ago, firstLine, isMulti, msOf, noticeOf, progressShort, SCOPE_LABEL, stateOf, viaLabel } from "./format.js";
import type { WatchState } from "./watch.js";

/** Props of [`Queue`]. */
export interface QueueProps {
  readonly pending: readonly Approval[];
  readonly decided: readonly Approval[];
  readonly selected: string | undefined;
  readonly synced: boolean;
  readonly fresh: boolean;
  readonly error: FortError | undefined;
  readonly reconnecting: boolean;
  readonly now: number;
  /** A project's name from its id (the id when unknown). */
  readonly projectName: (id: string) => string;
  readonly onSelect: (id: string) => void;
}

const RECENT = 3;

function StepUpBadge({ approval }: { readonly approval: Approval }) {
  return (
    <span className="fort-apr-chip">
      <Icon name={approval.oidcOnly ? "lock" : "approvals"} size={12} />
      {approval.oidcOnly ? "Browser step-up" : "Slack or browser"}
    </span>
  );
}

/** "1 of 2" for an approval that needs more than one approver, else nothing. */
function ProgressChip({ approval }: { readonly approval: Approval }) {
  return isMulti(approval) ? <span className="fort-apr-chip">{progressShort(approval)}</span> : null;
}

function PendingCard({ approval, selected, now, projectName, onSelect }: { readonly approval: Approval; readonly selected: boolean; readonly now: number; readonly projectName: (id: string) => string; readonly onSelect: (id: string) => void }) {
  const expires = msOf(approval.expiresTime);
  const urgent = expires !== undefined && expires - now <= 5 * 60_000;
  return (
    <li>
      <button
        type="button"
        className={`fort-apr-card${selected ? " fort-apr-card--selected" : urgent ? " fort-apr-card--urgent" : ""}`}
        aria-current={selected ? "true" : undefined}
        onClick={() => {
          onSelect(approval.id);
        }}
      >
        <span className="fort-apr-card__row">
          <span className="fort-apr-call">
            <span className="fort-apr-call__server">{approval.toolServer} / </span>
            <span className="fort-apr-call__tool">{approval.tool}</span>
          </span>
          {expires !== undefined && <Countdown deadlineMs={expires} />}
        </span>
        <span className="fort-apr-card__row fort-apr-muted">
          <span>
            {projectName(approval.projectId)} / {approval.agentName} · gen {String(approval.generation)}
          </span>
          <span className="fort-apr-chips">
            <ProgressChip approval={approval} />
            <StepUpBadge approval={approval} />
          </span>
        </span>
        <span className="fort-apr-card__args">{firstLine(approval.argumentsJson)}</span>
        <span className="fort-apr-card__row fort-apr-card__foot">
          <span className="fort-apr-ellipsis">{approval.ruleIds[0] ?? ""}</span>
          <MonoId value={approval.grantHashPrefix} />
        </span>
      </button>
    </li>
  );
}

/** "once · Lina Park, Slack", "expired: nobody decided", "refused: agent stopped". */
function summary(approval: Approval, who: string): string {
  if (who !== "") return `${SCOPE_LABEL[approval.grantScope]} · ${who}${approval.decidedVia !== "" ? `, ${viaLabel(approval.decidedVia)}` : ""}`;
  if (approval.state === ApprovalState.EXPIRED) return "expired: nobody decided";
  return approval.refusalReason !== "" ? `refused: ${approval.refusalReason.replaceAll("_", " ")}` : "";
}

function DecidedRow({ approval, now, selected, onSelect }: { readonly approval: Approval; readonly now: number; readonly selected: boolean; readonly onSelect: (id: string) => void }) {
  const { label, tone } = stateOf(approval);
  const at = msOf(approval.decidedTime) ?? msOf(approval.expiresTime);
  const last = approval.decisions.at(-1);
  const who = approval.decidedBy?.display ?? last?.principal?.display ?? "";
  const comment = last?.comment ?? "";
  return (
    <li>
      <button
        type="button"
        className={`fort-apr-decided${selected ? " fort-apr-decided--selected" : ""}`}
        aria-current={selected ? "true" : undefined}
        onClick={() => {
          onSelect(approval.id);
        }}
      >
        <Pill tone={tone}>{label}</Pill>
        <span className="fort-apr-decided__main">
          <span className="fort-apr-decided__line">
            <MonoId value={approval.id} />
            <span className="fort-apr-muted">
              {approval.toolServer !== "" ? ` ${approval.toolServer} / ${approval.tool}` : ""}
            </span>
          </span>
          <span className="fort-apr-muted">
            {summary(approval, who)}
            {comment !== "" && <span className="fort-apr-quote"> “{comment}”</span>}
          </span>
        </span>
        <span className="fort-apr-decided__side">
          <ProgressChip approval={approval} />
          <MonoId value={approval.grantHashPrefix} />
          {at !== undefined && <span className="fort-apr-muted">{ago(at, now)}</span>}
        </span>
      </button>
    </li>
  );
}

function emptyQueueText(tab: "pending" | "decided", status: Pick<WatchState, "synced" | "fresh" | "reconnecting" | "error">): string {
  if (status.fresh) return tab === "pending" ? "Nothing is waiting for a decision." : "No decisions yet since this page opened.";
  if (status.synced) return "Current approval data is unavailable.";
  return status.error !== undefined || status.reconnecting ? "Approvals could not be loaded." : "Loading…";
}

/** The queue with its two tabs. */
export function Queue({ pending, decided, selected, synced, fresh, error, reconnecting, now, projectName, onSelect }: QueueProps) {
  const [tab, setTab] = useState("pending");
  const status = { synced, fresh, reconnecting, error };
  const notice = noticeOf(pending[0] ?? decided[0]);
  return (
    <section className="fort-apr-queue" aria-label="Queue">
      <div className="fort-apr-queue__head">
        <Tabs
          label="Approvals"
          active={tab}
          onChange={setTab}
          tabs={[
            { id: "pending", label: "Pending", ...(synced ? { count: pending.length } : {}) },
            { id: "decided", label: "Decided" },
          ]}
        />
        <span className="fort-apr-muted fort-apr-small">Newest first</span>
      </div>
      {reconnecting && <Notice tone="info">Reconnecting to Fort…</Notice>}
      {!fresh && synced && <Notice tone="warn">Previously received approval data may be out of date.</Notice>}
      {error !== undefined && <Notice tone="error">Last approval read failed: {describeError(error)}</Notice>}
      {tab === "pending" ? (
        <div role="tabpanel" aria-label="Pending">
          {(pending.length > 0 || decided.length > 0) && (
            <Notice tone="warn" icon={<Icon name="shield" size={14} />}>
              {notice}
            </Notice>
          )}
          {pending.length === 0 ? (
            <p className="fort-apr-empty">{emptyQueueText("pending", status)}</p>
          ) : (
            <ul className="fort-apr-list" aria-label="Pending approvals">
              {pending.map((a) => (
                <PendingCard key={a.id} approval={a} selected={a.id === selected} now={now} projectName={projectName} onSelect={onSelect} />
              ))}
            </ul>
          )}
          {decided.length > 0 && (
            <div className="fort-apr-recent">
              <div className="fort-apr-eyebrow">Recently decided</div>
              <ul className="fort-apr-list" aria-label="Recently decided">
                {decided.slice(0, RECENT).map((a) => (
                  <DecidedRow key={a.id} approval={a} now={now} selected={a.id === selected} onSelect={onSelect} />
                ))}
              </ul>
            </div>
          )}
        </div>
      ) : (
        <div role="tabpanel" aria-label="Decided">
          {decided.length > 0 && (
            <Notice tone="warn" icon={<Icon name="shield" size={14} />}>
              {noticeOf(decided[0])}
            </Notice>
          )}
          {decided.length === 0 ? (
            <p className="fort-apr-empty">{emptyQueueText("decided", status)}</p>
          ) : (
            <ul className="fort-apr-list" aria-label="Decided approvals">
              {decided.map((a) => (
                <DecidedRow key={a.id} approval={a} now={now} selected={a.id === selected} onSelect={onSelect} />
              ))}
            </ul>
          )}
        </div>
      )}
    </section>
  );
}
