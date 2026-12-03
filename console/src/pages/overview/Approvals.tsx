import { timestampMs } from "@bufbuild/protobuf/wkt";
import { Link } from "react-router";

import { useClient } from "../../api/clients.js";
import { useRpc } from "../../api/useRpc.js";
import { Card, DecisionDot, Icon, MonoId, Notice, Pill } from "../../design/index.js";
import type { Agent } from "../../gen/fort/v1/agent_service_pb.js";
import { type Approval, ApprovalService, ApprovalState, GrantScope } from "../../gen/fort/v1/approval_service_pb.js";
import { listAllPending } from "../../shell/stop/approvals.js";
import { formatAgo } from "../agents/detail.js";
import { formatRemaining } from "./countdown.js";

/** Under five minutes left: the card turns red. */
const URGENT_MS = 5 * 60_000;

const DECIDED = [ApprovalState.APPROVED, ApprovalState.DENIED, ApprovalState.EXPIRED, ApprovalState.REFUSED];

function PendingCard({ approval, agentName, now }: { readonly approval: Approval; readonly agentName: string; readonly now: number }) {
  const expires = approval.expiresTime ? timestampMs(approval.expiresTime) : undefined;
  const urgent = expires !== undefined && expires - now < URGENT_MS;
  return (
    <li className={`fort-pending${urgent ? " fort-pending--urgent" : ""}`}>
      <div className="fort-pending__row">
        <span className="fort-pending__call">
          <span className="fort-pending__server">{approval.toolServer} / </span>
          {approval.tool}
        </span>
        {expires !== undefined && (
          <span className="fort-pending__timer">
            <Icon name="clock" />
            <span className="visually-hidden">Expires in </span>
            {formatRemaining(expires, now)}
          </span>
        )}
      </div>
      <div className="fort-pending__row">
        <span className="fort-pending__agent">{`${agentName} · gen ${approval.generation.toString()}`}</span>
        <span className="fort-pending__stepup">
          <Icon name={approval.oidcOnly ? "lock" : "user"} />
          {approval.oidcOnly ? "Browser step-up" : "Slack or browser"}
        </span>
      </div>
      <div className="fort-pending__args">{approval.argumentsJson}</div>
      <div className="fort-pending__row fort-pending__foot">
        <span className="fort-pending__rule">{approval.ruleIds.join(", ")}</span>
        <MonoId value={approval.grantHashPrefix} />
      </div>
    </li>
  );
}

/** When the approval was last decided: its latest decision, else `decided_time`. */
function decidedAt(a: Approval): number {
  const times = a.decisions.flatMap((d) => (d.time ? [timestampMs(d.time)] : []));
  return Math.max(a.decidedTime ? timestampMs(a.decidedTime) : 0, ...times);
}

function decidedLine(a: Approval): { decision: "allow" | "deny" | "ask"; label: string; text: string } {
  const who = a.decidedBy?.display ?? "";
  const via = a.decidedVia === "slack" ? "Slack" : a.decidedVia === "oidc" ? "browser" : a.decidedVia;
  const comment = a.decisions.find((d) => d.comment !== "")?.comment;
  const scope = a.grantScope === GrantScope.RUN ? "for the run" : "once";
  switch (a.state) {
    case ApprovalState.APPROVED:
      return { decision: "allow", label: "APPROVED", text: [scope, [who, via].filter(Boolean).join(", ")].join(" · ") };
    case ApprovalState.DENIED:
      return { decision: "deny", label: "DENIED", text: [who, comment !== undefined ? `“${comment}”` : ""].filter(Boolean).join(" · ") };
    case ApprovalState.EXPIRED:
      return { decision: "ask", label: "EXPIRED", text: "nobody decided in time" };
    default:
      return { decision: "deny", label: "REFUSED", text: a.refusalReason.replace(/_/g, " ") };
  }
}

/** "Waiting for a decision" (overview.png): the first page of pending approvals, newest first as
 *  the queue shows them, then the most recent decisions. Arguments are text (CON-010). */
export function Approvals({ agents, pendingTotal, now, refresh }: {
  readonly agents: readonly Agent[];
  readonly pendingTotal: number | undefined;
  readonly now: number;
  /** Changes when the lists should be read again (`useRefreshKey`). */
  readonly refresh: string;
}) {
  const api = useClient(ApprovalService);
  const pending = useRpc(`overview-pending:${refresh}`, (signal) => api.listApprovals({ states: [ApprovalState.PENDING], pageSize: 10 }, { signal }));
  // ListApprovals is newest request first, not newest decision: read up to 1,000 decided and sort.
  const decided = useRpc(`overview-decided:${refresh}`, async (signal) => {
    const all = await listAllPending(api, { states: DECIDED, maxPages: 10 }, signal);
    const approvals = [...all.approvals].sort((a, b) => decidedAt(b) - decidedAt(a)).slice(0, 5);
    return { approvals, complete: all.complete };
  });
  const list = pending.data?.approvals ?? [];
  const total = pendingTotal ?? list.length;
  const nameOf = (a: Approval) => {
    const agent = agents.find((x) => x.id === a.agentId);
    return agent ? `${agent.projectName}/${agent.name}` : a.agentName;
  };
  const notices = [...new Set(list.map((a) => a.argumentsNotice).filter((t) => t !== ""))];
  return (
    <Card title="Waiting for a decision" action={total > 0 ? <Pill tone="ask" mono>{`${total} PENDING`}</Pill> : undefined} flush>
      {notices.map((text) => (
        <Notice key={text} tone="warn" icon={<Icon name="shield" />}>{text}</Notice>
      ))}
      {pending.error && <Notice tone="error">{pending.error.message}</Notice>}
      {pending.data && list.length === 0 && <p className="fort-pending__empty">Nothing is waiting for a decision.</p>}
      <ul className="fort-pending-list">
        {list.map((a) => <PendingCard key={a.id} approval={a} agentName={nameOf(a)} now={now} />)}
      </ul>
      {(decided.data?.approvals.length ?? 0) > 0 && (
        <div className="fort-decided">
          <div className="fort-decided__title">Recently decided</div>
          <ul>
            {decided.data?.approvals.map((a) => {
              const line = decidedLine(a);
              return (
                <li key={a.id} className="fort-decided__row">
                  <DecisionDot decision={line.decision} label={line.label} />
                  <MonoId value={a.id} />
                  <span className="fort-decided__text">{line.text}</span>
                  <span className="fort-decided__ago">{decidedAt(a) > 0 ? formatAgo(now - decidedAt(a)) : ""}</span>
                  {(a.argumentsNotice !== "" || a.grantHashPrefix !== "") && (
                    <span className="fort-decided__meta">
                      <span>{a.argumentsNotice}</span>
                      {a.grantHashPrefix !== "" && <MonoId value={a.grantHashPrefix} />}
                    </span>
                  )}
                </li>
              );
            })}
          </ul>
          {decided.data?.complete === false && <div className="fort-decided__cap">Among the 1,000 most recent requests.</div>}
        </div>
      )}
      <div className="fort-pending__footer">
        <span className="fort-pending__hint">
          <Icon name="user" />
          You can't approve a request you caused.
        </span>
        <Link to="/approvals" className="fort-more">
          Open queue <Icon name="arrow" />
        </Link>
      </div>
    </Card>
  );
}
