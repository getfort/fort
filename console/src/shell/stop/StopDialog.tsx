import "./stop.css";

import { type ReactNode, useRef, useState } from "react";

import { useSessionLifetime, useClient, useSession } from "../../api/clients.js";
import { describe, type FortError, toFortError } from "../../api/errors.js";
import { useRpc } from "../../api/useRpc.js";
import { Button, Dialog, Icon, type IconName, MonoId, Notice, TextField } from "../../design/index.js";
import {
  type Agent,
  AgentService,
  type StopAgentResponse,
  type StopAllResponse,
} from "../../gen/fort/v1/agent_service_pb.js";
import { ApprovalService } from "../../gen/fort/v1/approval_service_pb.js";
import { useAgentsWatch } from "../../pages/agents/watch.js";
import { listAllPending, type PendingApprovals } from "./approvals.js";
import { usePermissions } from "./permissions.js";
import { ReleaseDialog } from "./ReleaseDialog.js";
import { ignore, SENT, useDialogRequestId } from "./requestId.js";

/** The `:project/:agent` of an agent page. */
export interface AgentRoute {
  readonly project: string;
  readonly agent: string;
}

/** Props of [`StopDialog`]: "all" offers stop all (and, with `agentRoute`, "Stop only …");
 *  "one" stops the agent of `agentRoute` only. */
export interface StopDialogProps {
  readonly open: boolean;
  readonly mode: "all" | "one";
  readonly agentRoute: AgentRoute | undefined;
  readonly onClose: () => void;
  /** Changes on every Stop… click: closes the dialogs this one opened, so its controls are on top. */
  readonly front?: number;
}

const CONFIRM = "stop all";
const REASON_MAX = 256;

/** The stop switch (design/17 §3.5, stop.png). Each opening mints one `request_id` per action,
 *  which every retry and double click reuses (API-007). */
export function StopDialog(props: StopDialogProps) {
  const allId = useDialogRequestId(props.open);
  const oneId = useDialogRequestId(props.open);
  if (!props.open) return null;
  return <OpenStopDialog {...props} allId={allId} oneId={oneId} />;
}

type Done = { readonly kind: "all"; readonly res: StopAllResponse } | { readonly kind: "one"; readonly res: StopAgentResponse; readonly agent: Agent };

function Effect({ icon, title, children }: { readonly icon: IconName; readonly title: string; readonly children: ReactNode }) {
  return (
    <li className="fort-effects__item">
      <span className="fort-effects__icon" aria-hidden="true"><Icon name={icon} /></span>
      <div>
        <div className="fort-effects__title">{title}</div>
        <div className="fort-effects__text">{children}</div>
      </div>
    </li>
  );
}

function pendingTitle(pending: PendingApprovals | undefined, failed: boolean): string {
  if (failed) return "Pending approvals could not be counted";
  if (pending === undefined) return "Pending approvals: counting…";
  const n = pending.approvals.length;
  const count = pending.complete ? String(n) : `At least ${n}`;
  return `${count} pending ${n === 1 ? "approval" : "approvals"} will be refused`;
}

function OpenStopDialog({ mode, agentRoute, onClose, allId, oneId, front = 0 }: StopDialogProps & { readonly allId: string; readonly oneId: string }) {
  const lifetime = useSessionLifetime();
  const session = useSession();
  const perms = usePermissions();
  const watch = useAgentsWatch();
  const agentsApi = useClient(AgentService);
  const approvalsApi = useClient(ApprovalService);
  const target = agentRoute && watch.agents.find((a) => a.projectName === agentRoute.project && a.name === agentRoute.agent);
  const one = mode === "one";
  const pending = useRpc(`pending:${one ? (target?.id ?? "?") : "*"}`, (signal) =>
    one && target === undefined ? new Promise<PendingApprovals>(() => undefined) : listAllPending(approvalsApi, one && target ? { agentId: target.id } : {}, signal),
  );
  const [reason, setReason] = useState("");
  const [typed, setTyped] = useState("");
  const [busy, setBusy] = useState(false);
  const inFlight = useRef(false);
  const [error, setError] = useState<FortError | undefined>();
  const [done, setDone] = useState<Done | undefined>();
  const [releasing, setReleasing] = useState(false);
  const [shownFront, setShownFront] = useState(front);
  if (shownFront !== front) {
    setShownFront(front);
    setReleasing(false);
  }

  const routeName = agentRoute ? `${agentRoute.project}/${agentRoute.agent}` : "";
  const projects = new Set(watch.agents.map((a) => a.projectId)).size;
  const nameOf = (agentId: string) => {
    const a = watch.agents.find((x) => x.id === agentId);
    return a ? `${a.projectName}/${a.name}` : undefined;
  };
  const first = pending.data?.approvals[0];
  const reasonOk = reason.trim() !== "";
  const canOne = target !== undefined && perms.canStop(target.projectId);

  // API-007: the first submit freezes the action and reason with its request_id; a retry resends
  // exactly that, and the fields stop taking edits.
  const sent = useRef<{ action: "all" | "one"; reason: string }>(undefined);
  const [locked, setLocked] = useState<"all" | "one" | undefined>();
  const submit = async (choice: "all" | "one") => {
    if (!lifetime.isCurrent() || inFlight.current || !reasonOk || (sent.current && sent.current.action !== choice)) return;
    sent.current ??= { action: choice, reason };
    setLocked(choice);
    const { action, reason: frozen } = sent.current;
    if (action === "all" && typed !== CONFIRM) return;
    if (action === "one" && target === undefined) return;
    inFlight.current = true;
    setBusy(true);
    setError(undefined);
    try {
      if (action === "all") {
        const res = await agentsApi.stopAll({ reason: frozen, requestId: allId });
        if (lifetime.isCurrent()) setDone({ kind: "all", res });
      } else if (target !== undefined) {
        const res = await agentsApi.stopAgent({ agentId: target.id, reason: frozen, requestId: oneId });
        if (lifetime.isCurrent()) setDone({ kind: "one", agent: target, res });
      }
    } catch (e) {
      if (lifetime.isCurrent()) setError(toFortError(e));
    } finally {
      if (lifetime.isCurrent()) { inFlight.current = false; setBusy(false); }
    }
  };

  const footer = done ? (
    <Button variant="primary" onClick={() => { lifetime.runIfCurrent(onClose); }}>Close</Button>
  ) : (
    <>
      {!one && agentRoute !== undefined && canOne && (
        <Button icon={<Icon name="stop" />} disabled={busy || !reasonOk || locked === "all"} onClick={() => { void submit("one"); }}>
          Stop only {routeName}
        </Button>
      )}
      <span className="fort-stop__spacer" />
      <Button variant="ghost" onClick={() => { lifetime.runIfCurrent(onClose); }}>Cancel</Button>
      {one
        ? canOne && (
            <Button variant="danger-solid" icon={<Icon name="stop" />} disabled={busy || !reasonOk} onClick={() => { void submit("one"); }}>
              Stop agent now
            </Button>
          )
        : perms.canStopAll && (
            <Button variant="danger-solid" icon={<Icon name="stop" />} disabled={busy || !reasonOk || typed !== CONFIRM || locked === "one"} onClick={() => { void submit("all"); }}>
              Stop all agents now
            </Button>
          )}
    </>
  );

  return (
    <>
      <Dialog
        open
        tone="danger"
        icon={<Icon name="stop" size={22} />}
        eyebrow={`Stop switch · ${session.environmentName}`}
        title={one ? `Stop ${routeName}` : "Stop all agents"}
        onClose={() => { lifetime.runIfCurrent(onClose); }}
        footer={footer}
      >
        {done ? (
          <DoneNotice done={done} />
        ) : (
          <>
            <ul className="fort-effects">
              {one ? (
                <Effect icon="agents" title="1 agent affected">{routeName} only. Every other agent keeps running.</Effect>
              ) : (
                <Effect icon="agents" title={watch.complete ? `${watch.agents.length} ${watch.agents.length === 1 ? "agent" : "agents"} affected` : "Agents affected: counting…"}>
                  Every agent in {session.environmentName}, in all {projects} {projects === 1 ? "project" : "projects"}.
                </Effect>
              )}
              <Effect icon="approvals" title={pendingTitle(pending.data, pending.error !== undefined)}>
                {first ? (
                  <>Including <MonoId value={first.id} /> on {nameOf(first.agentId) ?? first.agentName}.</>
                ) : pending.data ? "Nothing is waiting for a decision." : "Approvals still waiting for a decision are refused."}
              </Effect>
              <Effect icon="shield" title="Takes effect in the gate at once">
                {one ? "Warden denies this agent's next tool call." : "Warden denies the next tool call from any agent."}
              </Effect>
              <Effect icon="clock" title="Survives restarts">The stop stays on until someone releases it.</Effect>
              <Effect icon="lock" title="Release needs an admin">
                {perms.isAdmin ? (
                  <span className="fort-effects__admin">
                    You are an admin: you can release it.
                    <Button variant="ghost" size="sm" onClick={() => { setReleasing(true); }}>Release global stop…</Button>
                  </span>
                ) : (
                  "You can stop; you can't release."
                )}
              </Effect>
            </ul>
            {one && watch.complete && target === undefined && <Notice tone="error">This agent isn't in the live list.</Notice>}
            {one ? target !== undefined && !canOne && <Notice tone="warn">You can't stop agents in this project.</Notice>
              : perms.loaded && !perms.canStopAll && (
                  <Notice tone="warn">Stopping every agent needs agents:stop for all projects. You can stop one agent from its page.</Notice>
                )}
            <TextField label="Reason" hint={locked ? SENT : "stored in the ledger"} value={reason} onChange={locked ? ignore : setReason} maxLength={REASON_MAX} />
            {!one && perms.canStopAll && (
              <TextField
                label={`Type "${CONFIRM}" to confirm`}
                {...(typed === CONFIRM ? { hint: "✓ matches" } : {})}
                value={typed}
                onChange={locked ? ignore : setTyped}
                mono
              />
            )}
            {error && <Notice tone="error">{describe(error)}</Notice>}
          </>
        )}
      </Dialog>
      {perms.isAdmin && <ReleaseDialog open={releasing} agent={undefined} onClose={() => { setReleasing(false); }} />}
    </>
  );
}

function DoneNotice({ done }: { readonly done: Done }) {
  if (done.kind === "one") {
    return (
      <div className="fort-stop__done">
        <Notice tone="info">{`${done.agent.projectName}/${done.agent.name} is stopped. Warden denies its next tool call.`}</Notice>
        {done.res.runtimeStopPending && <p className="fort-stop__note">The sandbox is still shutting down; the gate already denies.</p>}
      </div>
    );
  }
  const { affectedAgents, approvalsRefused, persisted } = done.res;
  return (
    <div className="fort-stop__done">
      <Notice tone="info">
        {`All agents are stopped: ${affectedAgents} ${affectedAgents === 1 ? "agent" : "agents"} affected, ${approvalsRefused} pending ${approvalsRefused === 1 ? "approval" : "approvals"} refused.`}
      </Notice>
      {!persisted && <Notice tone="warn">The stop is in effect but wasn't saved, so it won't survive a restart of fortd.</Notice>}
    </div>
  );
}
