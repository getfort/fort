import "../agents/agents.css";
import "./agent.css";

import { useState } from "react";
import { useNavigate, useParams } from "react-router";

import { Button, Icon, MonoId, Pill } from "../../design/index.js";
import { StopScope } from "../../gen/fort/v1/agent_service_pb.js";
import { usePermissions } from "../../shell/stop/permissions.js";
import { ReleaseDialog } from "../../shell/stop/ReleaseDialog.js";
import { StopDialog } from "../../shell/stop/StopDialog.js";
import { WatchNotice } from "../agents/AgentsTable.js";
import { uptime } from "../agents/detail.js";
import { statePill } from "../agents/state.js";
import { useAgentsWatch } from "../agents/watch.js";
import { useNow } from "../overview/countdown.js";
import { Activity } from "./Activity.js";
import { AgentCard } from "./AgentCard.js";
import { Facts } from "./Facts.js";
import { Restart } from "./Restart.js";

/** Agent detail (design/17 §2.4, agent.png): what it can do, the runtime's facts and its recent
 *  ledger activity, with restart, stop and (admins) release. */
export default function AgentPage() {
  const { project = "", agent: name = "" } = useParams();
  const watch = useAgentsWatch({ project });
  const now = useNow();
  const navigate = useNavigate();
  const perms = usePermissions();
  const [stopping, setStopping] = useState(false);
  const [releasing, setReleasing] = useState<"agent" | "all" | undefined>();
  const agent = watch.agents.find((a) => a.projectName === project && a.name === name);

  if (agent === undefined) {
    return (
      <div className="fort-page fort-agent">
        <WatchNotice reconnecting={watch.reconnecting} error={watch.error} />
        <h1>{watch.complete ? "Agent not found" : name}</h1>
        <p className="fort-page-head__sub">
          {watch.complete ? `There is no agent ${project}/${name} that you can see.` : "Loading the agent…"}
        </p>
      </div>
    );
  }

  const pill = statePill(agent.state);
  const up = uptime(agent, now);
  return (
    <div className="fort-page fort-agent">
      <WatchNotice reconnecting={watch.reconnecting} error={watch.error} />
      <header className="fort-page-head fort-agent-head">
        <div className="fort-agent-head__main">
          <div className="fort-eyebrow">{`Agent · Project ${agent.projectName}`}</div>
          <div className="fort-agent-head__title">
            <h1>{agent.name}</h1>
            <Pill tone={pill.tone} dot={pill.dot} mono>{pill.label}</Pill>
          </div>
          <p className="fort-agent-head__meta">
            Generation <strong>{agent.generation.toString()}</strong>
            {up !== undefined && ` · ${up}`}
            {agent.sandboxName !== "" && <> · sandbox <MonoId value={agent.sandboxName} /></>}
            {agent.bundleHash !== "" && <> · bundle <MonoId value={agent.bundleHash} prefix={12} /></>}
          </p>
        </div>
        <div className="fort-page-head__actions">
          <Button icon={<Icon name="ledger" />} onClick={() => { void navigate(`/ledger?stream=${encodeURIComponent(`agent:${agent.id}`)}`); }}>
            Open ledger stream
          </Button>
          {perms.canRestart(agent.projectId) && <Restart agent={agent} />}
          {/* The stop scope shows an active stop, whatever the runtime state; ReleaseAgent lifts only
              the agent's own stop, so a global one points to the global release. */}
          {perms.isAdmin && agent.stopScope !== StopScope.UNSPECIFIED && (
            <Button icon={<Icon name="lock" />} onClick={() => { setReleasing(agent.stopScope === StopScope.ALL ? "all" : "agent"); }}>
              {agent.stopScope === StopScope.ALL ? "Release global stop…" : "Release agent…"}
            </Button>
          )}
          {perms.canStop(agent.projectId) && (
            <Button variant="danger" icon={<Icon name="stop" />} onClick={() => { setStopping(true); }}>Stop agent</Button>
          )}
        </div>
      </header>
      <div className="fort-agent__grid">
        <AgentCard agent={agent} />
        <Facts agent={agent} now={now} />
      </div>
      <Activity agent={agent} />
      <StopDialog open={stopping} mode="one" agentRoute={{ project, agent: name }} onClose={() => { setStopping(false); }} />
      {perms.isAdmin && <ReleaseDialog open={releasing !== undefined} agent={releasing === "agent" ? agent : undefined} onClose={() => { setReleasing(undefined); }} />}
    </div>
  );
}
