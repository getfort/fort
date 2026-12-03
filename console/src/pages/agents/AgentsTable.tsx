import "./agents.css";

import { useNavigate } from "react-router";

import { describe, type FortError } from "../../api/errors.js";
import { Notice, Pill, Table } from "../../design/index.js";
import type { Agent } from "../../gen/fort/v1/agent_service_pb.js";
import { useNow } from "../overview/countdown.js";
import { detailLine } from "./detail.js";
import { statePill } from "./state.js";

/** The route of one agent's page. Built from API text, so it is only ever navigated to, never
 *  rendered as an `href` (CON-010). */
function agentPath(agent: Pick<Agent, "projectName" | "name">): string {
  return `/agents/${encodeURIComponent(agent.projectName)}/${encodeURIComponent(agent.name)}`;
}

/** `platform-ops/` muted, then the agent's name. Text only. */
function AgentName({ agent }: { readonly agent: Pick<Agent, "projectName" | "name"> }) {
  return (
    <span className="fort-agent-name">
      <span className="fort-agent-name__project">{agent.projectName}/</span>
      <span className="fort-agent-name__name">{agent.name}</span>
    </span>
  );
}

/** The live agents table of the Overview and Agents pages. Each row opens the agent's page. */
export function AgentsTable({ agents, empty }: { readonly agents: readonly Agent[]; readonly empty: string }) {
  const navigate = useNavigate();
  const now = useNow();
  return (
    <Table
      caption="Agents"
      rows={agents}
      rowKey={(a) => a.id}
      empty={empty}
      onRowClick={(a) => { void navigate(agentPath(a)); }}
      columns={[
        { key: "agent", header: "Agent", render: (a) => <AgentName agent={a} /> },
        {
          key: "state",
          header: "State",
          render: (a) => {
            const pill = statePill(a.state);
            return <Pill tone={pill.tone} dot={pill.dot} mono>{pill.label}</Pill>;
          },
        },
        { key: "gen", header: "Gen.", width: "narrow", render: (a) => <span className="fort-num">{a.generation.toString()}</span> },
        {
          key: "detail",
          header: "Detail",
          width: "wide",
          render: (a) => {
            const line = detailLine(a, now);
            return <span className={`fort-agent-detail fort-agent-detail--${line.tone}`}>{line.text}</span>;
          },
        },
      ]}
    />
  );
}

/** "Reconnecting…" while the watch is down, and its error once it has one. Shared by the pages. */
export function WatchNotice({ reconnecting, error }: { readonly reconnecting: boolean; readonly error: FortError | undefined }) {
  if (!reconnecting) return null;
  return <Notice tone="warn">{error ? `Reconnecting… ${describe(error)}` : "Reconnecting…"}</Notice>;
}
