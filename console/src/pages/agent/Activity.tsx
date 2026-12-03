import { timestampMs } from "@bufbuild/protobuf/wkt";
import { useNavigate } from "react-router";

import { useClient } from "../../api/clients.js";
import { useRpc } from "../../api/useRpc.js";
import { Button, Card, DecisionDot, Icon, MonoId, Table } from "../../design/index.js";
import type { Agent } from "../../gen/fort/v1/agent_service_pb.js";
import { LedgerService, Order } from "../../gen/fort/v1/ledger_service_pb.js";
import { useRefreshKey } from "../overview/countdown.js";
import { activityRow, type CallLine } from "./activityRow.js";

function Outcome({ line }: { readonly line: CallLine }) {
  return (
    <span className="fort-activity__outcome">
      {line.outcome}
      {line.code !== undefined && <> <MonoId value={line.code} tone={line.verdict === "deny" ? "deny" : "chip"} /></>}
    </span>
  );
}

/** "Recent activity" (agent.png): the agent's 20 newest ledger entries. */
export function Activity({ agent }: { readonly agent: Agent }) {
  const ledger = useClient(LedgerService);
  const navigate = useNavigate();
  // Refetched when the agent's state changes, so a stop or restart shows up here.
  const changed = agent.stateTime ? timestampMs(agent.stateTime) : 0;
  const tick = useRefreshKey(""); // and every 15 s, for new decisions while it runs
  const res = useRpc(`activity:${agent.id}:${String(changed)}:${agent.generation.toString()}:${tick}`, (signal) =>
    ledger.queryLedger({ agentId: agent.id, order: Order.DESC, pageSize: 20 }, { signal }),
  );
  const rows = (res.data?.entries ?? []).map(activityRow);
  const stream = `agent:${agent.id}`;
  return (
    <Card
      title="Recent activity"
      subtitle={`ledger stream ${agent.projectName}/${agent.name} · newest first`}
      action={
        <Button variant="ghost" size="sm" onClick={() => { void navigate(`/ledger?stream=${encodeURIComponent(stream)}`); }}>
          Open stream <Icon name="arrow" />
        </Button>
      }
      flush
    >
      <Table
        caption="Recent activity"
        rows={rows}
        rowKey={(r) => r.key}
        empty={res.error ? res.error.message : res.data ? "No ledger entries yet." : "Loading…"}
        columns={[
          { key: "time", header: "Time (UTC)", render: (r) => <span className="fort-mono">{r.time}</span> },
          { key: "decision", header: "Decision", render: (r) => (r.verdict ? <DecisionDot decision={r.verdict} /> : <span className="fort-activity__none">—</span>) },
          {
            key: "call",
            header: "Call",
            render: (r) => (
              <>
                <span className="fort-mono">{r.call}</span>
                {r.items.length > 0 && (
                  <ul className="fort-activity__items">
                    {r.items.map((i) => (
                      <li key={i.key}>
                        {i.verdict ? <DecisionDot decision={i.verdict} /> : <span className="fort-activity__none">—</span>}
                        <span className="fort-mono">{i.call}</span>
                      </li>
                    ))}
                  </ul>
                )}
              </>
            ),
          },
          {
            key: "outcome",
            header: "Outcome",
            width: "wide",
            render: (r) => (
              <>
                <Outcome line={r} />
                {r.items.length > 0 && (
                  <ul className="fort-activity__items">
                    {r.items.map((i) => <li key={i.key}><Outcome line={i} /></li>)}
                  </ul>
                )}
              </>
            ),
          },
        ]}
      />
    </Card>
  );
}
