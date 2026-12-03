import "../agents/agents.css";
import "./overview.css";

import { timestampMs } from "@bufbuild/protobuf/wkt";
import { useState } from "react";
import { Link, useNavigate } from "react-router";

import { useClient } from "../../api/clients.js";
import { useRpc } from "../../api/useRpc.js";
import { Button, Card, Icon } from "../../design/index.js";
import { ApprovalService } from "../../gen/fort/v1/approval_service_pb.js";
import { SystemService } from "../../gen/fort/v1/system_service_pb.js";
import { listAllPending } from "../../shell/stop/approvals.js";
import { usePermissions } from "../../shell/stop/permissions.js";
import { ReleaseDialog } from "../../shell/stop/ReleaseDialog.js";
import { AgentsTable, WatchNotice } from "../agents/AgentsTable.js";
import { useAgentsWatch } from "../agents/watch.js";
import { Approvals } from "./Approvals.js";
import { useNow, useRefreshKey } from "./countdown.js";
import { StatusStrip } from "./StatusStrip.js";
import { Tiles } from "./Tiles.js";

const DATE = new Intl.DateTimeFormat("en-GB", { weekday: "long", day: "numeric", month: "long", timeZone: "UTC" });
const TIME = new Intl.DateTimeFormat("en-GB", { hour: "2-digit", minute: "2-digit", hourCycle: "h23", timeZone: "UTC" });

/** Overview (design/17 §2.4, overview.png): is Fort healthy, what's running, and what's waiting
 *  for a human. No hourly chart in the first release (O-1). */
export default function OverviewPage() {
  const now = useNow();
  const navigate = useNavigate();
  const perms = usePermissions();
  const system = useClient(SystemService);
  const approvals = useClient(ApprovalService);
  const watch = useAgentsWatch();
  // Totals, health and approvals are read again every 15 s, at once when an agent's state
  // changes (a stop refuses its approvals), and when a countdown runs out.
  const agentsSig = watch.complete ? watch.agents.map((a) => `${a.id}:${a.state}:${a.stopScope}`).join(",") : "";
  const [lapsed, setLapsed] = useState(false);
  const refresh = useRefreshKey(`${agentsSig}|${String(lapsed)}`);
  const stats = useRpc(`stats:${refresh}`, (signal) => system.getStats({}, { signal }));
  const pending = useRpc(`pending-all:${refresh}`, (signal) => listAllPending(approvals, {}, signal));
  const nowLapsed = (pending.data?.approvals ?? []).some((a) => a.expiresTime !== undefined && timestampMs(a.expiresTime) <= now);
  if (nowLapsed !== lapsed) setLapsed(nowLapsed);
  const [releasing, setReleasing] = useState(false);

  return (
    <div className="fort-page fort-overview">
      <header className="fort-page-head">
        <h1>Overview</h1>
        <div className="fort-page-head__actions">
          <span className="fort-page-head__date">{`${DATE.format(now)} · ${TIME.format(now)} UTC`}</span>
          {perms.isAdmin && (
            <Button icon={<Icon name="lock" />} onClick={() => { setReleasing(true); }}>Release global stop…</Button>
          )}
          <Button icon={<Icon name="ledger" />} onClick={() => { void navigate("/ledger"); }}>Open ledger</Button>
          <Button icon={<Icon name="policy" />} onClick={() => { void navigate("/policy"); }}>Policy</Button>
        </div>
      </header>
      <StatusStrip now={now} refresh={refresh} />
      <Tiles stats={stats.data} agents={watch.complete ? watch.agents : undefined} pending={pending.data} now={now} />
      <div className="fort-overview__grid">
        <div className="fort-overview__main">
          <WatchNotice reconnecting={watch.reconnecting} error={watch.error} />
          <Card
            title="Agents"
            action={
              <Link to="/agents" className="fort-more">
                All agents <Icon name="arrow" />
              </Link>
            }
            flush
          >
            <AgentsTable agents={watch.agents} empty={watch.complete ? "No agents yet." : "Loading agents…"} />
          </Card>
        </div>
        <Approvals agents={watch.agents} pendingTotal={stats.data?.approvalsPending ?? pending.data?.approvals.length} now={now} refresh={refresh} />
      </div>
      {perms.isAdmin && <ReleaseDialog open={releasing} agent={undefined} onClose={() => { setReleasing(false); }} />}
    </div>
  );
}
