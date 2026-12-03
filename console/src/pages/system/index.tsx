// System (design/17 §2.4): fortd's health, the runtime with its extensions and drift, the stats,
// and the escape test (`RunProbe`, `system:admin`).
import "./system.css";

import { timestampDate } from "@bufbuild/protobuf/wkt";
import { useState } from "react";

import { useClient } from "../../api/clients.js";
import { describe } from "../../api/errors.js";
import { useRpc } from "../../api/useRpc.js";
import { Notice, StatTile } from "../../design/index.js";
import { IdentityService } from "../../gen/fort/v1/identity_service_pb.js";
import { type GetStatsResponse, SystemService } from "../../gen/fort/v1/system_service_pb.js";
import { Probe } from "./Probe.js";
import { Health, Runtime } from "./Runtime.js";

const num = (n: number | bigint) => Number(n).toLocaleString("en-US");

function ago(ms: number, now: number): string {
  const h = Math.floor((now - ms) / 3_600_000);
  return h >= 48 ? `${Math.floor(h / 24)} days` : h >= 1 ? `${h} h` : `${Math.max(0, Math.round((now - ms) / 60_000))} min`;
}

/** The counters of `GetStats`. */
function Stats({ stats }: { readonly stats: GetStatsResponse }) {
  const [now] = useState(Date.now);
  const agents = stats.agentsByState.reduce((n, s) => n + s.count, 0);
  const byState = stats.agentsByState.filter((s) => s.count > 0).map((s) => `${num(s.count)} ${s.state}`).join(" · ");
  return (
    <div className="system-stats">
      <StatTile label="Agents" value={num(agents)} detail={byState} />
      <StatTile label="Projects · tool servers" value={`${num(stats.projects)} · ${num(stats.toolServers)}`} />
      <StatTile label="Approvals waiting" value={num(stats.approvalsPending)} />
      <StatTile label="Ledger" value={num(stats.ledgerEntries)} detail={`entries in ${num(stats.ledgerStreams)} streams`} />
      <StatTile
        label="Gate decisions"
        value={num(stats.gateDecisionsSinceBoot)}
        detail={stats.bootTime ? `since boot, ${ago(timestampDate(stats.bootTime).getTime(), now)} ago` : "since boot"}
      />
    </div>
  );
}

/** System (design/17 §2.4). */
export default function Page() {
  const system = useClient(SystemService);
  const identity = useClient(IdentityService);
  const health = useRpc("health", (signal) => system.health({}, { signal }));
  const runtime = useRpc("runtime", (signal) => system.getRuntimeInfo({}, { signal }));
  const stats = useRpc("stats", (signal) => system.getStats({}, { signal }));
  const who = useRpc("whoami", (signal) => identity.whoAmI({}, { signal }));
  // The server decides (CON-009); this only hides the button from people who can't.
  const admin = who.data?.effectivePermissions.some((p) => p.permission === "system:admin" && p.scope === "global") ?? false;
  const errors = [health.error, runtime.error, stats.error].filter((e) => e !== undefined);
  return (
    <div className="fort-page system">
      <header>
        <p className="system__eyebrow">System</p>
        <h1>System</h1>
      </header>
      {errors.map((e, i) => (
        <Notice key={i} tone="error">
          {describe(e)}
        </Notice>
      ))}
      {stats.data !== undefined && <Stats stats={stats.data} />}
      <div className="system__grid">
        <Runtime info={runtime.data} />
        <Health health={health.data} />
      </div>
      <Probe canRun={admin} />
    </div>
  );
}
