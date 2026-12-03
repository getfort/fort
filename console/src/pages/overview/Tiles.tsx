import { timestampMs } from "@bufbuild/protobuf/wkt";

import { Icon, StatTile } from "../../design/index.js";
import type { Agent } from "../../gen/fort/v1/agent_service_pb.js";
import type { GetStatsResponse } from "../../gen/fort/v1/system_service_pb.js";
import type { PendingApprovals } from "../../shell/stop/approvals.js";
import { formatAgo } from "../agents/detail.js";
import { statePill } from "../agents/state.js";
import { formatRemaining } from "./countdown.js";

const n = (value: number | bigint) => value.toLocaleString("en-US");
const DOTS: Record<string, string> = { running: "filled", updating: "ring", stopped: "square", crashed: "filled" };

const ORDER = ["running", "updating", "restarting", "stopped", "crashed"];
const rank = (state: string) => (ORDER.includes(state) ? ORDER.indexOf(state) : ORDER.length);

/** Agents by state: from the live watch once its snapshot is in, so a stop shows at once;
 *  `GetStats` until then. */
function byState(stats: GetStatsResponse | undefined, agents: readonly Agent[] | undefined): { state: string; count: number }[] {
  if (agents === undefined) return (stats?.agentsByState ?? []).map((s) => ({ state: s.state, count: s.count }));
  const counts = new Map<string, number>();
  for (const a of agents) {
    const state = statePill(a.state).label.toLowerCase();
    counts.set(state, (counts.get(state) ?? 0) + 1);
  }
  return [...counts].map(([state, count]) => ({ state, count })).sort((a, b) => rank(a.state) - rank(b.state));
}

/** The earliest `expires_time` over every pending approval. */
function nextExpiry(pending: PendingApprovals | undefined): number | undefined {
  const times = (pending?.approvals ?? []).flatMap((a) => (a.expiresTime ? [timestampMs(a.expiresTime)] : []));
  return times.length > 0 ? Math.min(...times) : undefined;
}

/** The Overview's number tiles (overview.png), all from `GetStats` and the pending list. */
export function Tiles({ stats, agents, pending, now }: {
  readonly stats: GetStatsResponse | undefined;
  readonly agents: readonly Agent[] | undefined;
  readonly pending: PendingApprovals | undefined;
  readonly now: number;
}) {
  const states = byState(stats, agents).filter((s) => s.count > 0);
  const total = states.reduce((sum, s) => sum + s.count, 0);
  const expiry = nextExpiry(pending);
  const dash = "—";
  return (
    <section className="fort-tiles" aria-label="Totals">
      <StatTile
        label="Agents"
        value={stats || agents ? n(total) : dash}
        aside={
          <ul className="fort-tiles__states">
            {states.map((s) => (
              <li key={s.state}>
                <span className={`fort-tiles__dot fort-tiles__dot--${s.state} fort-tiles__dot--${DOTS[s.state] ?? "filled"}`} aria-hidden="true" />
                {`${n(s.count)} ${s.state}`}
              </li>
            ))}
          </ul>
        }
      />
      <StatTile
        label="Approvals pending"
        // The server's exact count; a capped list (50 pages) is only a lower bound.
        value={stats ? n(stats.approvalsPending) : pending ? `${pending.complete ? "" : "at least "}${n(pending.approvals.length)}` : dash}
        detail={
          expiry !== undefined && (
            <span className="fort-tiles__expiry">
              <Icon name="clock" />
              {pending?.complete === false
                ? `Next expiry among the first ${n(pending.approvals.length)}: ${formatRemaining(expiry, now)}`
                : `Next expires in ${formatRemaining(expiry, now)}`}
            </span>
          )
        }
      />
      <StatTile
        label="Gate decisions"
        value={stats ? n(stats.gateDecisionsSinceBoot) : dash}
        detail={stats?.bootTime ? `since boot · ${formatAgo(now - timestampMs(stats.bootTime))}` : "since boot"}
      />
      <StatTile label="Ledger entries" value={stats ? n(stats.ledgerEntries) : dash} detail={stats ? `in ${n(stats.ledgerStreams)} streams` : undefined} />
      <StatTile label="Projects" value={stats ? n(stats.projects) : dash} detail={stats ? `${n(stats.toolServers)} tool servers` : undefined} />
    </section>
  );
}
