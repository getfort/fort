// The detail line of an agent row (plan.md §3). It uses only fields of the frozen `Agent`
// message: nothing on `Agent` identifies the current stop, so a stopped row names no actor and no
// reason (those stay in the ledger).
import { timestampMs } from "@bufbuild/protobuf/wkt";

import { type Agent, AgentState, StopScope } from "../../gen/fort/v1/agent_service_pb.js";

/** A detail line and how it is drawn. */
export interface DetailLine {
  readonly text: string;
  readonly tone: "plain" | "deny";
}

/** `3d 4h`, `9h 12m`, `41 min`, `48 s`. */
function formatDuration(ms: number): string {
  const s = Math.max(0, Math.floor(ms / 1_000));
  const d = Math.floor(s / 86_400);
  const h = Math.floor((s % 86_400) / 3_600);
  const m = Math.floor((s % 3_600) / 60);
  if (d > 0) return `${d}d ${h}h`;
  if (h > 0) return `${h}h ${m}m`;
  if (m > 0) return `${m} min`;
  return `${s} s`;
}

/** A coarse age: `48 s ago`, `18 min ago`, `2 h ago`, `3 d ago`. */
export function formatAgo(ms: number): string {
  const s = Math.max(0, Math.floor(ms / 1_000));
  if (s < 60) return `${s} s ago`;
  if (s < 3_600) return `${Math.floor(s / 60)} min ago`;
  if (s < 86_400) return `${Math.floor(s / 3_600)} h ago`;
  return `${Math.floor(s / 86_400)} d ago`;
}

/** `stopped_by_operator` → `stopped by operator`. */
function words(slug: string): string {
  return slug.replace(/_/g, " ");
}

/** Milliseconds since the agent entered its state, or undefined. */
function stateAge(agent: Agent, now: number): number | undefined {
  return agent.stateTime ? now - timestampMs(agent.stateTime) : undefined;
}

/** "up 3d 4h" for a running agent. */
export function uptime(agent: Agent, now: number): string | undefined {
  const age = stateAge(agent, now);
  return agent.state === AgentState.RUNNING && age !== undefined ? `up ${formatDuration(age)}` : undefined;
}

function join(parts: readonly (string | undefined)[]): string {
  return parts.filter((p): p is string => p !== undefined && p !== "").join(" · ");
}

/** The line for `agent` at `now`. */
export function detailLine(agent: Agent, now: number): DetailLine {
  switch (agent.state) {
    case AgentState.RUNNING:
      return {
        text: join([uptime(agent, now), agent.providers.join(", "), agent.toolServers.join(", ")]),
        tone: "plain",
      };
    case AgentState.STOPPED: {
      const age = stateAge(agent, now);
      return {
        text: join([
          "Stopped",
          agent.stopScope === StopScope.ALL ? "all agents" : agent.stopScope === StopScope.AGENT ? "this agent" : undefined,
          age !== undefined ? `${formatDuration(age)} ago` : undefined,
          words(agent.stateReason),
        ]),
        tone: "plain",
      };
    }
    case AgentState.CRASHED: {
      const next = agent.nextAttemptTime ? timestampMs(agent.nextAttemptTime) - now : undefined;
      return {
        text: join([
          `${agent.restartCount} ${agent.restartCount === 1 ? "restart" : "restarts"}`,
          agent.lastExitCode !== undefined ? `last exit ${agent.lastExitCode}` : undefined,
          next === undefined ? undefined : next > 0 ? `next attempt in ${formatDuration(next)}` : "next attempt due",
        ]),
        tone: "deny",
      };
    }
    case AgentState.UPDATING:
      return { text: `rolling to generation ${agent.generation.toString()}`, tone: "plain" };
    default:
      return { text: words(agent.stateReason), tone: "plain" };
  }
}
