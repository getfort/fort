// The detail line of each agent state (plan.md §3): only fields of `Agent`, and no stop actor
// or reason on a stopped row.
import { timestampFromMs } from "@bufbuild/protobuf/wkt";
import { describe, expect, it } from "vitest";

import { AgentState, StopScope } from "../src/gen/fort/v1/agent_service_pb.js";
import { detailLine } from "../src/pages/agents/detail.js";
import { agent } from "./support/stop_fixtures.js";

const NOW = Date.UTC(2026, 10, 3, 12, 6);
const ago = (ms: number) => timestampFromMs(NOW - ms);

describe("agents_detail_line", () => {
  it("running: uptime, providers and tool servers", () => {
    const a = agent("sre", { state: AgentState.RUNNING, stateTime: ago((76 * 60 + 5) * 60_000), providers: ["anthropic"], toolServers: ["ops", "k8s"] });
    expect(detailLine(a, NOW)).toEqual({ text: "up 3d 4h · anthropic · ops, k8s", tone: "plain" });
  });

  it("stopped: scope and age only, no actor or reason", () => {
    const a = agent("refund", { state: AgentState.STOPPED, stopScope: StopScope.AGENT, stateTime: ago(41 * 60_000) });
    expect(detailLine(a, NOW).text).toBe("Stopped · this agent · 41 min ago");
    const all = agent("refund", { state: AgentState.STOPPED, stopScope: StopScope.ALL, stateTime: ago(90_000), stateReason: "stopped_by_operator" });
    expect(detailLine(all, NOW).text).toBe("Stopped · all agents · 1 min ago · stopped by operator");
    expect(detailLine(all, NOW).text).not.toMatch(/by [A-Z]|“/);
  });

  it("crashed: restarts, last exit and the next attempt", () => {
    const a = agent("etl", { state: AgentState.CRASHED, restartCount: 3, lastExitCode: 137, nextAttemptTime: timestampFromMs(NOW + 48_000) });
    expect(detailLine(a, NOW)).toEqual({ text: "3 restarts · last exit 137 · next attempt in 48 s", tone: "deny" });
    expect(detailLine(a, NOW + 60_000).text).toBe("3 restarts · last exit 137 · next attempt due");
  });

  it("updating: the generation it rolls to", () => {
    expect(detailLine(agent("triage", { state: AgentState.UPDATING, generation: 23n }), NOW).text).toBe("rolling to generation 23");
  });

  it("any other state: its reason", () => {
    expect(detailLine(agent("x", { state: AgentState.FAILED, stateReason: "image_pull_failed" }), NOW).text).toBe("image pull failed");
  });
});
