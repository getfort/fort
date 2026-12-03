// The Agent page (design/17 §2.4, agent.png): the card's four sections with REST and opaque TCP
// egress, the facts, the activity rows, and restart in both modes with one request_id each.
import { create, type MessageInitShape } from "@bufbuild/protobuf";
import { Code, ConnectError } from "@connectrpc/connect";
import { act, fireEvent, screen, waitFor, within } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";

import { type RestartAgentRequest, RestartMode } from "../src/gen/fort/v1/agent_service_pb.js";
import { LedgerEntrySchema } from "../src/gen/fort/v1/ledger_service_pb.js";
import { type AgentCardSchema, CardOutcome, ToolSummary } from "../src/gen/fort/v1/policy_service_pb.js";
import { agent, fakeFort, idle, renderAt } from "./support/stop_fixtures.js";

const bot = agent("sre-agent", { generation: 14n, sandboxName: "fort-ops-sre-agent-g14", policyVersion: 31, providers: ["anthropic"], toolServers: ["ops"], binaries: ["/usr/bin/python3"] });

const CARD: MessageInitShape<typeof AgentCardSchema> = {
  agent: "ops/sre-agent",
  bundleHash: "3f9a1c7e5d20".padEnd(64, "0"),
  providers: ["anthropic"],
  servers: [
    {
      server: "ops",
      tools: [
        { tool: "get_logs", summary: ToolSummary.ALWAYS_ALLOWED, lines: [{ outcome: CardOutcome.ALLOW, ruleId: "r1" }] },
        { tool: "restart_deployment", summary: ToolSummary.ALWAYS_NEEDS_APPROVAL, lines: [{ outcome: CardOutcome.ASK, ruleId: "r2", ask: { expiry: { seconds: 900n }, summary: "Restart a deployment" } }] },
        { tool: "delete_pod", summary: ToolSummary.ALWAYS_DENIED, lines: [{ outcome: CardOutcome.DENY, ruleId: "r3", reason: "destructive" }] },
        {
          tool: "scale_deployment",
          summary: ToolSummary.CONDITIONAL,
          lines: [
            { outcome: CardOutcome.DENY, ruleId: "r4", conditions: [{ path: "namespace", phrase: "is protected" }] },
            { outcome: CardOutcome.ALLOW, ruleId: "r5" },
          ],
        },
        {
          tool: "rollback_release",
          summary: ToolSummary.CONDITIONAL,
          lines: [
            { outcome: CardOutcome.DENY, ruleId: "r6", conditions: [{ path: "namespace", phrase: "is protected" }] },
            { outcome: CardOutcome.ASK, ruleId: "r7", ask: { expiry: { seconds: 600n }, summary: "Roll back a release" } },
          ],
        },
        { tool: "drain_node", summary: ToolSummary.ALWAYS_NEEDS_APPROVAL, lines: [{ outcome: CardOutcome.ASK, ruleId: "r8", ask: { expiry: { seconds: 1_800n }, summary: "Drain a node" } }] },
      ],
    },
  ],
};

const EGRESS = {
  egress: [{ name: "docs", host: "docs.corp.internal", ports: [443], access: "rules", rules: ["GET /api/pages/*"] }],
  tcpEgress: [{ name: "db", host: "db.corp.internal", ports: [5432] }],
};

const entry = (seq: number, json: object) =>
  create(LedgerEntrySchema, { streamId: "agent:agt_sre-agent", seq: BigInt(seq), ts: "2026-11-03T12:03:58.000Z", kind: "tool_call_decided", entryJson: JSON.stringify(json) });

function render(card: MessageInitShape<typeof AgentCardSchema>, permissions: readonly (readonly [string, string])[] = [], restarts: RestartAgentRequest[] = []) {
  renderAt(
    "/agents/ops/sre-agent",
    fakeFort({
      agents: [bot],
      permissions,
      policyService: { explainAgent: () => ({ card }) },
      ledgerService: {
        queryLedger: () => ({
          entries: [
            entry(2, { decision: { verdict: "deny", reason_code: "arc_deny_destructive" }, payload: { server: { path: "/tools/ops/mcp" }, items: [{ tool: "delete_pod" }] } }),
            entry(1, { decision: { verdict: "allow" }, payload: { server: { path: "/tools/ops/mcp" }, items: [{ tool: "get_logs" }] } }),
          ],
        }),
      },
      agentService: { restartAgent: (req) => { restarts.push(req); return { agent: bot }; } },
    }),
  );
}

afterEach(() => {
  vi.useRealTimers();
});

describe("agent_page", () => {
  it("shows the card's four sections with REST and opaque TCP egress", async () => {
    render({ ...CARD, ...EGRESS });
    expect(await screen.findByRole("heading", { level: 1, name: "sre-agent" })).toBeDefined();
    const card = (await screen.findByRole("heading", { name: "What sre-agent can do" })).closest("section");
    if (card === null) throw new Error("no card");
    const section = (title: string) => within(card).getByRole("heading", { level: 3, name: title }).closest("section") as HTMLElement;
    expect(await within(card).findByText("ops/get_logs")).toBeDefined();
    expect(within(section("Can always")).getByText("ops/get_logs")).toBeDefined();
    expect(within(section("Needs approval")).getByText(/Restart a deployment/)).toBeDefined();
    // Each ask shows its own expiry (they differ), and an earlier deny limits an ask.
    const ask = within(section("Needs approval"));
    expect(ask.getByText("approval expires after 15 min")).toBeDefined();
    expect(ask.getByText("except when namespace is protected · approval expires after 10 min")).toBeDefined();
    expect(ask.getByText("approval expires after 30 min")).toBeDefined();
    expect(ask.queryByText(/^Approval expires after/)).toBeNull();
    expect(within(section("Never")).getByText("destructive")).toBeDefined();
    // The allow comes after a deny for the same tool: it is not unrestricted.
    expect(within(section("Can always")).getByText("except when namespace is protected")).toBeDefined();
    expect(within(section("Never")).getAllByText("when namespace is protected")).toHaveLength(2);
    const connect = section("Can connect to");
    expect(within(connect).getByText("docs.corp.internal:443")).toBeDefined();
    expect(within(connect).getByText("GET /api/pages/*")).toBeDefined();
    expect(within(connect).getByText("Opaque TCP connections (not inspected by Fort)")).toBeDefined();
    expect(within(connect).getByText("db.corp.internal:5432")).toBeDefined();
    expect(within(connect).queryByText("Nothing else.")).toBeNull();
  });

  it("says Nothing else. only when there is no egress at all", async () => {
    render(CARD);
    expect(await screen.findByText("Nothing else.")).toBeDefined();
  });

  it("shows the facts and the activity rows", async () => {
    render(CARD);
    const facts = (await screen.findByRole("heading", { name: "Facts" })).closest("section") as HTMLElement;
    expect(within(facts).getByText("fort-ops-sre-agent-g14")).toBeDefined();
    expect(within(facts).getByText("31")).toBeDefined();
    const activity = within(screen.getByRole("table", { name: "Recent activity" }));
    expect(await activity.findByText("Forwarded to tool server ops")).toBeDefined();
    expect(activity.getByText("arc_deny_destructive")).toBeDefined();
    expect(activity.getByText("ops/delete_pod")).toBeDefined();
    expect(activity.getAllByText("12:03:58")).toHaveLength(2);
  });

  it("hides restart without agents:restart", async () => {
    render(CARD, [["agents:stop", "project:prj_ops"]]);
    expect(await screen.findByRole("button", { name: "Stop agent" })).toBeDefined();
    expect(screen.queryByRole("button", { name: "Restart" })).toBeNull();
  });

  it("restarts by recreate or in place, one request_id per opening", async () => {
    const restarts: RestartAgentRequest[] = [];
    render(CARD, [["agents:restart", "project:prj_ops"]], restarts);
    fireEvent.click(await screen.findByRole("button", { name: "Restart" }));
    const now = await screen.findByRole("button", { name: "Restart now" });
    fireEvent.click(now);
    fireEvent.click(now);
    expect(await screen.findByText(/The restart has started/)).toBeDefined();
    fireEvent.click(screen.getByText("Close", { selector: "button" }));

    fireEvent.click(screen.getByRole("button", { name: "More restart options" }));
    fireEvent.click(screen.getByRole("button", { name: "Restart in place" }));
    fireEvent.click(await screen.findByRole("button", { name: "Restart in place now" }));
    await waitFor(() => { expect(restarts).toHaveLength(2); });
    expect(restarts.map((r) => r.mode)).toEqual([RestartMode.RECREATE, RestartMode.IN_PLACE]);
    expect(restarts[0]?.requestId).not.toBe(restarts[1]?.requestId);
    expect(restarts.every((r) => r.agentId === "agt_sre-agent" && r.requestId.length === 36)).toBe(true);
  });

  it("reads the card again for a new bundle, marking the old one until it arrives", { timeout: 30_000 }, async () => {
    let push: () => void = () => undefined;
    let answer: () => void = () => undefined;
    const tools = ["first_tool", "second_tool"];
    let calls = 0;
    renderAt(
      "/agents/ops/sre-agent",
      fakeFort({
        agentService: {
          async *watchAgents(_req, ctx) {
            yield { resumeToken: "r.1", event: { case: "upsert", value: bot } };
            yield { resumeToken: "r.1", event: { case: "snapshotEnd", value: {} } };
            await new Promise<void>((resolve) => { push = resolve; });
            yield { resumeToken: "r.2", event: { case: "upsert", value: { ...bot, bundleHash: "77".repeat(32), policyVersion: 32 } } };
            await idle(ctx.signal);
          },
        },
        policyService: {
          explainAgent: async () => {
            const tool = tools[calls] ?? "?";
            calls += 1;
            if (calls > 1) await new Promise<void>((resolve) => { answer = resolve; });
            return { card: { servers: [{ server: "ops", tools: [{ tool, summary: ToolSummary.ALWAYS_ALLOWED }] }] } };
          },
        },
      }),
    );
    expect(await screen.findByText("ops/first_tool")).toBeDefined();
    expect(screen.queryByText(/Updating to the new policy/)).toBeNull();
    push();
    expect(await screen.findByText(/Updating to the new policy/)).toBeDefined();
    answer();
    expect(await screen.findByText("ops/second_tool")).toBeDefined();
    expect(screen.queryByText("ops/first_tool")).toBeNull();
    expect(screen.queryByText(/Updating to the new policy/)).toBeNull();
  });

  it("reads the card again when the active bundle changes, the agent's own fields unchanged", { timeout: 30_000 }, async () => {
    vi.useFakeTimers({ toFake: ["setInterval", "Date"] });
    let active = "aa".repeat(32);
    const asked: string[] = [];
    renderAt(
      "/agents/ops/sre-agent",
      fakeFort({
        agents: [bot],
        policyService: {
          getActiveBundle: () => ({ bundleHash: active }),
          explainAgent: () => {
            const tool = active.startsWith("aa") ? "first_tool" : "second_tool";
            asked.push(tool);
            return { card: { servers: [{ server: "ops", tools: [{ tool, summary: ToolSummary.ALWAYS_ALLOWED }] }] } };
          },
        },
      }),
    );
    expect(await screen.findByText("ops/first_tool")).toBeDefined();
    act(() => { vi.advanceTimersByTime(15_000); });
    await new Promise((r) => setTimeout(r, 100));
    expect(asked).toEqual(["first_tool"]); // same active bundle: no refetch
    active = "bb".repeat(32);
    act(() => { vi.advanceTimersByTime(15_000); });
    expect(await screen.findByText("ops/second_tool")).toBeDefined();
    expect(screen.queryByText("ops/first_tool")).toBeNull();
  });

  it("reads the card every 60 s when the active bundle can't be read", { timeout: 30_000 }, async () => {
    vi.useFakeTimers({ toFake: ["setInterval", "Date"] });
    let calls = 0;
    renderAt(
      "/agents/ops/sre-agent",
      fakeFort({
        agents: [bot],
        policyService: {
          getActiveBundle: () => { throw new ConnectError("needs policy:read", Code.PermissionDenied); },
          explainAgent: () => { calls += 1; return { card: { servers: [{ server: "ops", tools: [{ tool: `tool_${String(calls)}`, summary: ToolSummary.ALWAYS_ALLOWED }] }] } }; },
        },
      }),
    );
    expect(await screen.findByText("ops/tool_1")).toBeDefined();
    act(() => { vi.advanceTimersByTime(60_000); });
    expect(await screen.findByText("ops/tool_2")).toBeDefined();
  });

  it("reads recent activity again every 15 s", { timeout: 30_000 }, async () => {
    vi.useFakeTimers({ toFake: ["setInterval", "Date"] });
    const entries = [entry(1, { decision: { verdict: "allow" }, payload: { server: { path: "/tools/ops/mcp" }, items: [{ tool: "get_logs" }] } })];
    renderAt(
      "/agents/ops/sre-agent",
      fakeFort({ agents: [bot], ledgerService: { queryLedger: () => ({ entries: [...entries].reverse() }) } }),
    );
    const activity = within(await screen.findByRole("table", { name: "Recent activity" }));
    expect(await activity.findByText("ops/get_logs")).toBeDefined();
    entries.push(entry(2, { decision: { verdict: "allow" }, payload: { server: { path: "/tools/ops/mcp" }, items: [{ tool: "query_metrics" }] } }));
    act(() => { vi.advanceTimersByTime(15_000); });
    expect(await activity.findByText("ops/query_metrics")).toBeDefined();
  });

  it("offers every page of projects in the Agents filter", { timeout: 30_000 }, async () => {
    renderAt(
      "/agents",
      fakeFort({
        projectService: {
          listProjects: (req) => (req.pageToken === "" ? { projects: [{ id: "prj_ops", name: "ops" }], nextPageToken: "2" } : { projects: [{ id: "prj_late", name: "late-project" }] }),
        },
      }),
    );
    expect(await screen.findByRole("button", { name: "late-project" })).toBeDefined();
  });
});
