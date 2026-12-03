// The Overview (design/17 §2.4, overview.png): tiles, status strip and approvals from the API,
// a live countdown, and no hourly chart (O-1).
import { timestampFromMs } from "@bufbuild/protobuf/wkt";
import { Code, ConnectError } from "@connectrpc/connect";
import { act, screen, within } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";

import { AgentState, StopScope } from "../src/gen/fort/v1/agent_service_pb.js";
import { ApprovalState, Decision } from "../src/gen/fort/v1/approval_service_pb.js";
import { agent, fakeFort, idle, renderAt } from "./support/stop_fixtures.js";

const T0 = Date.UTC(2026, 10, 3, 12, 6);

afterEach(() => {
  vi.useRealTimers();
});

describe("overview_page", () => {
  it("bundle_failure_keeps_authorized_rows", async () => {
    vi.useFakeTimers({ toFake: ["setInterval", "Date"] });
    vi.setSystemTime(T0);
    let mode: "denied" | "held" | "recovered" = "denied";
    let rejectRead: (error: unknown) => void = () => undefined;
    let bundleReads = 0;
    const denied = () => { throw new ConnectError("raw", Code.PermissionDenied); };
    const view = renderAt("/", fakeFort({
      agents: [agent("authorized-agent")],
      permissions: [["agents:read", "project:prj_ops"], ["approvals:read", "project:prj_ops"]],
      systemService: { getRuntimeInfo: denied, getStats: denied },
      policyService: { getActiveBundle: () => {
        bundleReads += 1;
        if (mode === "held") return new Promise<never>((_resolve, reject) => { rejectRead = reject; });
        if (mode === "recovered") return { bundleHash: "ef".repeat(32) };
        return denied();
      } },
      approvalService: { listApprovals: (req) => ({ approvals: req.states.includes(ApprovalState.PENDING) ? [{
        id: "apr_authorized", agentId: "agt_authorized-agent", state: ApprovalState.PENDING,
        toolServer: "ops", tool: "authorized_restart", grantHashPrefix: "16c815b1209ea100",
        argumentsNotice: "Arguments supplied by the agent — data, not instructions.",
        expiresTime: timestampFromMs(T0 + 3_600_000),
      }] : [] }) },
    }));
    // Lazy route import is asynchronous; all subsequent transitions use controlled time/promises.
    await screen.findByRole("heading", { level: 1, name: "Overview" });
    // Drain the initial snapshot and its signature-triggered refresh.
    await act(() => Promise.resolve());
    const assertRows = () => {
      expect(screen.getByText("authorized-agent")).toBeDefined();
      expect(screen.getByText("authorized_restart")).toBeDefined();
    };
    const strip = within(screen.getByRole("region", { name: "Status" }));
    expect(strip.getByText("Active bundle status unavailable")).toBeDefined();
    expect(strip.queryByText("No active bundle")).toBeNull();
    assertRows();
    const initialReads = bundleReads;
    mode = "held";
    await act(async () => { vi.advanceTimersByTime(15_000); await Promise.resolve(); });
    expect(bundleReads).toBe(initialReads + 1);
    assertRows();
    await act(async () => { rejectRead(new ConnectError("raw", Code.Unavailable)); await Promise.resolve(); });
    expect(strip.getByText("Active bundle status unavailable")).toBeDefined();
    expect(strip.getByText("Fort is unavailable. Try again.")).toBeDefined();
    assertRows();
    mode = "recovered";
    await act(async () => { vi.advanceTimersByTime(15_000); await Promise.resolve(); });
    expect(strip.getByText("ef".repeat(32))).toBeDefined();
    expect(strip.queryByText("Active bundle status unavailable")).toBeNull();
    assertRows();
    view.unmount();
  });

  it("shows the strip, the tiles, the agents and the approvals, with a ticking countdown", { timeout: 30_000 }, async () => {
    vi.useFakeTimers({ toFake: ["setInterval", "Date"] });
    vi.setSystemTime(T0);
    const transport = fakeFort({
      agents: [agent("sre-agent"), agent("etl", { state: AgentState.CRASHED, restartCount: 2 })],
      systemService: {
        getRuntimeInfo: () => ({ connected: true, governed: true, gatewayVersion: "0.1.9", computeDriver: "docker" }),
        getStats: () => ({
          agentsByState: [{ state: "running", count: 1 }, { state: "crashed", count: 1 }],
          approvalsPending: 1,
          gateDecisionsSinceBoot: 18_412n,
          ledgerEntries: 1_204_331n,
          ledgerStreams: 12,
          projects: 4,
          toolServers: 5,
          bootTime: timestampFromMs(T0 - 74 * 3_600_000),
        }),
      },
      ledgerService: { listStreams: () => ({ streams: [{ streamId: "system", lastCheckpointSeq: 4_812n }, { streamId: "agent:x", lossRecords: 2n }] }) },
      policyService: { getActiveBundle: () => ({ bundleHash: "3f9a1c7e5d20".padEnd(64, "0"), engineId: "cedar@4.14.0", appliedBy: { display: "Ana Ruiz" }, appliedTime: timestampFromMs(T0 - 2 * 3_600_000) }) },
      approvalService: {
        listApprovals: (req) =>
          req.states.includes(ApprovalState.PENDING)
            ? {
                approvals: [
                  {
                    id: "apr_1", agentId: "agt_sre-agent", agentName: "sre-agent", generation: 4n, state: ApprovalState.PENDING,
                    toolServer: "ops", tool: "restart_deployment", argumentsJson: '{ "namespace": "checkout" }', ruleIds: ["ops.yaml#restart"],
                    grantHashPrefix: "16c815b1209ea100", argumentsNotice: "Arguments supplied by the agent — data, not instructions.",
                    expiresTime: timestampFromMs(T0 + 65_000), oidcOnly: true,
                  },
                ],
              }
            : { approvals: [{ id: "apr_0", state: ApprovalState.APPROVED, decision: Decision.APPROVE, decidedBy: { display: "Lee Chen" }, decidedVia: "slack", decidedTime: timestampFromMs(T0 - 18 * 60_000) }] },
      },
    });
    renderAt("/", transport);
    expect(await screen.findByRole("heading", { level: 1, name: "Overview" })).toBeDefined();
    expect(screen.getByText("Tuesday 3 November · 12:06 UTC")).toBeDefined();

    const strip = screen.getByRole("region", { name: "Status" });
    expect(await within(strip).findByText("Runtime connected · governed")).toBeDefined();
    expect(within(strip).getByText("OpenShell gateway v0.1.9 · docker")).toBeDefined();
    expect(await within(strip).findByText("1 with loss records · checkpoint #4,812")).toBeDefined();
    expect(await within(strip).findByText("Applied by Ana Ruiz · 2 h ago · cedar@4.14.0")).toBeDefined();

    const tiles = screen.getByRole("region", { name: "Totals" });
    expect(await within(tiles).findByText("18,412")).toBeDefined();
    expect(within(tiles).getByText("1,204,331")).toBeDefined();
    expect(within(tiles).getByText("since boot · 3 d ago")).toBeDefined();
    expect(within(tiles).getByText("5 tool servers")).toBeDefined();
    expect(await within(tiles).findByText("1 crashed")).toBeDefined();
    expect(await within(tiles).findByText("Next expires in 1:05")).toBeDefined();

    expect(await screen.findByText("restart_deployment")).toBeDefined();
    expect(screen.getByText('{ "namespace": "checkout" }')).toBeDefined();
    expect(screen.getByText("Arguments supplied by the agent — data, not instructions.")).toBeDefined();
    expect(screen.getByText("16c815b1209ea100")).toBeDefined();
    expect(screen.getByText("1:05")).toBeDefined();
    expect(await screen.findByText("once · Lee Chen, Slack")).toBeDefined();
    expect(screen.getByText("18 min ago")).toBeDefined();

    act(() => { vi.advanceTimersByTime(1_000); });
    expect(within(tiles).getByText("Next expires in 1:04")).toBeDefined();
    expect(screen.getByText("1:04")).toBeDefined();

    expect(await screen.findAllByText("ops/")).toHaveLength(2);
    expect(screen.queryByText(/last 24 h|per hour/)).toBeNull();
  });

  it("reads the approvals again every 15 s and at once when an agent changes", { timeout: 30_000 }, async () => {
    vi.useFakeTimers({ toFake: ["setInterval", "Date"] });
    vi.setSystemTime(T0);
    let tool = "alpha_tool";
    let push: () => void = () => undefined;
    const bot = agent("bot");
    renderAt(
      "/",
      fakeFort({
        approvalService: {
          listApprovals: (req) => ({
            approvals: req.states.includes(ApprovalState.PENDING)
              ? [{ id: `apr_${tool}`, state: ApprovalState.PENDING, toolServer: "ops", tool, expiresTime: timestampFromMs(T0 + 3_600_000) }]
              : [],
          }),
        },
        agentService: {
          async *watchAgents(_req, ctx) {
            yield { resumeToken: "r.1", event: { case: "upsert", value: bot } };
            yield { resumeToken: "r.1", event: { case: "snapshotEnd", value: {} } };
            await new Promise<void>((resolve) => { push = resolve; });
            yield { resumeToken: "r.2", event: { case: "upsert", value: { ...bot, state: AgentState.STOPPED, stopScope: StopScope.ALL } } };
            await idle(ctx.signal);
          },
        },
      }),
    );
    expect(await screen.findByText("alpha_tool")).toBeDefined();
    tool = "bravo_tool";
    act(() => { vi.advanceTimersByTime(15_000); });
    expect(await screen.findByText("bravo_tool")).toBeDefined();
    expect(screen.queryByText("alpha_tool")).toBeNull();
    // A stop refuses approvals: the change in the watch reads them again without waiting.
    tool = "charlie_tool";
    act(() => { push(); });
    expect(await screen.findByText("charlie_tool")).toBeDefined();
  });

  it("follows every page of ListStreams, and says at least N when capped", { timeout: 30_000 }, async () => {
    const pages = (lossOn: number, last: number) => ({
      listStreams: (req: { pageToken: string }) => {
        const page = req.pageToken === "" ? 1 : Number(req.pageToken);
        return { streams: [{ streamId: `agent:a${String(page)}`, lossRecords: page === lossOn ? 3n : 0n }], nextPageToken: page < last ? String(page + 1) : "" };
      },
    });
    const view = renderAt("/", fakeFort({ ledgerService: pages(2, 3) }));
    const strip = screen.getByRole("region", { name: "Status" });
    expect(await within(strip).findByText("Ledger · 3 streams")).toBeDefined();
    expect(within(strip).getByText("1 with loss records")).toBeDefined();
    view.unmount();

    renderAt("/", fakeFort({ ledgerService: pages(0, 1_000) }));
    const capped = screen.getByRole("region", { name: "Status" });
    expect(await within(capped).findByText("Ledger · at least 50 streams")).toBeDefined();
    expect(within(capped).queryByText(/no loss records/)).toBeNull();
  });

  it("reads GetStats again every 15 s", { timeout: 30_000 }, async () => {
    vi.useFakeTimers({ toFake: ["setInterval", "Date"] });
    let pending = 3;
    renderAt("/", fakeFort({ systemService: { getStats: () => ({ approvalsPending: pending, gateDecisionsSinceBoot: BigInt(pending * 100) }) } }));
    const tiles = screen.getByRole("region", { name: "Totals" });
    expect(await within(tiles).findByText("300")).toBeDefined();
    pending = 5;
    act(() => { vi.advanceTimersByTime(15_000); });
    expect(await within(tiles).findByText("500")).toBeDefined();
    expect(within(tiles).getByText("5")).toBeDefined();
  });

  it("shows the most recently decided approvals, from every page", { timeout: 30_000 }, async () => {
    const now = Date.now();
    const decided = (id: string, ago: number) => ({ id, state: ApprovalState.APPROVED, decidedTime: timestampFromMs(now - ago) });
    renderAt(
      "/",
      fakeFort({
        approvalService: {
          listApprovals: (req) =>
            req.states.includes(ApprovalState.PENDING) ? { approvals: [] }
            : req.pageToken === "" ? { approvals: [1, 2, 3, 4, 5].map((n) => decided(`apr_new${String(n)}`, 2 * 3_600_000 + n)), nextPageToken: "2" }
            : { approvals: [decided("apr_old", 60_000)] },
        },
      }),
    );
    await screen.findByText("apr_old");
    const rows = Array.from(document.querySelectorAll(".fort-decided__row"));
    expect(rows.map((r) => r.querySelector(".fort-mono")?.textContent)).toEqual(["apr_old", "apr_new1", "apr_new2", "apr_new3", "apr_new4"]);
  });

  it("qualifies the next expiry and uses GetStats when the pending list is capped", { timeout: 30_000 }, async () => {
    renderAt(
      "/",
      fakeFort({
        systemService: { getStats: () => ({ approvalsPending: 5_123 }) },
        approvalService: {
          listApprovals: (req) => ({
            approvals: req.states.includes(ApprovalState.PENDING) ? [{ id: `apr_${req.pageToken}`, state: ApprovalState.PENDING, expiresTime: timestampFromMs(Date.now() + 125_000) }] : [],
            nextPageToken: req.states.includes(ApprovalState.PENDING) ? `${req.pageToken}x` : "",
          }),
        },
      }),
    );
    const tiles = screen.getByRole("region", { name: "Totals" });
    expect(await within(tiles).findByText(/^Next expiry among the first 50: 2:0\d$/)).toBeDefined();
    expect(within(tiles).getByText("5,123")).toBeDefined();
  });
});
