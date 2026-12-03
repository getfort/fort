// The demo data of `cargo xtask console dev`: the reference screens' data (docs/design/mocks/
// console/), as generated message types. The page cards M22d–M22f reuse it for their screens.
// Times are relative to `now`, so countdowns stay live.
import { create } from "@bufbuild/protobuf";
import { timestampFromMs } from "@bufbuild/protobuf/wkt";

import { type Agent, AgentSchema, AgentState, StopScope } from "../gen/fort/v1/agent_service_pb.js";
import {
  type Approval,
  ApprovalSchema,
  ApprovalState,
  Decision,
  GrantScope,
} from "../gen/fort/v1/approval_service_pb.js";
import { PrincipalKind } from "../gen/fort/v1/common_pb.js";
import { type WhoAmIResponse, WhoAmIResponseSchema } from "../gen/fort/v1/identity_service_pb.js";
import { type StreamSummary, StreamSummarySchema } from "../gen/fort/v1/ledger_service_pb.js";
import { type GetActiveBundleResponse, GetActiveBundleResponseSchema } from "../gen/fort/v1/policy_service_pb.js";
import { type Project, ProjectSchema, ProjectState } from "../gen/fort/v1/project_service_pb.js";
import {
  type GetRuntimeInfoResponse,
  GetRuntimeInfoResponseSchema,
  type GetStatsResponse,
  GetStatsResponseSchema,
  type HealthResponse,
  HealthResponseSchema,
  ServingStatus,
} from "../gen/fort/v1/system_service_pb.js";
import { parseSessionGeneration, type Session } from "../api/session.js";

/** Written onto the page by the demo; the `dist` scan fails on it (xtask DEMO_MARKER). */
export const DEMO_MARKER = "__FORT_DEMO_SEED__";

/** Everything the demo serves. */
export interface DemoSeed {
  /** The story: the SRE team when absent, Sorami Pay's payments when `"payments"` (FU #186). */
  readonly scenario?: "payments";
  readonly session: Session;
  readonly whoAmI: WhoAmIResponse;
  readonly health: HealthResponse;
  readonly runtime: GetRuntimeInfoResponse;
  readonly stats: GetStatsResponse;
  readonly agents: readonly Agent[];
  readonly approvals: readonly Approval[];
  readonly projects: readonly Project[];
  readonly bundle: GetActiveBundleResponse;
  readonly streams: readonly StreamSummary[];
  /** DEMO_MARKER, on a field no page shows (coordinator on PR #182). */
  readonly marker: string;
}

const MIN = 60_000;
const HOUR = 60 * MIN;
const BUNDLE = "3f9a1c7e5d20b84e61f0c2a9d7e3b5f1a8c4e6d2b9f7a1c3e5d7b9f2a4c6e8d0";
const NOTICE = "Arguments supplied by the agent — data, not instructions.";

const PROJECTS = ["billing", "data", "platform-ops", "support"] as const;

interface AgentRow {
  project: (typeof PROJECTS)[number];
  name: string;
  state: AgentState;
  generation: number;
  providers: string[];
  tools: string[];
  upFor?: number;
  stop?: { by: string; ago: number; reason: string };
  restarts?: number;
  exit?: number;
  retryIn?: number;
}

const AGENTS: AgentRow[] = [
  { project: "platform-ops", name: "sre-agent", state: AgentState.RUNNING, generation: 14, providers: ["anthropic"], tools: ["ops", "k8s"], upFor: 76 * HOUR },
  { project: "platform-ops", name: "k8s-janitor", state: AgentState.RUNNING, generation: 3, providers: ["openai"], tools: ["k8s"], upFor: 20 * HOUR },
  { project: "billing", name: "invoice-recon", state: AgentState.RUNNING, generation: 7, providers: ["bedrock"], tools: ["billing-db"], upFor: 9 * HOUR },
  { project: "billing", name: "refund-assistant", state: AgentState.STOPPED, generation: 9, providers: ["anthropic"], tools: ["billing-db"], stop: { by: "Omar Khalil", ago: 41 * MIN, reason: "investigating refund loop" } },
  { project: "data", name: "etl-watcher", state: AgentState.CRASHED, generation: 5, providers: ["anthropic"], tools: [], restarts: 3, exit: 137, retryIn: 48_000 },
  { project: "data", name: "report-writer", state: AgentState.RUNNING, generation: 2, providers: ["vertex"], tools: [], upFor: 5 * HOUR },
  { project: "support", name: "ticket-triage", state: AgentState.UPDATING, generation: 23, providers: ["anthropic"], tools: ["zendesk"], upFor: 2 * MIN },
];

function agentId(row: Pick<AgentRow, "project" | "name">): string {
  return `agt_${row.project}_${row.name}`;
}

function agents(now: number): Agent[] {
  return AGENTS.map((row) =>
    create(AgentSchema, {
      id: agentId(row),
      projectId: `prj_${row.project}`,
      projectName: row.project,
      name: row.name,
      imageDigest: "sha256:9c1e4f0d2b7a5e3c8f6a1d9b4e2c7a5f3d1b8e6c4a2f9d7b5e3c1a8f6d4b2a4f2",
      generation: BigInt(row.generation),
      state: row.state,
      stateReason: row.stop ? "stopped_by_operator" : row.exit !== undefined ? "crash_loop" : "",
      stopScope: row.stop ? StopScope.AGENT : StopScope.UNSPECIFIED,
      sandboxId: row.state === AgentState.CRASHED ? "" : `sbx_${row.name}`,
      sandboxName: `fort-${row.project}-${row.name}-g${String(row.generation)}`,
      policyVersion: 31,
      bundleHash: BUNDLE,
      restartCount: row.restarts ?? 0,
      ...(row.exit !== undefined ? { lastExitCode: row.exit } : {}),
      providers: row.providers,
      toolServers: row.tools,
      binaries: ["/usr/bin/python3"],
      createdTime: timestampFromMs(now - (row.upFor ?? HOUR) - HOUR),
      stateTime: timestampFromMs(now - (row.stop?.ago ?? row.upFor ?? MIN)),
      ...(row.retryIn !== undefined ? { nextAttemptTime: timestampFromMs(now + row.retryIn) } : {}),
    }),
  );
}

interface ApprovalRow {
  id: string;
  project: string;
  agent: string;
  generation: number;
  server: string;
  tool: string;
  args: string;
  rule: string;
  grantHash: string;
  expiresIn: number;
  oidcOnly: boolean;
}

const PENDING: ApprovalRow[] = [
  { id: "apr_01JCK7Q3", project: "platform-ops", agent: "sre-agent", generation: 14, server: "ops", tool: "restart_deployment", args: '{ "namespace": "checkout", "deployment": "checkout-api" }', rule: "platform-ops/agents/sre.yaml#restart-prod", grantHash: "16c815b1209ea100", expiresIn: 13 * MIN + 42_000, oidcOnly: true },
  { id: "apr_01JCK8R2", project: "platform-ops", agent: "k8s-janitor", generation: 3, server: "k8s", tool: "scale_deployment", args: '{ "namespace": "batch", "deployment": "nightly-etl", "replicas": 0 }', rule: "platform-ops/agents/janitor.yaml#scale-to-zero", grantHash: "a07be2c9d41f8e33", expiresIn: 22 * MIN + 10_000, oidcOnly: false },
  { id: "apr_01JCK9S5", project: "billing", agent: "invoice-recon", generation: 7, server: "billing-db", tool: "query", args: "{ \"sql\": \"UPDATE invoices SET status = 'void' WHERE id = 88213\" }", rule: "billing/rulesets/db.yaml#writes-ask", grantHash: "5e2290d7c13ab8f4", expiresIn: 4 * MIN + 5_000, oidcOnly: true },
];

function approvals(now: number): Approval[] {
  const pending = PENDING.map((row) =>
    create(ApprovalSchema, {
      id: row.id,
      agentId: agentId({ project: row.project as AgentRow["project"], name: row.agent }),
      agentName: row.agent,
      projectId: `prj_${row.project}`,
      generation: BigInt(row.generation),
      state: ApprovalState.PENDING,
      toolServer: row.server,
      tool: row.tool,
      argumentsJson: row.args,
      grantHash: row.grantHash.padEnd(64, "0"),
      grantHashPrefix: row.grantHash,
      ruleIds: [row.rule],
      reasonCode: `arc_ask_${row.rule.split("#")[1] ?? "rule"}`,
      requestedTime: timestampFromMs(now - 2 * MIN),
      expiresTime: timestampFromMs(now + row.expiresIn),
      widenAllowed: !row.oidcOnly,
      oidcOnly: row.oidcOnly,
      requiredApprovals: 1,
      argumentsNotice: NOTICE,
    }),
  );
  const decided = (id: string, agent: string, by: string, via: string, decision: Decision, ago: number, comment: string) =>
    create(ApprovalSchema, {
      id,
      agentName: agent,
      projectId: "prj_platform-ops",
      state: decision === Decision.APPROVE ? ApprovalState.APPROVED : ApprovalState.DENIED,
      decision,
      grantScope: GrantScope.ONCE,
      decidedVia: via,
      decidedBy: { id: `usr_${by}`, kind: PrincipalKind.USER, display: by },
      decidedTime: timestampFromMs(now - ago),
      decisions: [{ principal: { display: by }, via, decision, scope: GrantScope.ONCE, comment, time: timestampFromMs(now - ago) }],
      argumentsNotice: NOTICE,
    });
  return [
    ...pending,
    decided("apr_01JCK1K1", "sre-agent", "Lina Park", "slack", Decision.APPROVE, 18 * MIN, ""),
    decided("apr_01JCK0J9", "k8s-janitor", "Omar Khalil", "oidc", Decision.DENY, HOUR, "wrong cluster"),
  ];
}

/** The demo data at `now`. */
export function demoSeed(now: Date): DemoSeed {
  const t = now.getTime();
  const all = agents(t);
  const count = (state: AgentState) => all.filter((a) => a.state === state).length;
  return {
    session: {
      sessionGeneration: demoGeneration(),
      principalDisplay: "Sara Haddad",
      expiresAtMs: t + 12 * HOUR,
      idleExpiresAtMs: t + 30 * MIN,
      csrfToken: "demo",
      environmentName: "prod-eu-1",
    },
    whoAmI: create(WhoAmIResponseSchema, {
      principal: { id: "usr_sara", kind: PrincipalKind.USER, display: "Sara Haddad", oidcSubject: "sara@acme.io", oidcIssuer: "acme" },
      bindings: [
        { id: "rb_1", role: "approver", scope: "project:platform-ops" },
        { id: "rb_2", role: "operator", scope: "project:platform-ops" },
        { id: "rb_3", role: "operator", scope: "project:billing" },
      ],
      effectivePermissions: [
        { permission: "approvals:decide", scope: "project:prj_platform-ops" },
        { permission: "agents:stop", scope: "project:prj_platform-ops" },
        { permission: "agents:stop", scope: "project:prj_billing" },
        { permission: "policy:read", scope: "project:prj_platform-ops" },
        { permission: "policy:apply", scope: "project:prj_platform-ops" },
        { permission: "policy:read", scope: "project:prj_billing" },
        { permission: "policy:apply", scope: "project:prj_billing" },
        { permission: "tools:manage", scope: "project:prj_platform-ops" },
        { permission: "providers:manage", scope: "project:prj_platform-ops" },
      ],
    }),
    // The marker sits in the seed itself, so any build that pulls in the demo data carries it
    // and fails the dist scan (CON-005). It is never shown: `marker` is read by no page.
    marker: DEMO_MARKER,
    health: create(HealthResponseSchema, { status: ServingStatus.SERVING, version: "0.1.0", bootId: "01JCK3V9XW7B2E5RTQ8H4MNZ6D" }),
    runtime: create(GetRuntimeInfoResponseSchema, {
      connected: true,
      governed: true,
      runtime: "openshell",
      gatewayVersion: "0.1.9",
      computeDriver: "docker",
      lastContactTime: timestampFromMs(t - 3_000),
    }),
    stats: create(GetStatsResponseSchema, {
      agentsByState: [
        { state: "running", count: count(AgentState.RUNNING) },
        { state: "updating", count: count(AgentState.UPDATING) },
        { state: "stopped", count: count(AgentState.STOPPED) },
        { state: "crashed", count: count(AgentState.CRASHED) },
      ],
      projects: PROJECTS.length,
      toolServers: 5,
      approvalsPending: PENDING.length,
      ledgerEntries: 1_204_331n,
      ledgerStreams: 12,
      gateDecisionsSinceBoot: 18_412n,
      bootTime: timestampFromMs(t - 74 * HOUR),
    }),
    agents: all,
    approvals: approvals(t),
    projects: PROJECTS.map((name) =>
      create(ProjectSchema, {
        id: `prj_${name}`,
        name,
        workspace: `fort-${name}`,
        state: ProjectState.READY,
        agentCount: AGENTS.filter((a) => a.project === name).length,
        toolServerCount: name === "platform-ops" ? 2 : 1,
      }),
    ),
    bundle: create(GetActiveBundleResponseSchema, {
      bundleHash: BUNDLE,
      schemaVersion: 1,
      engineId: "cedar@4.14.0",
      appliedBy: { id: "usr_dev", kind: PrincipalKind.USER, display: "Dev Patel" },
      appliedTime: timestampFromMs(t - 2 * HOUR),
      applyId: "apl_01JCK00001",
      projectCount: PROJECTS.length,
      agentCount: all.length,
      toolServerCount: 5,
    }),
    streams: [
      "system",
      ...all.map((a) => `agent:${a.id}`),
      ...PROJECTS.map((p) => `tools:prj_${p}`),
    ].map((streamId, i) =>
      create(StreamSummarySchema, {
        streamId,
        firstSeq: 1n,
        lastSeq: BigInt(100_000 + i * 791),
        headHash: `${(i + 10).toString(16)}e4c2a91f0b7d3e58`,
        lastTs: new Date(t - i * 7_000).toISOString(),
        lastCheckpointSeq: 4_812n,
      }),
    ),
  };
}

function demoGeneration() {
  const generation = parseSessionGeneration("11".repeat(32));
  if (generation === undefined) throw new Error("Invalid demo session generation");
  return generation;
}
