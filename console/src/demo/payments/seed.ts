// The payments story of the demo (FU #186): Sorami Pay, a fictional Tokyo payments company, from
// the owner's approved fintech mockups (artifacts/ui-mocks/A-field-station-fintech/). Served with
// `?demo=payments` or a build with `VITE_DEMO_SCENARIO=payments`; the SRE story stays the default.
// Times are relative to `now`, so countdowns stay live. Every name and number is made up.
import { create } from "@bufbuild/protobuf";
import { timestampFromMs } from "@bufbuild/protobuf/wkt";

import { parseSessionGeneration } from "../../api/session.js";

import { type Agent, AgentSchema, AgentState, StopScope } from "../../gen/fort/v1/agent_service_pb.js";
import {
  type Approval,
  ApprovalSchema,
  ApprovalState,
  Decision,
  GrantScope,
} from "../../gen/fort/v1/approval_service_pb.js";
import { PrincipalKind } from "../../gen/fort/v1/common_pb.js";
import { WhoAmIResponseSchema } from "../../gen/fort/v1/identity_service_pb.js";
import { StreamSummarySchema } from "../../gen/fort/v1/ledger_service_pb.js";
import { GetActiveBundleResponseSchema } from "../../gen/fort/v1/policy_service_pb.js";
import { ProjectSchema, ProjectState } from "../../gen/fort/v1/project_service_pb.js";
import {
  GetRuntimeInfoResponseSchema,
  GetStatsResponseSchema,
  HealthResponseSchema,
  ServingStatus,
} from "../../gen/fort/v1/system_service_pb.js";
import { DEMO_MARKER, type DemoSeed } from "../seed.js";

const MIN = 60_000;
const HOUR = 60 * MIN;
const BUNDLE = "8c41d9e2b07a5f63c1d8e4a29b7f0c35e6a1d4b8f2c9e7a3d5b1f6c8e0a2d4b7";
const NOTICE = "Arguments supplied by the agent — data, not instructions.";

const PROJECTS = ["payments-ops", "risk", "support", "treasury"] as const;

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
  { project: "treasury", name: "payout-agent", state: AgentState.RUNNING, generation: 6, providers: ["anthropic"], tools: ["payouts", "ledger-db"], upFor: 55 * HOUR },
  { project: "treasury", name: "fx-report", state: AgentState.CRASHED, generation: 3, providers: ["anthropic"], tools: ["ledger-db"], restarts: 3, exit: 137, retryIn: 48_000 },
  { project: "payments-ops", name: "refunds", state: AgentState.RUNNING, generation: 11, providers: ["openai"], tools: ["payments"], upFor: 20 * HOUR },
  { project: "payments-ops", name: "disputes", state: AgentState.STOPPED, generation: 4, providers: ["anthropic"], tools: ["payments"], stop: { by: "Ren Ito", ago: 41 * MIN, reason: "replying twice to the same dispute" } },
  { project: "risk", name: "fraud-triage", state: AgentState.RUNNING, generation: 9, providers: ["bedrock"], tools: ["merchants"], upFor: 31 * HOUR },
  { project: "risk", name: "merchant-kyc", state: AgentState.RUNNING, generation: 5, providers: ["anthropic"], tools: ["merchants"], upFor: 9 * HOUR },
  { project: "support", name: "ticket-triage", state: AgentState.UPDATING, generation: 23, providers: ["anthropic"], tools: ["tickets"], upFor: 2 * MIN },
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
      imageDigest: "sha256:4b7de19c0a3f5e82d6c1b9e47a2f0d3c8e5b1a6f9d2c4e7b0a3f6d8c1e5b9e19c",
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
  { id: "apr_01JCK7Q3", project: "treasury", agent: "payout-agent", generation: 6, server: "payouts", tool: "create_bank_transfer", args: '{ "beneficiary_id": "ben_01JC2W8XK4", "beneficiary_name": "Kaito Trading G.K.", "amount": 12500000, "currency": "JPY", "reference": "INV-2026-10-4471" }', rule: "treasury/agents/payout-agent.yaml#large-transfer", grantHash: "3d8a41f0c27b9e65", expiresIn: 23 * MIN + 42_000, oidcOnly: true },
  { id: "apr_01JCK8R2", project: "payments-ops", agent: "refunds", generation: 11, server: "payments", tool: "issue_refund", args: '{ "payment_id": "pay_01JCJ9R4TM", "amount": 480000, "currency": "JPY", "reason": "duplicate_charge" }', rule: "payments-ops/agents/refunds.yaml#over-limit", grantHash: "9b13e7a2d5c048f1", expiresIn: 7 * MIN + 22_000, oidcOnly: false },
  { id: "apr_01JCK9S5", project: "risk", agent: "merchant-kyc", generation: 5, server: "merchants", tool: "freeze_merchant", args: '{ "merchant_id": "mer_01HZ8KQ2PV", "reason": "kyc_document_mismatch", "hold_payouts": true }', rule: "risk/agents/merchant-kyc.yaml#freeze-ask", grantHash: "c61f04b8e2a7d935", expiresIn: 4 * MIN + 5_000, oidcOnly: true },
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
      reasonCode: `arc_ask_${row.rule.split("#")[1]?.replaceAll("-", "_") ?? "rule"}`,
      requestedTime: timestampFromMs(now - 2 * MIN),
      expiresTime: timestampFromMs(now + row.expiresIn),
      widenAllowed: !row.oidcOnly,
      oidcOnly: row.oidcOnly,
      requiredApprovals: row.id === "apr_01JCK7Q3" ? 2 : 1,
      approvalsCounted: row.id === "apr_01JCK7Q3" ? 1 : 0,
      decisions: row.id === "apr_01JCK7Q3" ? [{ principal: { id: "usr_haruto", kind: PrincipalKind.USER, display: "Haruto Sato" }, via: "oidc", decision: Decision.APPROVE, scope: GrantScope.ONCE, comment: "treasury sign-off, matches INV-2026-10-4471", time: timestampFromMs(now - 90_000) }] : [],
      argumentsNotice: NOTICE,
    }),
  );
  const decided = (id: string, agent: string, by: string, via: string, decision: Decision, ago: number, comment: string) =>
    create(ApprovalSchema, {
      id,
      agentName: agent,
      projectId: decision === Decision.APPROVE ? "prj_treasury" : "prj_payments-ops",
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
    decided("apr_01JCK1K1", "payout-agent", "Haruto Sato", "oidc", Decision.APPROVE, 32 * MIN, "214 merchants, matches the settlement file"),
    decided("apr_01JCK0J9", "refunds", "Ren Ito", "slack", Decision.DENY, HOUR, "duplicate"),
  ];
}

/** The demo data at `now`. */
/** The payments story's seed at `now`. */
export function paymentsSeed(now: Date): DemoSeed {
  const t = now.getTime();
  const all = agents(t);
  const count = (state: AgentState) => all.filter((a) => a.state === state).length;
  return {
    scenario: "payments",
    marker: DEMO_MARKER,
    session: {
      sessionGeneration: demoGeneration(),
      principalDisplay: "Aiko Mori",
      expiresAtMs: t + 12 * HOUR,
      idleExpiresAtMs: t + 30 * MIN,
      csrfToken: "demo",
      environmentName: "prod-tokyo-1",
    },
    whoAmI: create(WhoAmIResponseSchema, {
      principal: { id: "usr_aiko", kind: PrincipalKind.USER, display: "Aiko Mori", oidcSubject: "aiko@sorami-pay.example", oidcIssuer: "sorami" },
      bindings: [
        { id: "rb_1", role: "approver", scope: "project:treasury" },
        { id: "rb_2", role: "operator", scope: "project:payments-ops" },
        { id: "rb_3", role: "operator", scope: "project:risk" },
      ],
      effectivePermissions: [
        { permission: "approvals:decide", scope: "project:prj_treasury" },
        { permission: "approvals:decide", scope: "project:prj_payments-ops" },
        { permission: "approvals:decide", scope: "project:prj_risk" },
        { permission: "agents:stop", scope: "project:prj_treasury" },
        { permission: "agents:stop", scope: "project:prj_payments-ops" },
        { permission: "agents:stop", scope: "project:prj_risk" },
        { permission: "policy:read", scope: "project:prj_treasury" },
        { permission: "policy:apply", scope: "project:prj_treasury" },
        { permission: "policy:read", scope: "project:prj_payments-ops" },
        { permission: "policy:apply", scope: "project:prj_payments-ops" },
        { permission: "policy:read", scope: "project:prj_risk" },
        { permission: "policy:apply", scope: "project:prj_risk" },
      ],
    }),
    // The marker sits in the seed itself, so any build that pulls in the demo data carries it
    // and fails the dist scan (CON-005).
    health: create(HealthResponseSchema, { status: ServingStatus.SERVING, version: "0.1.0", bootId: DEMO_MARKER }),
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
      ledgerEntries: 2_418_906n,
      ledgerStreams: 12,
      gateDecisionsSinceBoot: 29_730n,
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
        toolServerCount: name === "treasury" ? 2 : 1,
      }),
    ),
    bundle: create(GetActiveBundleResponseSchema, {
      bundleHash: BUNDLE,
      schemaVersion: 1,
      engineId: "cedar@4.14.0",
      appliedBy: { id: "usr_yuki", kind: PrincipalKind.USER, display: "Yuki Nakamura" },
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
  const generation = parseSessionGeneration("22".repeat(32));
  if (generation === undefined) throw new Error("Invalid demo session generation");
  return generation;
}
