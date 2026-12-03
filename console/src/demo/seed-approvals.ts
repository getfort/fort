// Approval data the demo needs beyond seed.ts (card M22e; coordinator decision on PR #177): the
// arguments as fortd renders them, the decided rows' missing fields, more history, and the
// scripted request that arrives while the page is open. Names are made up.
import { create, type MessageInitShape } from "@bufbuild/protobuf";
import { timestampFromMs, timestampMs } from "@bufbuild/protobuf/wkt";

import {
  type Approval,
  ApprovalSchema,
  ApprovalState,
  Decision,
  GrantScope,
} from "../gen/fort/v1/approval_service_pb.js";
import { PrincipalKind } from "../gen/fort/v1/common_pb.js";

const MIN = 60_000;
const HOUR = 60 * MIN;
const NOTICE = "Arguments supplied by the agent — data, not instructions.";

/** fortd's rendering: pretty JSON, two spaces (design/03 §3.12). */
function pretty(json: string): string {
  try {
    return JSON.stringify(JSON.parse(json), null, 2);
  } catch {
    return json;
  }
}

const hash = (prefix: string) => `${prefix}${"5d1e0f7a9c3b2846".repeat(3)}`;

/** Fields a seed's decided row doesn't carry. */
export interface Extra { server: string; tool: string; agentId: string; generation: number; prefix: string; rule: string; args: string }

/** Fields the SRE seed's decided rows don't carry. */
const DECIDED_EXTRAS: Readonly<Record<string, Extra>> = {
  apr_01JCK1K1: { server: "ops", tool: "rollout_status", agentId: "agt_platform-ops_sre-agent", generation: 14, prefix: "e41d07b2a9c3f518", rule: "platform-ops/agents/sre.yaml#read-prod", args: '{ "namespace": "checkout", "deployment": "checkout-api" }' },
  apr_01JCK0J9: { server: "k8s", tool: "delete_namespace", agentId: "agt_platform-ops_k8s-janitor", generation: 3, prefix: "9b3f6a20d8e1c47a", rule: "platform-ops/agents/janitor.yaml#namespace-delete", args: '{ "namespace": "staging-eu-old" }' },
};

/** One approval row, before `row` fills the rest. */
export interface Row {
  id: string;
  project: string;
  agent: string;
  generation: number;
  server: string;
  tool: string;
  args: string;
  rule: string;
  prefix: string;
}

/** An approval from `r`, with `init` on top. */
export function row(r: Row, now: number, init: MessageInitShape<typeof ApprovalSchema>): Approval {
  return create(ApprovalSchema, {
    id: r.id,
    agentId: `agt_${r.project}_${r.agent}`,
    agentName: r.agent,
    projectId: `prj_${r.project}`,
    generation: BigInt(r.generation),
    toolServer: r.server,
    tool: r.tool,
    argumentsJson: pretty(r.args),
    grantHash: hash(r.prefix),
    grantHashPrefix: r.prefix,
    ruleIds: [r.rule],
    reasonCode: `arc_ask_${r.rule.split("#")[1]?.replaceAll("-", "_") ?? "rule"}`,
    requiredApprovals: 1,
    argumentsNotice: NOTICE,
    requestedTime: timestampFromMs(now - 3 * HOUR),
    expiresTime: timestampFromMs(now - 3 * HOUR + 15 * MIN),
    ...init,
  });
}

/** A user principal named `name`. */
export const person = (name: string) => ({ id: `usr_${name.split(" ")[0]?.toLowerCase() ?? "x"}`, kind: PrincipalKind.USER, display: name });

/** Two more decided requests, only on the Approvals page's demo: approved for a run, and expired.
 *  Refusals come from a demo stop (M22d), which refuses the shared seed approvals in place. */
function moreHistory(now: number): Approval[] {
  const runAt = now - 2 * HOUR;
  return [
    row(
      { id: "apr_01JCJZH4", project: "platform-ops", agent: "sre-agent", generation: 14, server: "ops", tool: "drain_node", args: '{ "node": "pool-b-7f3k", "grace_seconds": 120 }', rule: "platform-ops/agents/sre.yaml#node-drain", prefix: "c2a81f09e7d3b650" },
      now,
      {
        state: ApprovalState.APPROVED,
        decision: Decision.APPROVE,
        grantScope: GrantScope.RUN,
        decidedVia: "oidc",
        decidedBy: person("Dana Ito"),
        decidedTime: timestampFromMs(runAt),
        widenAllowed: true,
        decisions: [{ principal: person("Dana Ito"), via: "oidc", decision: Decision.APPROVE, scope: GrantScope.RUN, comment: "node pool rotation, change CHG-2291", time: timestampFromMs(runAt) }],
      },
    ),
    row(
      { id: "apr_01JCJY2C", project: "billing", agent: "invoice-recon", generation: 7, server: "billing-db", tool: "query", args: "{ \"sql\": \"DELETE FROM invoice_drafts WHERE created_at < '2026-10-01'\" }", rule: "billing/rulesets/db.yaml#writes-ask", prefix: "71f0d3c8a2be9465" },
      now,
      { state: ApprovalState.EXPIRED },
    ),
  ];
}

/** A seed approval as fortd would send it, built fresh from the live seed object on every read,
 *  so a change other demo handlers make to that object (a stop refusing it) shows at once. Only
 *  display fields are added; state comes from the object. The seed object itself is not changed. */
export function displayOf(a: Approval, extras: Readonly<Record<string, Extra>> = DECIDED_EXTRAS): Approval {
  const extra = extras[a.id];
  const view = create(ApprovalSchema, { ...a, argumentsJson: pretty(a.argumentsJson) });
  if (extra === undefined) return view;
  return create(ApprovalSchema, {
    ...view,
    agentId: extra.agentId,
    generation: BigInt(extra.generation),
    toolServer: extra.server,
    tool: extra.tool,
    argumentsJson: pretty(extra.args),
    grantHash: hash(extra.prefix),
    grantHashPrefix: extra.prefix,
    ruleIds: [extra.rule],
    reasonCode: `arc_ask_${extra.rule.split("#")[1]?.replaceAll("-", "_") ?? "rule"}`,
    requestedTime: timestampFromMs((a.decidedTime ? timestampMs(a.decidedTime) : Date.now()) - 3 * MIN),
  });
}

/** The request that arrives while the demo runs, and the teammate who decides it in Slack. */
const ARRIVAL = {
  afterMs: 40_000,
  decidedAfterMs: 100_000,
  decider: person("Lina Park"),
  comment: "load test window, approved in #ops-oncall",
  approval: (now: number): Approval =>
    row(
      { id: "apr_01JCKAT6", project: "platform-ops", agent: "sre-agent", generation: 14, server: "ops", tool: "scale_deployment", args: '{ "namespace": "checkout", "deployment": "checkout-api", "replicas": 12 }', rule: "platform-ops/agents/sre.yaml#scale-prod", prefix: "3d7c1e95b0a4f826" },
      now,
      { state: ApprovalState.PENDING, requestedTime: timestampFromMs(now), expiresTime: timestampFromMs(now + 15 * MIN) },
    ),
};

/** The request that arrives while the demo runs, and who decides it. */
export type Arrival = typeof ARRIVAL;

/** One story's approval data beyond the seed: decided rows' extras, more history, the arrival,
 *  and its sign-in page. */
export interface ApprovalTables {
  readonly extras: Readonly<Record<string, Extra>>;
  readonly history: (now: number) => Approval[];
  readonly arrival: Arrival;
  readonly signIn: string;
}

/** The SRE story's approval data (the default demo). */
export const SRE_APPROVALS: ApprovalTables = {
  extras: DECIDED_EXTRAS,
  history: moreHistory,
  arrival: ARRIVAL,
  signIn: "https://sso.acme.example/activate",
};
