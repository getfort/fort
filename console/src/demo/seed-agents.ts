// M22d's demo data (Q1, Q3): an agent card per seed agent, recent ledger entries per agent, and
// an admin demo user for release. Every name, tool, host and reason is made up.
import { create, type MessageInitShape } from "@bufbuild/protobuf";

import type { Agent } from "../gen/fort/v1/agent_service_pb.js";
import { PrincipalKind } from "../gen/fort/v1/common_pb.js";
import { type WhoAmIResponse, WhoAmIResponseSchema } from "../gen/fort/v1/identity_service_pb.js";
import { type LedgerEntry, LedgerEntrySchema } from "../gen/fort/v1/ledger_service_pb.js";
import {
  type AgentCard,
  AgentCardSchema,
  CardOutcome,
  CardToolSchema,
  ToolSummary,
} from "../gen/fort/v1/policy_service_pb.js";

type Outcome = "allow" | "ask" | "deny";
/** `[tool, outcome, options]`: one card line. */
type ToolSpec = [string, Outcome, { when?: [string, string]; summary?: string; reason?: string; expiryMin?: number }?];
interface EgressSpec { name: string; host: string; ports?: number[]; access?: string; rules?: string[]; binaries?: string[] }
export interface CardSpec { description: string; servers: Record<string, ToolSpec[]>; egress?: EgressSpec[]; tcp?: EgressSpec[] }

const CARDS: Record<string, CardSpec> = {
  "sre-agent": {
    description: "Keeps production healthy: reads logs and metrics, restarts what is stuck.",
    servers: {
      ops: [
        ["get_logs", "allow"],
        ["query_metrics", "allow"],
        ["restart_deployment", "ask", { summary: "Restart a deployment", when: ["namespace", "is a production namespace"], expiryMin: 15 }],
        ["rollback_release", "ask", { summary: "Roll back a release", expiryMin: 15 }],
        ["delete_pod", "deny", { reason: "destructive" }],
      ],
      k8s: [
        ["list_pods", "allow"],
        ["scale_deployment", "deny", { when: ["replicas", "is 0 in production"] }],
        ["exec_pod", "deny", { reason: "no_shell_access" }],
      ],
    },
  },
  "k8s-janitor": {
    description: "Cleans up finished jobs and idle workloads in the batch cluster.",
    servers: {
      k8s: [
        ["list_pods", "allow"],
        ["delete_completed_jobs", "allow"],
        ["scale_deployment", "ask", { summary: "Scale a deployment to zero", expiryMin: 30 }],
        ["exec_pod", "deny", { reason: "no_shell_access" }],
      ],
    },
  },
  "invoice-recon": {
    description: "Matches invoices against payments and flags mismatches.",
    servers: {
      "billing-db": [
        ["query", "allow", { when: ["sql", "is a read-only statement"] }],
        ["query", "ask", { summary: "Write to the billing database", when: ["sql", "changes a row"], expiryMin: 10 }],
        ["drop_table", "deny", { reason: "destructive" }],
      ],
    },
    egress: [{ name: "payments", host: "payments.example.net", ports: [443], access: "read-only" }],
  },
  "refund-assistant": {
    description: "Drafts and issues customer refunds within policy limits.",
    servers: {
      "billing-db": [
        ["query", "allow", { when: ["sql", "is a read-only statement"] }],
        ["issue_refund", "ask", { summary: "Issue a refund", expiryMin: 15 }],
        ["delete_customer", "deny", { reason: "destructive" }],
      ],
    },
  },
  "etl-watcher": {
    description: "Watches the nightly loads and opens an incident when one stalls.",
    servers: {},
    egress: [{ name: "status", host: "status.data.internal", ports: [443], access: "rules", rules: ["GET /api/v2/status", "POST /api/v2/incidents"] }],
    tcp: [{ name: "warehouse", host: "warehouse.data.internal", ports: [5432], binaries: ["/usr/bin/python3"] }],
  },
  "report-writer": {
    description: "Writes the weekly data quality report.",
    servers: {},
    egress: [{ name: "docs", host: "docs.corp.internal", ports: [443], access: "read-write" }],
  },
  "ticket-triage": {
    description: "Tags incoming support tickets and drafts first replies.",
    servers: {
      zendesk: [
        ["list_tickets", "allow"],
        ["add_tag", "allow"],
        ["reply_to_customer", "ask", { summary: "Reply to a customer", expiryMin: 20 }],
        ["delete_ticket", "deny", { reason: "destructive" }],
      ],
    },
  },
};

const OUTCOME: Record<Outcome, CardOutcome> = { allow: CardOutcome.ALLOW, ask: CardOutcome.ASK, deny: CardOutcome.DENY };

function tools(specs: readonly ToolSpec[]): MessageInitShape<typeof CardToolSchema>[] {
  const byTool = new Map<string, ToolSpec[]>();
  for (const s of specs) byTool.set(s[0], [...(byTool.get(s[0]) ?? []), s]);
  return [...byTool].map(([tool, lines]) => {
    const conditional = lines.length > 1 || lines.some(([, , o]) => o?.when !== undefined);
    const only = lines[0]?.[1] ?? "deny";
    return {
      tool,
      destructive: lines.some(([, o]) => o === "deny"),
      summary: conditional ? ToolSummary.CONDITIONAL : only === "allow" ? ToolSummary.ALWAYS_ALLOWED : only === "ask" ? ToolSummary.ALWAYS_NEEDS_APPROVAL : ToolSummary.ALWAYS_DENIED,
      otherwise: conditional ? CardOutcome.DENY : CardOutcome.UNSPECIFIED,
      lines: lines.map(([, outcome, o], i) => ({
        outcome: OUTCOME[outcome],
        ruleId: `${tool}.${outcome}-${String(i + 1)}`,
        reason: o?.reason ?? "",
        conditions: o?.when ? [{ path: o.when[0], phrase: o.when[1] }] : [],
        ...(outcome === "ask"
          ? { ask: { expiry: { seconds: BigInt((o?.expiryMin ?? 15) * 60) }, runGrantAllowed: false, stepUp: "OIDC", summary: o?.summary ?? "" } }
          : {}),
      })),
    };
  });
}

const egress = (e: EgressSpec) => ({ name: e.name, host: e.host, ports: e.ports ?? [], access: e.access ?? "", rules: e.rules ?? [], binaries: e.binaries ?? [] });

/** The agent card of each seed agent, by agent id, from `tables` (the SRE story by default). */
export function agentCards(agents: readonly Agent[], tables: AgentTables = SRE_TABLES): Map<string, AgentCard> {
  const out = new Map<string, AgentCard>();
  for (const a of agents) {
    const spec = tables.cards[a.name];
    if (spec === undefined) continue;
    out.set(
      a.id,
      create(AgentCardSchema, {
        cardVersion: 1,
        agent: `${a.projectName}/${a.name}`,
        description: spec.description,
        bundleHash: a.bundleHash,
        defaultPosture: "DENY",
        providers: a.providers,
        servers: Object.entries(spec.servers).map(([server, specs]) => ({ server, tools: tools(specs), undeclaredTools: CardOutcome.DENY })),
        egress: (spec.egress ?? []).map(egress),
        tcpEgress: (spec.tcp ?? []).map(egress),
      }),
    );
  }
  return out;
}

/** `[seconds ago, verdict, server, tool or host, code]`; server `"net"` is an egress record. */
export type Event = [number, Outcome, string, string, string?];

const EVENTS: Record<string, Event[]> = {
  "sre-agent": [
    [115, "ask", "ops", "restart_deployment", "apr_01JCK7Q3"],
    [128, "allow", "ops", "get_logs"],
    [146, "deny", "ops", "delete_pod", "arc_deny_destructive"],
    [231, "allow", "net", "api.anthropic.com"],
    [474, "allow", "k8s", "list_pods"],
    [610, "allow", "ops", "query_metrics"],
    [902, "allow", "ops", "get_logs"],
    [1_340, "deny", "k8s", "exec_pod", "arc_deny_no_shell_access"],
    [1_825, "allow", "k8s", "list_pods"],
    [2_410, "allow", "ops", "query_metrics"],
  ],
  "k8s-janitor": [
    [190, "ask", "k8s", "scale_deployment", "apr_01JCK8R2"],
    [420, "allow", "k8s", "delete_completed_jobs"],
    [780, "allow", "k8s", "list_pods"],
    [1_500, "deny", "k8s", "exec_pod", "arc_deny_no_shell_access"],
    [2_700, "allow", "net", "api.openai.com"],
  ],
  "invoice-recon": [
    [125, "ask", "billing-db", "query", "apr_01JCK9S5"],
    [380, "allow", "billing-db", "query"],
    [640, "allow", "net", "payments.example.net"],
    [1_200, "deny", "billing-db", "drop_table", "arc_deny_destructive"],
    [2_100, "allow", "billing-db", "query"],
  ],
  "refund-assistant": [
    [2_520, "allow", "billing-db", "query"],
    [2_700, "ask", "billing-db", "issue_refund", "apr_01JCJZQ1"],
    [2_880, "ask", "billing-db", "issue_refund", "apr_01JCJZM7"],
    [3_100, "allow", "billing-db", "query"],
  ],
  "etl-watcher": [
    [300, "allow", "net", "warehouse.data.internal"],
    [900, "allow", "net", "status.data.internal"],
    [1_800, "deny", "net", "pastebin.example.org"],
  ],
  "report-writer": [
    [600, "allow", "net", "docs.corp.internal"],
    [1_400, "allow", "net", "api.vertex.example"],
  ],
  "ticket-triage": [
    [60, "allow", "zendesk", "list_tickets"],
    [400, "allow", "zendesk", "add_tag"],
    [1_100, "deny", "zendesk", "delete_ticket", "arc_deny_destructive"],
  ],
};

/** One ledger entry in the shape of design/04 `EntryCore`. */
export function demoEntry(agent: Agent, seq: number, ms: number, kind: string, fields: Record<string, unknown>): LedgerEntry {
  const stream = `agent:${agent.id}`;
  const ts = new Date(ms).toISOString();
  const core = { v: 1, payload_version: 1, stream_id: stream, seq, ts, kind, ...fields };
  return create(LedgerEntrySchema, { streamId: stream, seq: BigInt(seq), ts, kind, entryJson: JSON.stringify(core), hash: seq.toString(16).padStart(64, "0") });
}

function event(agent: Agent, seq: number, now: number, [ago, verdict, server, target, code]: Event): LedgerEntry {
  const actor = { kind: "agent", agent_id: agent.id, generation: Number(agent.generation), sandbox_id: agent.sandboxId };
  if (server === "net") {
    return demoEntry(agent, seq, now - ago * 1_000, "ocsf", {
      actor: { kind: "runtime" },
      payload: { class_uid: 4001, summary: { dst_host: target, disposition: verdict === "deny" ? "Blocked" : "Allowed" } },
    });
  }
  const item = { index: 0, kind: "call", method: "tools/call", tool: target, verdict, ...(code === undefined ? {} : verdict === "ask" ? { approval_id: code } : { reason_code: code }) };
  return demoEntry(agent, seq, now - ago * 1_000, "tool_call_decided", {
    actor,
    decision: { layer: "fort_gate", verdict, ...(code !== undefined && verdict === "deny" ? { reason_code: code } : {}) },
    payload: { server: { path: `/tools/${server}/mcp` }, items: [item] },
  });
}

/** An operator stop that ends an agent's stream, as the seed shows it. */
interface StopSpec { principal: string; reason: string; agoMin: number }

/** One story's agent data: cards, recent events, stops and its admin. */
export interface AgentTables {
  readonly cards: Readonly<Record<string, CardSpec>>;
  readonly events: Readonly<Record<string, Event[]>>;
  readonly stops: Readonly<Record<string, StopSpec>>;
  readonly admin: { id: string; display: string; subject: string; issuer: string };
}

/** Each agent's recent ledger entries, oldest first, by agent id, from `tables`. A stopped
 *  agent's stream ends with the operator stop that the seed shows. */
export function agentLedgers(agents: readonly Agent[], now: number, tables: AgentTables = SRE_TABLES): Map<string, LedgerEntry[]> {
  const out = new Map<string, LedgerEntry[]>();
  for (const a of agents) {
    const events = [...(tables.events[a.name] ?? [])].sort((x, y) => y[0] - x[0]);
    const entries = events.map((e, i) => event(a, 4_000 + i, now, e));
    const stop = tables.stops[a.name];
    if (stop !== undefined) {
      entries.push(
        demoEntry(a, 4_000 + entries.length, now - stop.agoMin * 60_000, "stop_applied", {
          actor: { kind: "principal", principal_id: stop.principal, via: "oidc" },
          payload: { stop_id: "stp_01JCK3D4", scope: "agent", target: a.id, via: "api", reason: stop.reason },
        }),
      );
    }
    out.set(a.id, entries);
  }
  return out;
}

/** The admin of the demo (`?demo-user=admin`): everything at global scope, so the video can show
 *  stop all, restart and release. */
export function adminDemoUser(tables: AgentTables = SRE_TABLES): WhoAmIResponse {
  const { id, display, subject, issuer } = tables.admin;
  return create(WhoAmIResponseSchema, {
    principal: { id, kind: PrincipalKind.USER, display, oidcSubject: subject, oidcIssuer: issuer },
    bindings: [{ id: "rb_9", role: "admin", scope: "global" }],
    effectivePermissions: ["system:admin", "agents:read", "agents:stop", "agents:restart", "approvals:decide"].map((permission) => ({
      permission,
      scope: "global",
    })),
  });
}

/** The SRE story's agent data (the default demo). */
export const SRE_TABLES: AgentTables = {
  cards: CARDS,
  events: EVENTS,
  stops: { "refund-assistant": { principal: "usr_omar", reason: "investigating refund loop", agoMin: 41 } },
  admin: { id: "usr_dev", display: "Dev Patel", subject: "dev@acme.io", issuer: "acme" },
};
