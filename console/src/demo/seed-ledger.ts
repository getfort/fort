// The demo's ledger (card M22g; coordinator's decision on PR #182): entries shaped exactly as
// design/04 §2.2–§2.3 writes them, hash-chained per stream, with signed-looking checkpoints.
// The agent streams carry the seed's approvals with their full trail (opened → step-up →
// decided → grant → the call it let through), which the sales video ends on.
import { create } from "@bufbuild/protobuf";

import { type LedgerEntry, LedgerEntrySchema, type StreamSummary, StreamSummarySchema } from "../gen/fort/v1/ledger_service_pb.js";
import type { DemoSeed } from "./seed.js";

const MIN = 60_000;
const HOUR = 60 * MIN;
const LEDGER_ID = "01JB2K0000LEDGER000000DEMO";
const KEY_ID = "ed25519:5f3c9a1e7b2d4c6f8a0e1b3d5c7f9a2e";

/** A deterministic 64-hex digest of `s` (FNV-1a rounds); fake, but shaped like SHA-256. */
function demoHash(s: string): string {
  let out = "";
  for (let round = 0; out.length < 64; round++) {
    let h = 0x811c9dc5 ^ round;
    for (let i = 0; i < s.length; i++) h = Math.imul(h ^ s.charCodeAt(i), 0x01000193) >>> 0;
    out += h.toString(16).padStart(8, "0");
  }
  return out.slice(0, 64);
}

/** JSON with sorted keys, as RFC 8785 orders them. */
function jcs(v: unknown): string {
  if (Array.isArray(v)) return `[${v.map(jcs).join(",")}]`;
  if (typeof v === "object" && v !== null) {
    const o = v as Record<string, unknown>;
    return `{${Object.keys(o).filter((k) => o[k] !== undefined).sort().map((k) => `${JSON.stringify(k)}:${jcs(o[k])}`).join(",")}}`;
  }
  return JSON.stringify(v);
}

type Json = Record<string, unknown>;
interface Draft {
  readonly ago: number;
  readonly kind: string;
  readonly actor: Json;
  readonly payload: Json;
  readonly decision?: Json;
}

const SYSTEM = { kind: "system" };
const principal = (id: string, display: string, via: string) => ({ kind: "principal", principal_id: id, via, display });
/** The relay endpoint the gate records (design/10): the path names the tool server. */
const server = (name: string) => ({ scheme: "http", host: "host.openshell.internal", port: 7450, path: `/tools/${name}/mcp` });

/** One stream's drafts sealed into entries, oldest first, ending at `last`. */
function seal(stream: string, last: bigint, now: number, drafts: readonly Draft[]): LedgerEntry[] {
  const sorted = [...drafts].sort((a, b) => b.ago - a.ago);
  let prev = demoHash(`${stream}:genesis`);
  return sorted.map((d, i) => {
    const seq = last - BigInt(sorted.length - 1 - i);
    const ts = new Date(now - d.ago).toISOString();
    const core = { v: 1, payload_version: 1, stream_id: stream, seq: Number(seq), ts, prev_hash: prev, actor: d.actor, decision: d.decision, kind: d.kind, payload: d.payload };
    const entryJson = jcs(core);
    prev = demoHash(entryJson);
    return create(LedgerEntrySchema, { streamId: stream, seq, ts, kind: d.kind, entryJson, hash: prev });
  });
}

/** What the gate decided about one call (design/04 §2.3 `McpDecision`). */
function call(seed: DemoSeed, agentId: string, ago: number, srv: string, tool: string, verdict: "allow" | "ask" | "deny", extra: { reason?: string; rule?: string; approval?: string; grant?: string } = {}): Draft {
  const agent = seed.agents.find((a) => a.id === agentId);
  const callHash = demoHash(`${agentId}:${tool}:${String(ago)}`);
  const reason = verdict === "allow" ? undefined : (extra.reason ?? (extra.approval ? `arc_ask_${extra.approval}` : undefined));
  const item = { index: 0, kind: "call", method: "tools/call", tool, call_bytes: 212, call_hash: callHash, verdict, reason_code: extra.grant ? undefined : reason, rule_ids: extra.rule ? [extra.rule] : [], approval_id: extra.grant ? undefined : extra.approval, grant_id: extra.grant };
  return {
    ago,
    kind: "tool_call_decided",
    actor: { kind: "agent", agent_id: agentId, generation: Number(agent?.generation ?? 1n), sandbox_id: agent?.sandboxId ?? "" },
    decision: {
      layer: "fort_gate",
      verdict: extra.grant ? "allow" : verdict,
      reason_code: extra.grant ? undefined : reason,
      rule_ids: extra.rule ? [extra.rule] : [],
      bundle_hash: seed.bundle.bundleHash.replace(/^sha256:/, ""),
      engine_id: "cedar@4.14.0",
      approval_ids: extra.approval && !extra.grant ? [extra.approval] : undefined,
      grant_ids: extra.grant ? [extra.grant] : undefined,
    },
    payload: { decision_id: `01JCKD${demoHash(callHash).slice(0, 20).toUpperCase()}`, request_id: `req-${callHash.slice(0, 8)}`, sandbox_id: agent?.sandboxId ?? "", http_method: "POST", server: server(srv), transport: "post", batch: false, items: [item], latency_us: 840 },
  };
}

interface Trail {
  readonly agent: string;
  readonly approval: string;
  readonly srv: string;
  readonly tool: string;
  readonly rule: string;
  readonly opened: number;
  readonly decided?: { readonly by: [string, string]; readonly via: "slack" | "oidc_device"; readonly approve: boolean; readonly comment?: string; readonly ago: number };
}

/** An approval's trail (design/03, design/04 §2.3): opened, step-up, decided, grant, the call. */
function trail(seed: DemoSeed, t: Trail): Draft[] {
  const agent = seed.agents.find((a) => a.id === t.agent);
  const ask = call(seed, t.agent, t.opened, t.srv, t.tool, "ask", { rule: t.rule, approval: t.approval });
  const items = (ask.payload["items"] as Json[] | undefined) ?? [];
  const first = items[0]?.["call_hash"];
  const callHash = typeof first === "string" ? first : "";
  const grantHash = demoHash(`grant:${callHash}`);
  const opened: Draft = {
    ago: t.opened - 200,
    kind: "approval_opened",
    actor: ask.actor,
    decision: { layer: "fort_gate", verdict: "ask", reason_code: `arc_ask_${t.approval}`, rule_ids: [t.rule], bundle_hash: seed.bundle.bundleHash.replace(/^sha256:/, ""), engine_id: "cedar@4.14.0", call_hash: callHash, grant_hash: grantHash },
    payload: { approval_id: t.approval, generation: Number(agent?.generation ?? 1n), tool: t.tool, server: server(t.srv), expires_at: new Date(Date.now() - t.opened + 15 * MIN).toISOString(), required_approvals: 1 },
  };
  if (t.decided === undefined) return [ask, opened];
  const d = t.decided;
  const actor = principal(d.by[0], d.by[1], d.via === "slack" ? "slack" : "oidc");
  const challenge = `01JCKC${demoHash(t.approval).slice(0, 20).toUpperCase()}`;
  const grant = `01JCKG${demoHash(`g:${t.approval}`).slice(0, 20).toUpperCase()}`;
  const decided: Draft = {
    ago: d.ago,
    kind: "approval_decided",
    actor,
    decision: { layer: "fort_approvals", verdict: d.approve ? "allow" : "deny", reason_code: d.approve ? undefined : `arc_deny_declined_${t.approval}`, rule_ids: [t.rule], bundle_hash: seed.bundle.bundleHash.replace(/^sha256:/, ""), engine_id: "cedar@4.14.0", call_hash: callHash, grant_hash: grantHash },
    payload: {
      approval_id: t.approval,
      decision: d.approve ? "approve" : "deny",
      scope: d.approve ? "once" : undefined,
      grant_id: d.approve ? grant : undefined,
      grant_expires_at: d.approve ? new Date(Date.now() - d.ago + 15 * MIN).toISOString() : undefined,
      comment: d.comment,
      step_up: d.via === "slack" ? { method: "slack", slack_user_id: "U04DEMO7Q2" } : { method: "oidc_device", challenge_id: challenge, idp_iss: "https://login.acme.example", auth_time: new Date(Date.now() - d.ago - 20_000).toISOString() },
    },
  };
  const out: Draft[] = [ask, opened, { ago: d.ago + 45_000, kind: "step_up_started", actor, payload: { approval_id: t.approval, challenge_id: challenge, requested: d.approve ? "approve" : "deny", widen_scope: "once", method: d.via, expires_at: new Date(Date.now() - d.ago + 5 * MIN).toISOString() } }, decided];
  if (!d.approve) return out;
  return [
    ...out,
    { ago: d.ago - 10, kind: "grant_created", actor, payload: { grant_id: grant, approval_id: t.approval, scope: "once", max_uses: 1, expires_at: new Date(Date.now() - d.ago + 15 * MIN).toISOString() } },
    call(seed, t.agent, d.ago - 2_400, t.srv, t.tool, "ask", { rule: t.rule, approval: t.approval, grant }),
  ];
}

const SRE = "agt_platform-ops_sre-agent";
const JANITOR = "agt_platform-ops_k8s-janitor";
const RECON = "agt_billing_invoice-recon";

/** The seed's approvals: two decided (one approved in Slack, one denied in OIDC), three pending. */
const TRAILS: readonly Trail[] = [
  { agent: SRE, approval: "apr_01JCK1K1", srv: "ops", tool: "restart_deployment", rule: "platform-ops/agents/sre-agent#restart-prod", opened: 21 * MIN, decided: { by: ["usr_lina", "Lina Park"], via: "slack", approve: true, ago: 18 * MIN } },
  { agent: SRE, approval: "apr_01JCK7Q3", srv: "ops", tool: "restart_deployment", rule: "platform-ops/agents/sre-agent#restart-prod", opened: 2 * MIN },
  { agent: JANITOR, approval: "apr_01JCK0J9", srv: "k8s", tool: "scale_deployment", rule: "platform-ops/agents/k8s-janitor#scale-to-zero", opened: 64 * MIN, decided: { by: ["usr_omar", "Omar Khalil"], via: "oidc_device", approve: false, comment: "wrong cluster", ago: HOUR } },
  { agent: JANITOR, approval: "apr_01JCK8R2", srv: "k8s", tool: "scale_deployment", rule: "platform-ops/agents/k8s-janitor#scale-to-zero", opened: 2 * MIN },
  { agent: RECON, approval: "apr_01JCK9S5", srv: "billing-db", tool: "query", rule: "billing/rulesets/db#writes-ask", opened: 2 * MIN },
];

/** The demo's own entries by stream id: system, tool servers, and agent streams with trails. */
export function ledgerSeed(seed: DemoSeed, now: number): ReadonlyMap<string, readonly LedgerEntry[]> {
  const trails = (agent: string) => TRAILS.filter((t) => t.agent === agent).flatMap((t) => trail(seed, t));
  const drafts = new Map<string, Draft[]>([
    [
      "system",
      [
        { ago: 74 * HOUR, kind: "daemon_start", actor: SYSTEM, payload: { fort_version: seed.health.version, config_sha256: demoHash("config"), ledger_schema_version: 1, state_schema_version: 1, openshell_version: "v0.1.9", previous_stop: { clean: true, downtime_ms: 41_000 } } },
        { ago: 74 * HOUR - 50, kind: "key_introduced", actor: SYSTEM, payload: { key_id: KEY_ID, alg: "ed25519", public_key: demoHash("pub"), purpose: "checkpoint" } },
        { ago: 70 * HOUR, kind: "probe_run", actor: principal("usr_dev", "Dev Patel", "cli"), payload: { probe_id: "01JCKP0000PROBE00000000001", bundle_hash: demoHash("probe"), image_digest: "ghcr.io/getfort/fort-probe@sha256:" + demoHash("img"), attempts: [], blocked: 12, succeeded: 0, errors: 0, exit_code: 0, duration_ms: 148_000 } },
        { ago: 2 * HOUR, kind: "bundle_applied", actor: principal("usr_dev", "Dev Patel", "cli"), payload: { bundle_hash: seed.bundle.bundleHash.replace(/^sha256:/, ""), previous_bundle_hash: demoHash("previous bundle"), schema_version: 1, engine_id: "cedar@4.14.0", diff: { projects_added: [], projects_removed: [], agents_added: [], agents_changed: ["platform-ops/sre-agent", "support/ticket-triage"], agents_removed: [], tools_added: [], tools_changed: ["platform-ops/ops"], tools_removed: [] } } },
      ],
    ],
    [
      `agent:${SRE}`,
      [
        ...trails(SRE),
        call(seed, SRE, 8 * MIN, "k8s", "list_pods", "allow", { rule: "platform-ops/agents/sre-agent#k8s-reads" }),
        call(seed, SRE, 2 * MIN + 26_000, "ops", "delete_pod", "deny", { rule: "platform-ops/agents/sre-agent#deny-destructive", reason: "arc_deny_destructive" }),
        call(seed, SRE, 2 * MIN + 8_000, "ops", "get_logs", "allow", { rule: "platform-ops/rulesets/ops-read#reads" }),
      ],
    ],
    [`agent:${JANITOR}`, trails(JANITOR)],
    [`agent:${RECON}`, trails(RECON)],
    [
      "agent:agt_billing_refund-assistant",
      [{ ago: 41 * MIN, kind: "stop_applied", actor: principal("usr_omar", "Omar Khalil", "oidc"), payload: { stop_id: "01JCKS0000STOP000000000001", scope: "agent", target: "agt_billing_refund-assistant", via: "api", reason: "investigating refund loop" } }],
    ],
  ]);
  for (const p of ["billing", "data", "platform-ops", "support"]) {
    drafts.set(`tools:prj_${p}`, [{ ago: 2 * HOUR - 30_000, kind: "tool_server_deployed", actor: SYSTEM, payload: { rev: 3, name: p === "platform-ops" ? "ops" : p === "billing" ? "billing-db" : p === "support" ? "zendesk" : "warehouse", image_digest: `sha256:${demoHash(p)}`, container_id: demoHash(`c:${p}`).slice(0, 12), spec_hash: demoHash(`spec:${p}`), bundle_hash: seed.bundle.bundleHash.replace(/^sha256:/, "") } }]);
  }
  return new Map(seed.streams.map((s) => [s.streamId, seal(s.streamId, s.lastSeq, now, drafts.get(s.streamId) ?? [])]));
}

/** A stream's summary from its entries: head, last entry, and the checkpoint that covers all but
 *  the newest entry of an agent stream (Fort signs every 60 s). */
export function summarize(s: StreamSummary, sealed: readonly LedgerEntry[]): StreamSummary {
  const head = sealed.at(-1);
  const last = head?.seq ?? s.lastSeq;
  const covered = s.streamId.startsWith("agent:") && sealed.length > 1 ? last - 1n : last;
  return create(StreamSummarySchema, { ...s, lastSeq: last, headHash: head?.hash ?? demoHash(s.streamId), lastTs: head?.ts ?? s.lastTs, lastCheckpointSeq: covered });
}

/** `entries` renumbered in time order from `first`, so later appends continue the sequence. */
function renumber(entries: readonly LedgerEntry[], first: number): LedgerEntry[] {
  return [...entries]
    .sort((a, b) => a.ts.localeCompare(b.ts))
    .map((e, i) => {
      const seq = first + i;
      let core: Record<string, unknown>;
      try {
        core = JSON.parse(e.entryJson) as Record<string, unknown>;
      } catch {
        core = {};
      }
      const entryJson = jcs({ ...core, seq });
      return create(LedgerEntrySchema, { streamId: e.streamId, seq: BigInt(seq), ts: e.ts, kind: e.kind, entryJson, hash: demoHash(entryJson) });
    });
}

/**
 * Adds the seed approvals' trails to M22d's agent ledgers (`DemoAgents.ledgers`), the one source
 * of agent-stream entries (coordinator's decision on PR #182). A decided approval gets its whole
 * trail; a pending one gets `approval_opened` (M22d already records its call). Each stream is
 * renumbered from 4,000 in time order, where M22d's own appends continue.
 */
export function mergeApprovalTrails(seed: DemoSeed, ledgers: Map<string, LedgerEntry[]>, now: number): void {
  for (const agent of new Set(TRAILS.map((t) => t.agent))) {
    const theirs = ledgers.get(agent) ?? [];
    const keep = TRAILS.filter((t) => t.agent === agent).flatMap((t) => {
      if (t.decided !== undefined) return trail(seed, t);
      // Pending: M22d recorded the call; `approval_opened` follows it by 200 ms.
      const opened = trail(seed, t).filter((d) => d.kind === "approval_opened");
      const asked = theirs.find((e) => e.kind === "tool_call_decided" && e.entryJson.includes(`"${t.approval}"`));
      return asked === undefined ? opened : opened.map((d) => ({ ...d, ago: now - Date.parse(asked.ts) - 200 }));
    });
    const mine = seal(`agent:${agent}`, BigInt(keep.length), now, keep);
    ledgers.set(agent, renumber([...theirs, ...mine], 4_000));
  }
}

/** A stream's latest signed checkpoint (design/04 §3.4). */
export function demoCheckpoint(stream: StreamSummary, now: number) {
  const body = {
    v: 1,
    ledger_id: LEDGER_ID,
    epoch: 1,
    stream_id: stream.streamId,
    seq: Number(stream.lastCheckpointSeq),
    head_hash: stream.lastCheckpointSeq === stream.lastSeq ? stream.headHash : demoHash(`${stream.streamId}:${String(stream.lastCheckpointSeq)}`),
    ts: new Date(now - 40_000).toISOString(),
    key_id: KEY_ID,
    prev_checkpoint: { seq: Number(stream.lastCheckpointSeq) - 1000, digest: demoHash(`${stream.streamId}:prev`) },
  };
  return { checkpointJson: jcs(body), signature: demoHash(`sig:${stream.streamId}`) + demoHash(`sig2:${stream.streamId}`), keyId: KEY_ID };
}
