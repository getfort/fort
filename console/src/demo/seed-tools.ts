// Tool servers, their secrets (names only) and their log lines for the demo (card M22h;
// coordinator decision 1a on PR #181). The servers match M22f's demo policy. Every name is made
// up, and no seed holds a secret value (owner decision D4).
import { create } from "@bufbuild/protobuf";
import { timestampFromMs } from "@bufbuild/protobuf/wkt";

import { PrincipalKind } from "../gen/fort/v1/common_pb.js";
import {
  type ToolSecretMeta,
  ToolSecretKind,
  ToolSecretMetaSchema,
  type ToolServer,
  ToolServerSchema,
  ToolServerState,
} from "../gen/fort/v1/tool_service_pb.js";

const MIN = 60_000;
const HOUR = 60 * MIN;
const DAY = 24 * HOUR;

/** A deterministic 64-hex string from a seed word (no real digest). */
function hex(word: string): string {
  let h = 0x811c9dc5;
  let out = "";
  while (out.length < 64) {
    for (const ch of word) h = Math.imul(h ^ (ch.codePointAt(0) ?? 0), 0x01000193) >>> 0;
    out += h.toString(16).padStart(8, "0");
  }
  return out.slice(0, 64);
}

interface Row {
  readonly project: string;
  readonly name: string;
  readonly state: ToolServerState;
  readonly reason?: string;
  readonly since: number;
  readonly tools: readonly string[];
  readonly usedBy: readonly string[];
}

const SERVERS: readonly Row[] = [
  { project: "platform-ops", name: "ops", state: ToolServerState.READY, since: 3 * DAY, tools: ["restart_deployment", "rollout_status", "get_pods"], usedBy: ["sre-agent"] },
  { project: "platform-ops", name: "k8s", state: ToolServerState.READY, since: 20 * HOUR, tools: ["scale_deployment", "list_namespaces", "delete_pod"], usedBy: ["sre-agent", "k8s-janitor"] },
  { project: "billing", name: "billing-db", state: ToolServerState.READY, since: 9 * HOUR, tools: ["query", "explain"], usedBy: ["invoice-recon", "refund-assistant"] },
  { project: "data", name: "warehouse", state: ToolServerState.FAILED, reason: "image pull failed: manifest unknown for registry.acme.example/warehouse-mcp", since: 35 * MIN, tools: [], usedBy: ["etl-watcher"] },
  { project: "support", name: "zendesk", state: ToolServerState.STARTING, reason: "rolling replace after a policy apply", since: 2 * MIN, tools: ["search_tickets", "add_comment"], usedBy: ["ticket-triage"] },
];

/** The demo's tool servers. */
export function demoToolServers(now: number): ToolServer[] {
  return SERVERS.map((r) =>
    create(ToolServerSchema, {
      id: `ts_${r.project}_${r.name}`,
      projectId: `prj_${r.project}`,
      name: r.name,
      imageDigest: `sha256:${hex(`${r.project}/${r.name}`)}`,
      state: r.state,
      stateReason: r.reason ?? "",
      relayPath: `/tools/${r.name}/mcp`,
      tools: r.tools.map((t) => ({ name: t, fingerprint: hex(`${r.name}.${t}`) })),
      usedByAgents: [...r.usedBy],
      stateTime: timestampFromMs(now - r.since),
    }),
  );
}

const person = (display: string) => ({ id: `usr_${display.split(" ")[0]?.toLowerCase() ?? "x"}`, kind: PrincipalKind.USER, display });

const SECRETS: Readonly<Record<string, readonly [string, ToolSecretKind, number, string, number][]>> = {
  "prj_platform-ops": [
    ["OPS_API_TOKEN", ToolSecretKind.OPAQUE, 3, "Dana Ito", 2 * DAY],
    ["K8S_KUBECONFIG", ToolSecretKind.OPAQUE, 1, "Sara Haddad", 9 * DAY],
    ["REGISTRY_ACME", ToolSecretKind.REGISTRY, 2, "Dana Ito", 30 * DAY],
  ],
  prj_billing: [["BILLING_DB_URL", ToolSecretKind.OPAQUE, 4, "Omar Khalil", DAY]],
  prj_data: [["WAREHOUSE_DSN", ToolSecretKind.OPAQUE, 1, "Lina Park", 6 * DAY]],
  prj_support: [["ZENDESK_API_TOKEN", ToolSecretKind.OPAQUE, 2, "Lina Park", 14 * DAY]],
};

/** The secrets of `projectId`: metadata only. */
export function demoToolSecrets(projectId: string, now: number): ToolSecretMeta[] {
  return (SECRETS[projectId] ?? []).map(([name, kind, version, by, ago]) =>
    create(ToolSecretMetaSchema, { projectId, name, kind, version, createdBy: person(by), updatedTime: timestampFromMs(now - ago) }),
  );
}

const CALLS: Readonly<Record<string, readonly string[]>> = {
  ops: ["rollout_status", "get_pods", "rollout_status", "restart_deployment"],
  k8s: ["list_namespaces", "scale_deployment", "list_namespaces"],
  "billing-db": ["query", "explain", "query"],
  zendesk: ["search_tickets", "add_comment"],
};

/** Log line `n` of server `name` at time `at`: JSON, as the demo's MCP servers would print. */
export function demoLogLine(name: string, n: number, at: number): string {
  if (name === "warehouse") {
    return JSON.stringify({ ts: new Date(at).toISOString(), level: "error", msg: "pull access denied", image: "registry.acme.example/warehouse-mcp", attempt: n + 1 });
  }
  const calls = CALLS[name] ?? ["ping"];
  const tool = calls[n % calls.length] ?? "ping";
  return JSON.stringify({ ts: new Date(at).toISOString(), level: "info", msg: "tools/call", tool, ms: 20 + ((n * 37) % 180), status: "ok" });
}
