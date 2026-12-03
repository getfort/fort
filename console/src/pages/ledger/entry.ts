// Reading a ledger entry for display (design/04 §2.2–§2.3): the actor, the decision record and a
// one-line summary per kind. Every value comes from the entry's JSON and is shown as text only
// (CON-010); nothing here builds markup.
import type { LedgerEntry } from "../../gen/fort/v1/ledger_service_pb.js";

type Json = Record<string, unknown>;

/** The decision record of an entry (design/04 §2.2 `DecisionRecord`). */
interface Decision {
  readonly layer: string;
  readonly verdict: "allow" | "ask" | "deny" | undefined;
  readonly reasonCode: string;
  readonly ruleIds: readonly string[];
  readonly bundleHash: string;
  readonly engineId: string;
  readonly callHash: string;
  readonly grantHash: string;
  readonly approvalIds: readonly string[];
  readonly grantIds: readonly string[];
}

/** An entry with its JSON read. */
export interface ParsedEntry {
  readonly entry: LedgerEntry;
  /** `undefined` when `entry_json` could not be read. */
  readonly core: Json | undefined;
  readonly actor: string;
  readonly decision: Decision | undefined;
  readonly payload: Json;
}

const obj = (v: unknown): Json => (typeof v === "object" && v !== null && !Array.isArray(v) ? (v as Json) : {});
const str = (v: unknown): string => (typeof v === "string" ? v : typeof v === "number" || typeof v === "boolean" ? String(v) : "");
const strs = (v: unknown): string[] => (Array.isArray(v) ? v.map(str).filter((s) => s !== "") : []);

/** A hash or id shortened for a summary line. */
export function short(id: string, n = 12): string {
  return id.replace(/^sha256:/, "").slice(0, n);
}

/** Who wrote the entry, in words (design/04 §2.2 `Actor`). */
function actorText(a: Json): string {
  switch (str(a["kind"])) {
    case "system":
      return "Fort";
    case "runtime":
      return "OpenShell runtime";
    case "agent":
      return `agent (generation ${str(a["generation"])})`;
    case "principal": {
      const who = str(a["display"]) !== "" ? str(a["display"]) : str(a["principal_id"]);
      return str(a["via"]) !== "" ? `${who} via ${str(a["via"])}` : who;
    }
    case "break_glass":
      return `break-glass (uid ${str(a["uid"])})`;
    default:
      return "unknown";
  }
}

function decisionOf(d: unknown): Decision | undefined {
  if (typeof d !== "object" || d === null) return undefined;
  const r = obj(d);
  const v = str(r["verdict"]);
  return {
    layer: str(r["layer"]),
    verdict: v === "allow" || v === "ask" || v === "deny" ? v : undefined,
    reasonCode: str(r["reason_code"]),
    ruleIds: strs(r["rule_ids"]),
    bundleHash: str(r["bundle_hash"]),
    engineId: str(r["engine_id"]),
    callHash: str(r["call_hash"]),
    grantHash: str(r["grant_hash"]),
    approvalIds: strs(r["approval_ids"]),
    grantIds: strs(r["grant_ids"]),
  };
}

/** Reads an entry's JSON; an unreadable one keeps its kind and says so. */
export function parseEntry(entry: LedgerEntry): ParsedEntry {
  let core: Json | undefined;
  try {
    const parsed: unknown = JSON.parse(entry.entryJson);
    core = typeof parsed === "object" && parsed !== null && !Array.isArray(parsed) ? (parsed as Json) : undefined;
  } catch {
    core = undefined;
  }
  return {
    entry,
    core,
    actor: core ? actorText(obj(core["actor"])) : "",
    decision: core ? decisionOf(core["decision"]) : undefined,
    payload: core ? obj(core["payload"]) : {},
  };
}

/** The tool server a gate decision went to: the relay path `/tools/<name>/mcp` names it. */
function serverName(server: Json): string {
  return /^\/tools\/([^/]+)\//.exec(str(server["path"]))?.[1] ?? "";
}

/** The first tools/call item of a gate decision, as "server/tool". */
function call(p: Json): string {
  const items = Array.isArray(p["items"]) ? p["items"].map(obj) : [];
  const item = items.find((i) => str(i["tool"]) !== "") ?? items[0];
  const tool = item ? str(item["tool"]) || str(item["method"]) : str(p["transport"]);
  const name = serverName(obj(p["server"]));
  return name !== "" && tool !== "" ? `${name}/${tool}` : tool;
}

const count = (v: unknown) => (Array.isArray(v) ? v.length : 0);

/** One line about the entry, by kind (design/04 §2.3). */
export function summary(p: ParsedEntry): string {
  if (p.core === undefined) return "entry could not be read";
  const x = p.payload;
  const k = p.entry.kind;
  switch (k) {
    case "tool_call_decided":
    case "mcp_decided":
      return call(x) || `${count(x["items"])} items`;
    case "approval_opened":
      return `approval ${short(str(x["approval_id"]), 10)} · ${str(x["tool"])} · expires ${str(x["expires_at"]).slice(11, 16)} UTC`;
    case "step_up_started":
      return `${str(x["requested"])} · ${str(x["widen_scope"])} · ${str(x["method"]).replace("_", " ")}`;
    case "step_up_failed":
      return `step-up failed: ${str(x["cause"]).replaceAll("_", " ")}`;
    case "approval_decided": {
      const step = obj(x["step_up"]);
      const parts = [str(x["decision"]), str(x["scope"]), `via ${str(step["method"]).replace("oidc_device", "oidc")}`];
      const comment = str(x["comment"]);
      return [...parts.filter((s) => s !== "" && s !== "via "), ...(comment !== "" ? [`“${comment}”`] : [])].join(" · ");
    }
    case "approval_expired":
      return `approval ${short(str(x["approval_id"]), 10)} expired`;
    case "approval_refused":
    case "grant_revoked":
      return str(x["cause"]).replaceAll("_", " ");
    case "grant_created":
      return `grant ${short(str(x["grant_id"]), 10)} · ${str(x["scope"])} · ${str(x["max_uses"])} use${str(x["max_uses"]) === "1" ? "" : "s"}`;
    case "stop_applied":
    case "stop_released": {
      const what = str(x["scope"]) === "all" ? "all agents" : "agent";
      const reason = str(x["reason"]);
      return `${k === "stop_applied" ? "stop" : "release"} ${what}${reason !== "" ? ` · ${reason}` : ""}`;
    }
    case "tool_call_result":
      return `${str(x["server"])} ${str(x["method"])} → ${str(x["status"])} in ${str(x["duration_ms"])} ms`;
    case "bundle_applied": {
      const d = obj(x["diff"]);
      const changed = count(d["agents_added"]) + count(d["agents_changed"]) + count(d["agents_removed"]);
      return `bundle ${short(str(x["bundle_hash"]))} · ${changed} agent${changed === 1 ? "" : "s"} changed`;
    }
    case "daemon_start":
      return `fortd ${str(x["fort_version"])} started`;
    case "daemon_stop":
      return `fortd stopped (${str(x["cause"])})`;
    case "key_introduced":
      return `signing key ${short(str(x["key_id"]), 20)}`;
    case "probe_run":
      return `escape test · ${str(x["blocked"])} blocked, ${str(x["succeeded"])} succeeded, ${str(x["errors"])} errors`;
    case "deployed":
      return `sandbox ${str(x["sandbox_name"])} · policy v${str(x["policy_version"])}`;
    case "tool_server_deployed":
      return `${str(x["name"])} rev ${str(x["rev"])} serving`;
    case "drift_detected":
      return `drift: ${str(x["drift"]).replaceAll("_", " ")}`;
    case "ledger_exported":
      return `export ${short(str(x["export_id"]), 10)} · ${count(x["streams"])} streams`;
    case "loss":
    default: {
      const keys = Object.keys(x).sort();
      return keys.length > 0 ? keys.slice(0, 4).join(", ") + (keys.length > 4 ? ", …" : "") : "";
    }
  }
}

/** Every entry kind of design/04 §2.3, for the kind filter's suggestions. */
export const KINDS = [
  "tool_call_decided", "mcp_decided", "gate_overload", "approval_opened", "step_up_started", "step_up_failed",
  "approval_decided", "approval_expired", "approval_refused", "grant_created", "grant_revoked", "grant_expired",
  "stop_applied", "stop_released", "tool_call_result", "agent_desired", "deploy_requested", "deployed", "deploy_failed",
  "policy_update_requested", "policy_updated", "redeploy_requested", "agent_restarted", "agent_crash_loop",
  "drift_detected", "drift_corrected", "ocsf", "loss", "tool_server_deployed", "tool_server_restarted",
  "tool_server_failed", "daemon_start", "daemon_stop", "bundle_applied", "key_introduced", "ledger_exported",
  "clock_anomaly", "probe_run", "tool_secret_set",
] as const;
