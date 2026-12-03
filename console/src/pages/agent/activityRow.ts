// Ledger entries as Recent activity rows (design/04 EntryCore, McpDecision, OcsfSummary). Unknown
// kinds show their kind name; nothing here ever becomes markup (CON-010).
import type { LedgerEntry } from "../../gen/fort/v1/ledger_service_pb.js";

type Verdict = "allow" | "ask" | "deny";

/** One call: its tool, its own verdict and what happened to it. */
export interface CallLine {
  readonly key: string;
  readonly verdict: Verdict | undefined;
  readonly call: string;
  readonly outcome: string;
  readonly code: string | undefined;
}

/** One entry: the entry's verdict and, for a batch, each of its calls. */
interface Row extends CallLine {
  readonly time: string;
  readonly items: readonly CallLine[];
}

type Json = Record<string, unknown>;

const obj = (v: unknown): Json => (typeof v === "object" && v !== null && !Array.isArray(v) ? (v as Json) : {});
const str = (v: unknown): string => (typeof v === "string" ? v : typeof v === "number" ? String(v) : "");
const verdictOf = (v: unknown): Verdict | undefined => (v === "allow" || v === "ask" || v === "deny" ? v : undefined);

/** `/tools/ops/mcp` → `ops`. */
function serverName(server: unknown): string {
  const path = str(obj(server)["path"]);
  return /^\/tools\/([^/]+)/.exec(path)?.[1] ?? str(obj(server)["host"]);
}

/** OCSF `action` / `action_id` (1 Allowed, 2 Denied) and `disposition` / `disposition_id`
 *  (1 Allowed, 2 Blocked), as the ledger's summary stores them: the caption, or the id as text
 *  (fort-ledger ingest/summary.rs). Anything else is unknown, never an allow. */
function ocsfVerdict(action: string, disposition: string): "allow" | "deny" | undefined {
  const read = (v: string) => {
    const t = v.trim().toLowerCase();
    if (t === "2" || t === "denied" || t === "blocked") return "deny";
    if (t === "1" || t === "allowed") return "allow";
    return undefined;
  };
  const a = read(action);
  const d = read(disposition);
  if (a === "deny" || d === "deny") return "deny";
  return a ?? d;
}

/** One call. In a batch, `batch` is the request's verdict: a batch denied or waiting as a whole
 *  forwards none of its calls (ENF-012). */
function callLine(key: string, server: string, item: Json, verdict: Verdict | undefined, reason: string, batch: Verdict | undefined = "allow"): CallLine {
  const call = `${server}/${str(item["tool"]) || str(item["method"])}`;
  if (verdict === "allow") {
    const outcome =
      batch === "deny" ? "Allowed by policy · not forwarded (batch denied)"
      : batch === "ask" ? "Allowed by policy · waits for the batch approval"
      : str(item["grant_id"]) !== "" ? "Allowed by an approval grant"
      : `Forwarded to tool server ${server}`;
    return { key, verdict, call, outcome, code: undefined };
  }
  if (verdict === "ask") return { key, verdict, call, outcome: "Approval", code: str(item["approval_id"]) || undefined };
  if (verdict === "deny") return { key, verdict, call, outcome: "Reason", code: reason || undefined };
  return { key, verdict, call, outcome: "Outcome unknown", code: undefined };
}

/** Parses one entry's `entry_json`. */
export function activityRow(entry: LedgerEntry): Row {
  let core: Json;
  try {
    core = obj(JSON.parse(entry.entryJson));
  } catch {
    core = {};
  }
  const payload = obj(core["payload"]);
  const decision = obj(core["decision"]);
  const time = entry.ts.length >= 19 ? entry.ts.slice(11, 19) : entry.ts;
  const key = `${entry.streamId}:${entry.seq.toString()}`;
  const verdict = verdictOf(decision["verdict"]);
  const base = { key, time, verdict, code: undefined, items: [] };
  switch (entry.kind) {
    case "tool_call_decided":
    case "mcp_decided": {
      const items = (Array.isArray(payload["items"]) ? payload["items"] : []).map(obj);
      const server = serverName(payload["server"]);
      if (items.length <= 1) {
        const item = items[0] ?? {};
        return { ...base, ...callLine(key, server, item, verdict, str(decision["reason_code"]) || str(item["reason_code"])), time, items: [] };
      }
      // A batch: each item has its own verdict (before grants; a grant turns an ask into an allow).
      const lines = items.map((item, i) =>
        callLine(`${key}#${String(i)}`, server, item, str(item["grant_id"]) !== "" ? "allow" : verdictOf(item["verdict"]), str(item["reason_code"]), verdict),
      );
      return { ...base, call: `${items.length} calls`, outcome: "One request, several calls", items: lines };
    }
    case "approval_decided":
      return { ...base, call: `approval ${str(payload["approval_id"])}`, outcome: `Decided: ${str(payload["decision"])}` };
    case "ocsf": {
      const summary = obj(payload["summary"]);
      const v = ocsfVerdict(str(summary["action"]), str(summary["disposition"]));
      const outcome = v === "deny" ? "Egress blocked" : v === "allow" ? "Egress" : "Egress, outcome unknown";
      return { ...base, verdict: v, call: `Network ${str(summary["dst_host"])}`, outcome };
    }
    case "stop_applied":
    case "stop_released": {
      const reason = str(payload["reason"]);
      const what = entry.kind === "stop_applied" ? "Stop applied" : "Stop released";
      return { ...base, call: entry.kind, outcome: reason !== "" ? `${what} · ${reason}` : what };
    }
    default:
      return { ...base, call: entry.kind, outcome: "" };
  }
}
