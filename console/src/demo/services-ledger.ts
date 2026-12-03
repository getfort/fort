// The demo's LedgerService (card M22g; coordinator's decision on PR #182): the query semantics of
// design/04 §3.11 over the demo ledger, checkpoints, and online verification. One source of
// agent-stream entries: M22d's agent ledgers come in as `agentEntries`, read on every call, so
// the all-streams and per-agent views always agree.
import { timestampMs } from "@bufbuild/protobuf/wkt";
import { Code, ConnectError, type ServiceImpl } from "@connectrpc/connect";

import { type LedgerEntry, LedgerService, Order, type QueryLedgerRequest } from "../gen/fort/v1/ledger_service_pb.js";
import type { DemoSeed } from "./seed.js";
import { demoCheckpoint, ledgerSeed, summarize } from "./seed-ledger.js";

type Json = Record<string, unknown>;

function core(e: LedgerEntry): Json {
  try {
    return JSON.parse(e.entryJson) as Json;
  } catch {
    return {};
  }
}

/** Whether `e` passes every filter of `req` (ANDed, design/04 §3.11). */
function matches(e: LedgerEntry, req: QueryLedgerRequest, streams: readonly string[]): boolean {
  if (streams.length > 0 && !streams.includes(e.streamId)) return false;
  if (req.kinds.length > 0 && !req.kinds.includes(e.kind)) return false;
  const ts = Date.parse(e.ts);
  if (req.fromTs && ts < timestampMs(req.fromTs)) return false;
  if (req.toTs && ts >= timestampMs(req.toTs)) return false;
  if (req.projectId !== "" && !e.streamId.includes(req.projectId.replace(/^prj_/, ""))) return false;
  if (req.fromSeq > 0n && e.seq < req.fromSeq) return false;
  if (req.approvalId === "" && req.reasonCode === "" && req.callHash === "") return true;
  const c = core(e);
  const decision = (c["decision"] ?? {}) as Json;
  const payload = (c["payload"] ?? {}) as Json;
  const items = (Array.isArray(payload["items"]) ? payload["items"] : []) as Json[];
  if (req.approvalId !== "") {
    const ids = [payload["approval_id"], ...((decision["approval_ids"] as unknown[] | undefined) ?? []), ...items.map((i) => i["approval_id"])];
    if (!ids.includes(req.approvalId)) return false;
  }
  if (req.reasonCode !== "" && ![decision["reason_code"], ...items.map((i) => i["reason_code"])].includes(req.reasonCode)) return false;
  if (req.callHash !== "" && ![decision["call_hash"], ...items.map((i) => i["call_hash"])].includes(req.callHash)) return false;
  return true;
}

/** The LedgerService handlers of the demo. */
export function ledgerDemoHandlers(seed: DemoSeed, agentEntries?: ReadonlyMap<string, readonly LedgerEntry[]>): Partial<ServiceImpl<typeof LedgerService>> {
  const now = Date.now();
  const own = ledgerSeed(seed, now);
  // Agent streams are read from `agentEntries` on every call: M22d appends to it (stop, release).
  const entriesOf = (streamId: string): readonly LedgerEntry[] => {
    const agent = streamId.startsWith("agent:") ? streamId.slice("agent:".length) : undefined;
    return agent !== undefined && agentEntries !== undefined ? (agentEntries.get(agent) ?? []) : (own.get(streamId) ?? []);
  };
  const streams = () => seed.streams.map((s) => summarize(s, entriesOf(s.streamId)));
  const stream = (id: string) => {
    const s = streams().find((x) => x.streamId === id);
    if (s === undefined) throw new ConnectError("stream not found", Code.NotFound);
    return s;
  };
  return {
    listStreams: (req) => {
      const all = streams();
      const size = req.pageSize > 0 ? Math.min(req.pageSize, 1000) : 100;
      const from = Number(req.pageToken || "0");
      return { streams: all.slice(from, from + size), nextPageToken: from + size < all.length ? String(from + size) : "" };
    },
    queryLedger: (req) => {
      const wanted = req.agentId !== "" ? [`agent:${req.agentId}`] : req.streamIds;
      const one = wanted.length === 1;
      const hits = seed.streams
        .flatMap((s) => entriesOf(s.streamId))
        .filter((e) => matches(e, req, wanted))
        .sort((a, b) => (one ? Number(a.seq - b.seq) : a.ts.localeCompare(b.ts) || a.streamId.localeCompare(b.streamId) || Number(a.seq - b.seq)));
      if (req.order === Order.DESC) hits.reverse();
      const size = req.pageSize > 0 ? Math.min(req.pageSize, 1000) : 100;
      const from = Number(req.pageToken || "0");
      return { entries: hits.slice(from, from + size), nextPageToken: from + size < hits.length ? String(from + size) : "" };
    },
    getCheckpoint: (req) => ({ checkpoint: demoCheckpoint(stream(req.streamId), now) }),
    verifyRange: (req) => {
      const s = stream(req.streamId);
      const to = req.toSeq > 0n ? req.toSeq : s.lastSeq;
      const from = req.fromSeq > 0n ? req.fromSeq : s.firstSeq;
      return { report: { valid: true, findings: [], entriesChecked: to - from + 1n, checkpointsChecked: to / 1000n } };
    },
  };
}
