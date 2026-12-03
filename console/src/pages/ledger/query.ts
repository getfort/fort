// The Ledger page's filters (design/17 §3.7, design/04 §3.11): to and from the URL, to a
// `QueryLedgerRequest`, and to the `fort ledger export` command.
import { create } from "@bufbuild/protobuf";
import { timestampFromMs } from "@bufbuild/protobuf/wkt";

import { Order, type QueryLedgerRequest, QueryLedgerRequestSchema } from "../../gen/fort/v1/ledger_service_pb.js";

/** The query filters, as typed (times are `datetime-local` values in UTC). */
export interface Filters {
  readonly stream: string;
  readonly kind: string;
  readonly from: string;
  readonly to: string;
  readonly agent: string;
  readonly approval: string;
  readonly reason: string;
}

export const NO_FILTERS: Filters = { stream: "", kind: "", from: "", to: "", agent: "", approval: "", reason: "" };

const KEYS = Object.keys(NO_FILTERS) as (keyof Filters)[];

/** The filters a URL presets (`/ledger?stream=agent:…`, `?approval=…`). */
export function fromSearch(params: URLSearchParams): Filters {
  return Object.fromEntries(KEYS.map((k) => [k, params.get(k)?.trim() ?? ""])) as unknown as Filters;
}

/** A `datetime-local` value read as UTC, in ms; `undefined` when empty or invalid. */
function utcMs(local: string): number | undefined {
  if (local === "") return undefined;
  const ms = Date.parse(`${local}${local.length === 16 ? ":00" : ""}Z`);
  return Number.isNaN(ms) ? undefined : ms;
}

/** Newest first, 100 per page, never with bodies (design/17 §3.7). */
export function toRequest(f: Filters, pageToken = ""): QueryLedgerRequest {
  const from = utcMs(f.from);
  const to = utcMs(f.to);
  return create(QueryLedgerRequestSchema, {
    streamIds: f.stream !== "" ? [f.stream] : [],
    kinds: f.kind !== "" ? [f.kind] : [],
    ...(from !== undefined ? { fromTs: timestampFromMs(from) } : {}),
    ...(to !== undefined ? { toTs: timestampFromMs(to) } : {}),
    agentId: f.agent,
    approvalId: f.approval,
    reasonCode: f.reason,
    pageSize: 100,
    pageToken,
    order: Order.DESC,
    includeBody: false,
  });
}

/** Single-quoted for a POSIX shell. */
function quote(s: string): string {
  return /^[A-Za-z0-9_:./=-]+$/.test(s) ? s : `'${s.replaceAll("'", `'\\''`)}'`;
}

/** The CLI commands that export the filtered streams and verify them offline (design/04 §2.11). */
export function exportCommands(f: Filters): readonly string[] {
  const from = utcMs(f.from);
  const to = utcMs(f.to);
  const parts = ["fort ledger export"];
  if (f.stream !== "") parts.push(`--stream ${quote(f.stream)}`);
  else if (f.agent !== "") parts.push(`--stream ${quote(`agent:${f.agent}`)}`);
  if (from !== undefined) parts.push(`--since ${new Date(from).toISOString()}`);
  if (to !== undefined) parts.push(`--until ${new Date(to).toISOString()}`);
  parts.push("--out ./fort-ledger-export");
  return [parts.join(" "), "fort ledger verify ./fort-ledger-export"];
}
