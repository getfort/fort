import { useState } from "react";

import { Button, Card, type Column, DecisionDot, Table } from "../../design/index.js";
import type { StreamSummary } from "../../gen/fort/v1/ledger_service_pb.js";
import { KINDS, type ParsedEntry, summary } from "./entry.js";
import { streamLabel } from "./names.js";
import { type Filters, NO_FILTERS } from "./query.js";

/** `2026-11-03T12:04:11.000Z` → `11-03 12:04:11`. */
const when = (ts: string) => ts.replace("T", " ").slice(5, 19);

function Field(props: { readonly label: string; readonly value: string; readonly onChange: (v: string) => void; readonly type?: string; readonly list?: string; readonly mono?: boolean }) {
  return (
    <label className="ledger-filter">
      <span className="ledger-filter__label">{props.label}</span>
      <input
        className={`ledger-filter__input${props.mono === true ? " ledger-filter__input--mono" : ""}`}
        type={props.type ?? "text"}
        value={props.value}
        {...(props.list !== undefined ? { list: props.list } : {})}
        onChange={(e) => {
          props.onChange(e.target.value);
        }}
      />
    </label>
  );
}

/** The query filters (design/17 §3.7) and the entries they find, newest first. */
export function Entries(props: {
  readonly filters: Filters;
  readonly onSearch: (f: Filters) => void;
  readonly streams: readonly StreamSummary[];
  readonly names: ReadonlyMap<string, string>;
  readonly entries: readonly ParsedEntry[];
  readonly loading: boolean;
  readonly more: boolean;
  readonly onMore: () => void;
  readonly selected: ParsedEntry | undefined;
  readonly onSelect: (e: ParsedEntry) => void;
}) {
  const [draft, setDraft] = useState(props.filters);
  const [shown, setShown] = useState(props.filters);
  // Filters set from outside (a stream row, the URL) replace the draft.
  if (props.filters !== shown) {
    setShown(props.filters);
    setDraft(props.filters);
  }
  const set = (k: keyof Filters) => (v: string) => {
    setDraft((d) => ({ ...d, [k]: v }));
  };
  const columns: readonly Column<ParsedEntry>[] = [
    {
      key: "time",
      header: "Time (UTC)",
      render: (p) => (
        <span className="ledger-time">
          <span className="ledger-num">{when(p.entry.ts).slice(6)}</span>
          <span className="ledger-time__date">{when(p.entry.ts).slice(0, 5)}</span>
        </span>
      ),
    },
    {
      key: "stream",
      header: "Stream",
      render: (p) => (
        <span className="ledger-entry-stream">
          <span>{streamLabel(p.entry.streamId, props.names)}</span>
          <span className="ledger-entry-stream__seq">#{Number(p.entry.seq).toLocaleString("en-US")}</span>
        </span>
      ),
    },
    {
      key: "kind",
      header: "Kind",
      render: (p) => (
        <span className="ledger-kind">
          {p.decision?.verdict !== undefined && <DecisionDot decision={p.decision.verdict} />}
          <span className="ledger-mono">{p.entry.kind}</span>
        </span>
      ),
    },
    { key: "summary", header: "Summary", render: (p) => <span className="ledger-summary">{summary(p)}</span> },
  ];
  return (
    <Card title="Entries" subtitle="newest first · bodies never fetched" flush>
      <form
        className="ledger-filters"
        onSubmit={(e) => {
          e.preventDefault();
          props.onSearch(draft);
        }}
      >
        <label className="ledger-filter">
          <span className="ledger-filter__label">Stream</span>
          <select
            className="ledger-filter__input"
            value={draft.stream}
            onChange={(e) => {
              set("stream")(e.target.value);
            }}
          >
            <option value="">All readable streams</option>
            {props.streams.map((s) => (
              <option key={s.streamId} value={s.streamId}>
                {streamLabel(s.streamId, props.names)}
              </option>
            ))}
          </select>
        </label>
        <Field label="Kind" value={draft.kind} onChange={set("kind")} list="ledger-kinds" mono />
        <datalist id="ledger-kinds">
          {KINDS.map((k) => (
            <option key={k} value={k} />
          ))}
        </datalist>
        <Field label="From (UTC)" type="datetime-local" value={draft.from} onChange={set("from")} />
        <Field label="To (UTC)" type="datetime-local" value={draft.to} onChange={set("to")} />
        <Field label="Approval" value={draft.approval} onChange={set("approval")} mono />
        <Field label="Reason code" value={draft.reason} onChange={set("reason")} mono />
        <div className="ledger-filters__actions">
          <Button type="submit" variant="primary" size="sm">
            Search
          </Button>
          <Button
            size="sm"
            variant="ghost"
            onClick={() => {
              props.onSearch(NO_FILTERS);
            }}
          >
            Clear
          </Button>
        </div>
      </form>
      <div className="ledger-entries">
        <Table
          columns={columns}
          rows={props.entries}
          rowKey={(p) => `${p.entry.streamId}:${String(p.entry.seq)}`}
          onRowClick={props.onSelect}
          empty={props.loading ? "Loading…" : "No entries match these filters."}
          caption="Entries"
        />
      </div>
      {props.more && (
        <div className="ledger-more">
          <Button size="sm" disabled={props.loading} onClick={props.onMore}>
            {props.loading ? "Loading…" : "Load more"}
          </Button>
        </div>
      )}
    </Card>
  );
}
