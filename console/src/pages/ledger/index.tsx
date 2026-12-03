// Ledger (design/17 §2.4, §3.7): streams, the filtered query (no bodies), one entry's evidence
// with its checkpoint, online verification, and the export command.
import "./ledger.css";

import { useState } from "react";
import { useLocation } from "react-router";

import { useClient } from "../../api/clients.js";
import { useRpc } from "../../api/useRpc.js";
import { describe, type FortError, toFortError } from "../../api/errors.js";
import { Card, Notice } from "../../design/index.js";
import { LedgerService } from "../../gen/fort/v1/ledger_service_pb.js";
import { Entries } from "./Entries.js";
import { parseEntry, type ParsedEntry } from "./entry.js";
import { EntryDetail } from "./EntryDetail.js";
import { useAgentNames } from "./names.js";
import { exportCommands, type Filters, fromSearch, toRequest } from "./query.js";
import { Streams } from "./Streams.js";
import { useStreams } from "./streamList.js";
import { useVerify } from "./verify.js";

interface More {
  /** The first page these pages follow: pages loaded after another first page don't count. */
  readonly after: object | undefined;
  readonly entries: readonly ParsedEntry[];
  /** The next page token after the loaded pages; `undefined` until "Load more". */
  readonly next: string | undefined;
  readonly loading: boolean;
  readonly error: FortError | undefined;
}

const NONE: More = { after: undefined, entries: [], next: undefined, loading: false, error: undefined };

/** The query's first page for `filters` (run again for every `search`), and further pages on demand. */
function useEntries(filters: Filters, search: number) {
  const ledger = useClient(LedgerService);
  // Each Search runs the query again, also with unchanged filters (new entries, a retry).
  const key = `${String(search)}:${JSON.stringify(filters)}`;
  // Tagged with its key: useRpc keeps the previous answer while the next one loads.
  // Errors are tagged too, so an earlier query's error never shows for this one.
  const first = useRpc(`entries:${key}`, async (signal) => {
    try {
      return { key, page: await ledger.queryLedger(toRequest(filters), { signal }), error: undefined };
    } catch (e) {
      return { key, page: undefined, error: toFortError(e) };
    }
  });
  const answer = first.data?.key === key ? first.data : undefined;
  const page = answer?.page;
  const failed = answer?.error !== undefined;
  const [more, setMore] = useState<More>(NONE);
  // `answer` is the same object until this query's first page is replaced.
  const mine = page !== undefined && more.after === answer ? more : NONE;
  const next = page === undefined ? "" : (mine.next ?? page.nextPageToken);
  const loadMore = () => {
    if (page === undefined || next === "") return;
    setMore({ ...mine, after: answer, loading: true, error: undefined });
    ledger.queryLedger(toRequest(filters, next)).then(
      (res) => {
        setMore((m) => (m.after !== answer ? m : { ...m, entries: [...m.entries, ...res.entries.map(parseEntry)], next: res.nextPageToken, loading: false, error: undefined }));
      },
      (e: unknown) => {
        setMore((m) => (m.after !== answer ? m : { ...m, loading: false, error: toFortError(e) }));
      },
    );
  };
  return {
    entries: page === undefined ? [] : [...page.entries.map(parseEntry), ...mine.entries],
    next,
    loading: (page === undefined && !failed) || mine.loading,
    error: answer?.error ?? mine.error,
    more: loadMore,
  };
}

/** Ledger (design/17 §3.7). */
export default function Page() {
  // useLocation, not useSearchParams: the latter brings a URL into the bundle (CON-005 scan).
  const { search: query } = useLocation();
  const [filters, setFilters] = useState<Filters>(() => fromSearch(new URLSearchParams(query)));
  const [selected, setSelected] = useState<ParsedEntry>();
  const [searches, setSearches] = useState(0);
  const streams = useStreams(0);
  const names = useAgentNames();
  const verify = useVerify();
  const entries = useEntries(filters, searches);
  const all = streams.data ?? [];
  const [cmd, check] = exportCommands(filters);

  const search = (f: Filters) => {
    setFilters(f);
    setSearches((n) => n + 1);
    setSelected(undefined);
  };

  return (
    <div className="fort-page ledger">
      <header className="ledger__head">
        <p className="ledger__eyebrow">Ledger · evidence</p>
        <h1>Ledger</h1>
        <p className="ledger__lede">
          Every decision, approval and change Fort makes is written here first, hash-chained per stream and signed at checkpoints.
        </p>
      </header>

      {streams.error !== undefined && <Notice tone="error">{describe(streams.error)}</Notice>}
      {entries.error !== undefined && <Notice tone="error">{describe(entries.error)}</Notice>}

      <div className="ledger__grid">
        <Entries
          filters={filters}
          onSearch={search}
          streams={all}
          names={names}
          entries={entries.entries}
          loading={entries.loading}
          more={entries.next !== ""}
          onMore={entries.more}
          selected={selected}
          onSelect={setSelected}
        />
        <EntryDetail parsed={selected} names={names} />
      </div>

      <Streams
        streams={all}
        names={names}
        results={verify.results}
        busy={verify.busy}
        onVerify={(ids) => void verify.run(ids)}
        onPick={(stream) => {
          search({ ...filters, stream, agent: "" });
        }}
      />

      <Card title="Export for an auditor" subtitle="offline verification needs no Fort server">
        <p className="ledger-muted">Export these entries with their signed checkpoints, then verify them anywhere with the same binary:</p>
        <pre className="ledger-cli">
          {cmd}
          {"\n"}
          {check}
        </pre>
      </Card>
    </div>
  );
}
