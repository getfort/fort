// Every list RPC here returns pages (design/06 §2). Lists are read 25 pages at a time and keep
// the continuation token, so "Load more" reaches every row however many there are.
import { useCallback, useEffect, useRef, useState } from "react";

import { type FortError, toFortError } from "../../api/errors.js";

/** One page: its rows and the token for the next ("" when there is none). */
interface Page<T> {
  readonly items: readonly T[];
  readonly next: string;
}

/** Fetches one page after `token` ("" for the first). */
export type FetchPage<T> = (token: string, signal: AbortSignal) => Promise<Page<T>>;

const PAGE_SIZE = 200;
const BATCH_PAGES = 25;

/** The page size every list asks for. */
export const pageSize = PAGE_SIZE;

/** Reads up to `pages` pages starting at `token`; returns the rows and where to continue.
 *  @internal (tests) */
export async function listAll<T>(fetchPage: FetchPage<T>, signal: AbortSignal, token = "", pages = BATCH_PAGES): Promise<Page<T>> {
  const items: T[] = [];
  let next = token;
  for (let i = 0; i < pages; i++) {
    const page = await fetchPage(next, signal);
    items.push(...page.items);
    next = page.next;
    if (next === "") break;
  }
  return { items, next };
}

/** A paged list's state. `more` is true while rows remain beyond what is loaded. */
export interface PagedList<T> {
  readonly rows: readonly T[] | undefined;
  readonly error: FortError | undefined;
  readonly more: boolean;
  readonly loading: boolean;
  readonly loadMore: () => void;
}

/** Loads a list whenever `key` changes, and again (keeping the rows on screen) when `refresh`
 *  changes; `loadMore` continues from the kept token. Results are stored with the key they
 *  belong to, so a previous key's rows are never shown for this one. */
export function usePagedList<T>(key: string, fetchPage: FetchPage<T>, refresh = 0): PagedList<T> {
  const [data, setData] = useState<{ readonly key: string; readonly rows: readonly T[]; readonly next: string } | undefined>(undefined);
  const [failure, setFailure] = useState<{ readonly key: string; readonly error: FortError } | undefined>(undefined);
  // The continuation in flight, by list key, refresh generation and starting token. A list that
  // moved on (a new key, a refresh that aborted it) no longer matches it, so its Load more is
  // never left disabled, even when the refreshed list ends at the same token.
  const [moreFrom, setMoreFrom] = useState<{ readonly key: string; readonly refresh: number; readonly from: string } | undefined>(undefined);
  const latest = useRef(fetchPage);
  const more = useRef<AbortController | null>(null);
  useEffect(() => {
    latest.current = fetchPage;
  });
  useEffect(() => {
    const ctl = new AbortController();
    listAll(latest.current, ctl.signal).then(
      (page) => {
        if (ctl.signal.aborted) return;
        setData({ key, rows: page.items, next: page.next });
        setFailure(undefined);
      },
      (e: unknown) => {
        if (!ctl.signal.aborted) setFailure({ key, error: toFortError(e) });
      },
    );
    return () => {
      ctl.abort();
      more.current?.abort();
    };
  }, [key, refresh]);
  const current = data?.key === key ? data : undefined;
  const loadMore = useCallback(() => {
    if (current === undefined || current.next === "") return;
    more.current?.abort();
    const ctl = new AbortController();
    more.current = ctl;
    const from = current.next;
    setMoreFrom({ key, refresh, from });
    listAll(latest.current, ctl.signal, from).then(
      (page) => {
        if (ctl.signal.aborted) return;
        setData({ key, rows: [...current.rows, ...page.items], next: page.next });
        setFailure(undefined);
        setMoreFrom(undefined);
      },
      (e: unknown) => {
        if (ctl.signal.aborted) return;
        setFailure({ key, error: toFortError(e) });
        setMoreFrom(undefined);
      },
    );
  }, [current, key, refresh]);
  const moreLoading = moreFrom !== undefined && moreFrom.key === key && moreFrom.refresh === refresh && moreFrom.from === current?.next;
  return {
    rows: current?.rows,
    error: failure?.key === key ? failure.error : undefined,
    more: current !== undefined && current.next !== "",
    loading: current === undefined || moreLoading,
    loadMore,
  };
}
