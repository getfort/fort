// Follows `next_page_token` to the end of a list, so a table never silently shows only page one.

/** One page as the list RPCs return it. */
export interface Page<T> {
  readonly items: readonly T[];
  readonly next: string;
}

/** Every item read, and whether the list ended before the cap. */
export interface Paged<T> {
  readonly items: readonly T[];
  readonly complete: boolean;
}

const PAGE_SIZE = 500;
const MAX_PAGES = 50;

/** Reads pages of `PAGE_SIZE` until the token is empty, at most 50 pages. */
export async function listAll<T>(fetchPage: (pageToken: string, pageSize: number) => Promise<Page<T>>): Promise<Paged<T>> {
  const items: T[] = [];
  let token = "";
  for (let page = 0; page < MAX_PAGES; page += 1) {
    const res = await fetchPage(token, PAGE_SIZE);
    items.push(...res.items);
    token = res.next;
    if (token === "") return { items, complete: true };
  }
  return { items, complete: false };
}

/** The table note for a capped list. */
export function cappedNote(list: Paged<unknown> | undefined): string | undefined {
  return list !== undefined && !list.complete ? `First ${String(list.items.length)} shown.` : undefined;
}
