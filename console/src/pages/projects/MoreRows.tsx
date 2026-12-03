// "Load more" under a paged list (listAll.ts): shown while rows remain beyond what is loaded.
import { Button } from "../../design/index.js";
import type { PagedList } from "./listAll.js";

export function MoreRows<T>({ list, noun }: { readonly list: PagedList<T>; readonly noun: string }) {
  if (!list.more) return null;
  return (
    <div className="fort-ptp-more">
      <span className="fort-ptp-muted">{`Showing ${String(list.rows?.length ?? 0)} ${noun} so far.`}</span>
      <Button size="sm" disabled={list.loading} onClick={list.loadMore}>
        Load more
      </Button>
    </div>
  );
}
