// Every pending approval, page by page: the stop dialog's "will be refused" count and the
// Overview's next expiry must not stop at the first page.
import type { Client } from "@connectrpc/connect";

import { type Approval, ApprovalService, ApprovalState } from "../../gen/fort/v1/approval_service_pb.js";

const PAGE_SIZE = 100;
const MAX_PAGES = 50;

/** The pending approvals; `complete` is false when the page cap was reached. */
export interface PendingApprovals {
  readonly approvals: readonly Approval[];
  readonly complete: boolean;
}

/** Follows `next_page_token` to the end, at most `maxPages` pages (default 50), for approvals in
 *  `states` (default pending). `agentId` uses the server's filter. */
export async function listAllPending(
  client: Client<typeof ApprovalService>,
  { agentId = "", states = [ApprovalState.PENDING], maxPages = MAX_PAGES }: { readonly agentId?: string; readonly states?: ApprovalState[]; readonly maxPages?: number },
  signal: AbortSignal,
): Promise<PendingApprovals> {
  const approvals: Approval[] = [];
  let pageToken = "";
  for (let page = 0; page < maxPages; page += 1) {
    const res = await client.listApprovals(
      { states, agentId, pageSize: PAGE_SIZE, pageToken },
      { signal },
    );
    // The server filters by agent; filtering again here keeps a server (or demo) that ignores
    // `agent_id` from inflating the count.
    approvals.push(...(agentId === "" ? res.approvals : res.approvals.filter((a) => a.agentId === agentId)));
    if (res.nextPageToken === "") return { approvals, complete: true };
    pageToken = res.nextPageToken;
  }
  return { approvals, complete: false };
}
