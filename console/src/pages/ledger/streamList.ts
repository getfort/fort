// Every readable stream: `ListStreams` followed to its last page, so the table, the stream
// selector and "Verify all readable streams" never miss one.
import { useClient } from "../../api/clients.js";
import { useRpc } from "../../api/useRpc.js";
import { type ListStreamsResponse, LedgerService, type StreamSummary } from "../../gen/fort/v1/ledger_service_pb.js";

const MAX_PAGES = 100;

/** All streams the caller can read (a reload when `version` changes). */
export function useStreams(version: number) {
  const ledger = useClient(LedgerService);
  return useRpc(`streams:${version}`, async (signal): Promise<StreamSummary[]> => {
    const out: StreamSummary[] = [];
    let token = "";
    for (let page = 0; page < MAX_PAGES; page++) {
      const res: ListStreamsResponse = await ledger.listStreams({ pageSize: 1000, pageToken: token }, { signal });
      out.push(...res.streams);
      token = res.nextPageToken;
      if (token === "") break;
    }
    return out;
  });
}
