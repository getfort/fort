import { timestampMs } from "@bufbuild/protobuf/wkt";
import { type Client, Code, ConnectError } from "@connectrpc/connect";
import { type ReactNode, useEffect, useState } from "react";

import { useClient } from "../../api/clients.js";
import { type FortError, toFortError } from "../../api/errors.js";
import { type RpcState, useRpc } from "../../api/useRpc.js";
import { Icon, type IconName, MonoId } from "../../design/index.js";
import { ErrorCode } from "../../gen/fort/v1/common_pb.js";
import { LedgerService, type StreamSummary } from "../../gen/fort/v1/ledger_service_pb.js";
import { type GetActiveBundleResponse, PolicyService } from "../../gen/fort/v1/policy_service_pb.js";
import { SystemService } from "../../gen/fort/v1/system_service_pb.js";
import { formatAgo } from "../agents/detail.js";

function Cell({ icon, tone, title, children }: { readonly icon: IconName; readonly tone: "ok" | "warn" | "bad"; readonly title: ReactNode; readonly children: ReactNode }) {
  return (
    <div className="fort-strip__cell">
      <span className={`fort-strip__icon fort-strip__icon--${tone}`} aria-hidden="true"><Icon name={icon} /></span>
      <div className="fort-strip__text">
        <div className="fort-strip__title">{title}</div>
        <div className="fort-strip__sub">{children}</div>
      </div>
    </div>
  );
}

const STREAM_PAGES = 50;

const EMPTY_BUNDLE: RpcState<GetActiveBundleResponse> = { data: undefined, error: undefined };

async function readActiveBundle(client: Client<typeof PolicyService>, signal: AbortSignal): Promise<GetActiveBundleResponse> {
  const response = await client.getActiveBundle({}, { signal });
  // A default/empty response establishes neither an active bundle nor its absence.
  if (response.bundleHash.trim() === "") throw new ConnectError("", Code.Internal);
  return response;
}

/** Keep content through refresh, but never carry a result across replacement clients. */
function useBundleRead(client: Client<typeof PolicyService>, refresh: string): RpcState<GetActiveBundleResponse> {
  const [state, setState] = useState({ client, result: EMPTY_BUNDLE });
  // Reset before rendering a different client's result, including A → B → A while B loads.
  if (state.client !== client) setState({ client, result: EMPTY_BUNDLE });
  useEffect(() => {
    const abort = new AbortController();
    void readActiveBundle(client, abort.signal).then(
      (data) => {
        if (!abort.signal.aborted) setState({ client, result: { data, error: undefined } });
      },
      (error: unknown) => {
        if (!abort.signal.aborted) setState({ client, result: { data: undefined, error: toFortError(error) } });
      },
    );
    return () => { abort.abort(); };
  }, [client, refresh]);
  return state.client === client ? state.result : EMPTY_BUNDLE;
}

function isAbsentBundle(error: FortError): boolean {
  return error.grpcCode === Code.NotFound && error.code === ErrorCode.NOT_FOUND;
}

/** Every stream summary, following `next_page_token`; `complete` is false past the page cap. */
async function listAllStreams(client: Client<typeof LedgerService>, signal: AbortSignal): Promise<{ streams: StreamSummary[]; complete: boolean }> {
  const streams: StreamSummary[] = [];
  let pageToken = "";
  for (let page = 0; page < STREAM_PAGES; page += 1) {
    const res = await client.listStreams({ pageSize: 1000, pageToken }, { signal });
    streams.push(...res.streams);
    if (res.nextPageToken === "") return { streams, complete: true };
    pageToken = res.nextPageToken;
  }
  return { streams, complete: false };
}

/** Runtime, ledger and active bundle, in three cells (overview.png). */
export function StatusStrip({ now, refresh }: { readonly now: number; readonly refresh: string }) {
  const system = useClient(SystemService);
  const ledger = useClient(LedgerService);
  const policy = useClient(PolicyService);
  const runtime = useRpc(`runtime:${refresh}`, (signal) => system.getRuntimeInfo({}, { signal }));
  const streams = useRpc(`streams:${refresh}`, (signal) => listAllStreams(ledger, signal));
  const bundle = useBundleRead(policy, refresh);

  const rt = runtime.data;
  const rtDetail = rt ? [rt.gatewayVersion !== "" ? `OpenShell gateway v${rt.gatewayVersion}` : "", rt.computeDriver].filter(Boolean).join(" · ") : "";
  const list = streams.data?.streams ?? [];
  const complete = streams.data?.complete ?? true;
  const lossy = list.filter((s) => s.lossRecords > 0n).length;
  const checkpoint = list.reduce((max, s) => (s.lastCheckpointSeq > max ? s.lastCheckpointSeq : max), 0n);
  const b = bundle.data;

  return (
    <section className="fort-strip" aria-label="Status">
      {runtime.error ? (
        <Cell icon="link" tone="bad" title="Runtime status unavailable">{runtime.error.message}</Cell>
      ) : (
        <Cell
          icon="link"
          tone={!rt ? "ok" : !rt.connected ? "bad" : rt.governed ? "ok" : "warn"}
          title={!rt ? "Runtime…" : !rt.connected ? "Runtime disconnected" : rt.governed ? "Runtime connected · governed" : "Runtime connected · NOT governed"}
        >
          {rt && !rt.connected && rt.lastError !== "" ? rt.lastError : rtDetail}
        </Cell>
      )}
      <Cell
        icon="shield"
        tone={streams.error || lossy > 0 ? "warn" : "ok"}
        title={streams.error ? "Ledger status unavailable" : `Ledger · ${complete ? "" : "at least "}${list.length} ${list.length === 1 ? "stream" : "streams"}`}
      >
        {streams.error
          ? streams.error.message
          : `${lossy > 0 ? `${lossy} with loss records` : complete ? "no loss records" : "loss records not checked past these"}${checkpoint > 0n ? ` · checkpoint #${checkpoint.toLocaleString("en-US")}` : ""}`}
      </Cell>
      <Cell
        icon="file"
        tone={b ? "ok" : "warn"}
        title={b ? <>Active bundle <MonoId value={b.bundleHash} prefix={12} /></> : bundle.error ? isAbsentBundle(bundle.error) ? "No active bundle" : "Active bundle status unavailable" : "Active bundle…"}
      >
        {b
          ? [
              b.appliedBy ? `Applied by ${b.appliedBy.display}` : "Applied",
              b.appliedTime ? formatAgo(now - timestampMs(b.appliedTime)) : "",
              b.engineId,
            ].filter(Boolean).join(" · ")
          : bundle.error?.message}
      </Cell>
    </section>
  );
}
