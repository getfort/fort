// Online verification (design/04 §3.12, design/17 §3.7). Each stream's latest signed checkpoint
// is read first, and `VerifyRange` checks exactly up to it, so the report names the checkpoint
// it was checked against and never a later one. A stream with no checkpoint yet is checked to
// its head and says so.
import { useCallback, useRef, useState } from "react";

import { useSessionLifetime, useClient } from "../../api/clients.js";
import { type FortError, toFortError } from "../../api/errors.js";
import { ErrorCode } from "../../gen/fort/v1/common_pb.js";
import { LedgerService, type VerifyReport } from "../../gen/fort/v1/ledger_service_pb.js";

/** The checkpoint body fields the page shows (design/04 §3.4). */
export interface Checkpoint {
  readonly seq: bigint;
  readonly keyId: string;
  readonly ts: string;
  readonly headHash: string;
}

/** One stream's verification. */
export type Verification =
  | { readonly state: "running" }
  | { readonly state: "done"; readonly report: VerifyReport; readonly checkpoint: Checkpoint | undefined }
  | { readonly state: "error"; readonly error: FortError };

/** Reads a `checkpoint_json` (design/04 §3.4 `CheckpointBody`); `undefined` when unreadable. */
export function readCheckpoint(json: string, keyId: string): Checkpoint | undefined {
  try {
    const body = JSON.parse(json) as Record<string, unknown>;
    const seq = body["seq"];
    if (typeof seq !== "number" && typeof seq !== "string") return undefined;
    const ts = body["ts"];
    return {
      seq: BigInt(seq),
      keyId: typeof body["key_id"] === "string" ? body["key_id"] : keyId,
      ts: typeof ts === "string" ? ts : typeof ts === "number" ? new Date(ts).toISOString() : "",
      headHash: typeof body["head_hash"] === "string" ? body["head_hash"] : "",
    };
  } catch {
    return undefined;
  }
}

/** Verify one stream or several in turn; the results by stream id. */
export function useVerify() {
  const lifetime = useSessionLifetime();
  const ledger = useClient(LedgerService);
  const [results, setResults] = useState<ReadonlyMap<string, Verification>>(new Map());
  const [busy, setBusy] = useState(false);
  const running = useRef(false);

  const put = useCallback((stream: string, v: Verification) => {
    if (lifetime.isCurrent()) setResults((m) => new Map(m).set(stream, v));
  }, [lifetime]);

  const one = useCallback(
    async (stream: string) => {
      if (!lifetime.isCurrent()) return;
      put(stream, { state: "running" });
      try {
        let checkpoint: Checkpoint | undefined;
        try {
          const res = await ledger.getCheckpoint({ streamId: stream, seq: 0n });
          if (!lifetime.isCurrent()) return;
          const signed = res.checkpoint;
          checkpoint = signed ? readCheckpoint(signed.checkpointJson, signed.keyId) : undefined;
        } catch (e) {
          if (!lifetime.isCurrent()) return;
          if (toFortError(e).code !== ErrorCode.NOT_FOUND) throw e;
        }
        const res = await ledger.verifyRange({ streamId: stream, fromSeq: 0n, toSeq: checkpoint?.seq ?? 0n });
        if (res.report) put(stream, { state: "done", report: res.report, checkpoint });
        else put(stream, { state: "error", error: toFortError(new Error("no report")) });
      } catch (e) {
        put(stream, { state: "error", error: toFortError(e) });
      }
    },
    [ledger, lifetime, put],
  );

  const run = useCallback(
    async (streams: readonly string[]) => {
      if (!lifetime.isCurrent() || running.current) return;
      running.current = true;
      setBusy(true);
      try {
        for (const s of streams) { if (!lifetime.isCurrent()) return; await one(s); }
      } finally {
        if (lifetime.isCurrent()) { running.current = false; setBusy(false); }
      }
    },
    [one, lifetime],
  );

  return { results, busy, run };
}
