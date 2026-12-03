import type { ReactNode } from "react";

import { useClient } from "../../api/clients.js";
import { describe } from "../../api/errors.js";
import { useRpc } from "../../api/useRpc.js";
import { Card, DecisionDot, Icon, MonoId } from "../../design/index.js";
import { ErrorCode } from "../../gen/fort/v1/common_pb.js";
import { LedgerService } from "../../gen/fort/v1/ledger_service_pb.js";
import { type ParsedEntry, short, summary } from "./entry.js";
import { streamLabel } from "./names.js";
import { readCheckpoint } from "./verify.js";

function Row({ label, children }: { readonly label: string; readonly children: ReactNode }) {
  return (
    <div className="ledger-fact">
      <dt>{label}</dt>
      <dd>{children}</dd>
    </div>
  );
}

const list = (ids: readonly string[]) => (ids.length === 0 ? "—" : ids.join(", "));

/** Whether a signed checkpoint covers the entry (design/04 §3.4). */
function Coverage({ entry }: { readonly entry: ParsedEntry["entry"] }) {
  const ledger = useClient(LedgerService);
  const res = useRpc(`checkpoint:${entry.streamId}:${String(entry.seq)}`, async (signal) => ({
    stream: entry.streamId,
    answer: await ledger.getCheckpoint({ streamId: entry.streamId, seq: 0n }, { signal }),
  }));
  // Only this stream's own checkpoint counts; an earlier stream's answer may still be held.
  const mine = res.data?.stream === entry.streamId ? res.data.answer : undefined;
  const signed = mine?.checkpoint;
  const cp = signed ? readCheckpoint(signed.checkpointJson, signed.keyId) : undefined;
  // NOT_FOUND: the stream has no checkpoint yet. Any other failure leaves coverage unknown.
  if (res.error !== undefined && res.error.code !== ErrorCode.NOT_FOUND) {
    return <p className="ledger-coverage ledger-coverage--error">Couldn't read this stream's checkpoint: {describe(res.error)}</p>;
  }
  if (mine === undefined && res.error === undefined) return <p className="ledger-coverage">Checking signed checkpoints…</p>;
  if (signed !== undefined && cp === undefined) {
    return <p className="ledger-coverage ledger-coverage--error">This stream's latest checkpoint could not be read, so coverage is unknown.</p>;
  }
  if (cp === undefined || cp.seq < entry.seq) {
    return (
      <p className="ledger-coverage ledger-coverage--pending">
        Not yet covered by a signed checkpoint. Fort signs one every 1,000 entries or 60 seconds.
      </p>
    );
  }
  return (
    <p className="ledger-coverage ledger-coverage--ok">
      <Icon name="shield" size={14} /> Covered by signed checkpoint #{Number(cp.seq).toLocaleString("en-US")} · key{" "}
      <MonoId value={cp.keyId} prefix={24} /> {cp.ts !== "" ? `· ${cp.ts.replace("T", " ").slice(0, 19)} UTC` : ""}
    </p>
  );
}

/** One entry's evidence (design/17 §3.7): fields, actor, decision record, payload, checkpoint. */
export function EntryDetail({ parsed, names }: { readonly parsed: ParsedEntry | undefined; readonly names: ReadonlyMap<string, string> }) {
  if (parsed === undefined) {
    return (
      <Card title="Evidence">
        <p className="ledger-muted">Select an entry to see who did what, which policy decided it, and the checkpoint that signs it.</p>
      </Card>
    );
  }
  const { entry, decision } = parsed;
  return (
    <Card title="Evidence" subtitle={`${streamLabel(entry.streamId, names)} #${Number(entry.seq).toLocaleString("en-US")}`}>
      <p className="ledger-detail__kind">
        <span className="ledger-mono">{entry.kind}</span> <span className="ledger-detail__summary">{summary(parsed)}</span>
      </p>
      <dl className="ledger-facts">
        <Row label="Time">{entry.ts.replace("T", " ").replace("Z", " UTC")}</Row>
        <Row label="By">{parsed.actor !== "" ? parsed.actor : "—"}</Row>
        <Row label="Stream">
          <span className="ledger-mono">{entry.streamId}</span>
        </Row>
        <Row label="Entry hash">
          <MonoId value={entry.hash} prefix={24} />
        </Row>
      </dl>
      {decision !== undefined && (
        <>
          <h3 className="ledger-detail__head">Decision</h3>
          <dl className="ledger-facts">
            <Row label="Verdict">{decision.verdict !== undefined ? <DecisionDot decision={decision.verdict} /> : "—"}</Row>
            <Row label="Layer">{decision.layer}</Row>
            {decision.reasonCode !== "" && (
              <Row label="Reason">
                <MonoId value={decision.reasonCode} tone={decision.verdict === "deny" ? "deny" : "chip"} />
              </Row>
            )}
            <Row label="Rules">{list(decision.ruleIds)}</Row>
            <Row label="Bundle">
              <span className="ledger-mono">{short(decision.bundleHash)}</span> · {decision.engineId}
            </Row>
            {decision.callHash !== "" && (
              <Row label="Call hash">
                <MonoId value={decision.callHash} prefix={16} />
              </Row>
            )}
            {decision.grantHash !== "" && (
              <Row label="Grant hash">
                <MonoId value={decision.grantHash} prefix={16} />
              </Row>
            )}
            {decision.approvalIds.length > 0 && <Row label="Approvals">{list(decision.approvalIds)}</Row>}
            {decision.grantIds.length > 0 && <Row label="Grants">{list(decision.grantIds)}</Row>}
          </dl>
        </>
      )}
      <h3 className="ledger-detail__head">Payload</h3>
      {parsed.core === undefined ? (
        <p className="ledger-muted">This entry's JSON could not be read.</p>
      ) : (
        <pre className="ledger-payload">{JSON.stringify(parsed.payload, null, 2)}</pre>
      )}
      {entry.bodyElided && (
        <p className="ledger-muted">
          The event body is left out here, so this entry can't be hash-checked in the browser. Export it and run{" "}
          <code>fort ledger verify</code> to check it offline.
        </p>
      )}
      <Coverage key={`${entry.streamId}:${String(entry.seq)}`} entry={entry} />
    </Card>
  );
}
