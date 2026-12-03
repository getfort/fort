import { describe } from "../../api/errors.js";
import { Button, Card, type Column, Pill, Table } from "../../design/index.js";
import type { StreamSummary } from "../../gen/fort/v1/ledger_service_pb.js";
import { short } from "./entry.js";
import { streamLabel } from "./names.js";
import type { Verification } from "./verify.js";

const n = (v: bigint) => Number(v).toLocaleString("en-US");

/** A stream's verification, as a pill and a line. */
function Verified({ v }: { readonly v: Verification }) {
  if (v.state === "running") return <Pill tone="neutral" dot="ring">checking…</Pill>;
  if (v.state === "error") return <span className="ledger-verify ledger-verify--error">{describe(v.error)}</span>;
  const { report, checkpoint } = v;
  return (
    <span className="ledger-verify">
      {report.valid ? <Pill tone="allow">intact</Pill> : <Pill tone="deny">findings</Pill>}
      <span className="ledger-verify__line">
        {n(report.entriesChecked)} entries · {checkpoint ? `to checkpoint #${n(checkpoint.seq)}` : "no signed checkpoint yet"}
      </span>
    </span>
  );
}

/** The streams table (design/17 §3.7): heads, checkpoints, loss, and verification. */
export function Streams(props: {
  readonly streams: readonly StreamSummary[];
  readonly names: ReadonlyMap<string, string>;
  readonly results: ReadonlyMap<string, Verification>;
  readonly busy: boolean;
  readonly onVerify: (streams: readonly string[]) => void;
  readonly onPick: (stream: string) => void;
}) {
  const columns: readonly Column<StreamSummary>[] = [
    {
      key: "stream",
      header: "Stream",
      render: (s) => (
        <span className="ledger-stream">
          <span className="ledger-stream__name">{streamLabel(s.streamId, props.names)}</span>
          {props.names.has(s.streamId) && <span className="ledger-stream__id">{s.streamId}</span>}
        </span>
      ),
    },
    { key: "entries", header: "Entries", render: (s) => <span className="ledger-num">#{n(s.firstSeq)}–#{n(s.lastSeq)}</span> },
    { key: "head", header: "Head", render: (s) => <span className="ledger-mono">{short(s.headHash)}</span> },
    { key: "last", header: "Last entry (UTC)", render: (s) => <span className="ledger-num">{s.lastTs.replace("T", " ").slice(5, 19)}</span> },
    { key: "checkpoint", header: "Checkpoint", render: (s) => <span className="ledger-num">#{n(s.lastCheckpointSeq)}</span> },
    {
      key: "loss",
      header: "Loss",
      render: (s) => (s.lossRecords > 0n ? <Pill tone="ask">{`${n(s.lossRecords)} lost`}</Pill> : <span className="ledger-muted">none</span>),
    },
    {
      key: "verified",
      header: "Verified",
      render: (s) => {
        const v = props.results.get(s.streamId);
        if (v !== undefined) return <Verified v={v} />;
        return (
          <Button
            variant="ghost"
            size="sm"
            disabled={props.busy}
            aria-label={`Verify ${streamLabel(s.streamId, props.names)}`}
            onClick={(e) => {
              // The row itself filters by the stream; this button only verifies it.
              e.stopPropagation();
              props.onVerify([s.streamId]);
            }}
          >
            Verify
          </Button>
        );
      },
    },
  ];
  const findings = [...props.results.entries()].flatMap(([stream, v]) =>
    v.state === "done" ? v.report.findings.map((f, i) => ({ key: `${stream}:${i}`, stream, f })) : [],
  );
  return (
    <Card
      title="Streams"
      subtitle={`${props.streams.length} readable · hash-chained, signed checkpoints`}
      action={
        <Button
          variant="primary"
          size="sm"
          disabled={props.busy || props.streams.length === 0}
          onClick={() => {
            props.onVerify(props.streams.map((s) => s.streamId));
          }}
        >
          {props.busy ? "Verifying…" : "Verify all readable streams"}
        </Button>
      }
      flush
    >
      <Table columns={columns} rows={props.streams} rowKey={(s) => s.streamId} onRowClick={(s) => { props.onPick(s.streamId); }} empty="No readable streams." caption="Streams" />
      {findings.length > 0 && (
        <ul className="ledger-findings" aria-label="Verification findings">
          {findings.map(({ key, stream, f }) => (
            <li key={key} className={`ledger-finding ledger-finding--${f.severity === "error" ? "error" : "warn"}`}>
              <span className="ledger-mono">{f.code}</span> <span>{streamLabel(stream, props.names)}</span> #{n(f.seq)} · {f.detail}
            </li>
          ))}
        </ul>
      )}
    </Card>
  );
}
