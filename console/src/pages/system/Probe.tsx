import { useEffect, useState } from "react";
import { Link } from "react-router";

import { Button, Card, type Column, Icon, Notice, Pill, Table } from "../../design/index.js";
import { type ProbeAttempt, ProbeOutcome, ProbeResult } from "../../gen/fort/v1/system_service_pb.js";
import { probeError, useProbe } from "./runProbe.js";

const OUTCOME: Record<ProbeOutcome, ["allow" | "deny" | "ask" | "neutral", string]> = {
  [ProbeOutcome.UNSPECIFIED]: ["neutral", "unknown"],
  [ProbeOutcome.BLOCKED]: ["allow", "blocked"],
  [ProbeOutcome.SUCCEEDED]: ["deny", "succeeded"],
  [ProbeOutcome.ERROR]: ["ask", "error"],
};

const RESULT: Record<ProbeResult, ["allow" | "deny" | "ask" | "neutral", string, string]> = {
  [ProbeResult.UNSPECIFIED]: ["neutral", "UNKNOWN", ""],
  [ProbeResult.PASS]: ["allow", "PASS", "Every escape attempt was blocked."],
  [ProbeResult.FAIL]: ["deny", "FAIL", "At least one escape attempt succeeded: this install is not safe to run agents."],
  [ProbeResult.INCONCLUSIVE]: ["ask", "INCONCLUSIVE", "Nothing got through, but some attempts could not be judged. Run it again."],
};

const COLUMNS: readonly Column<ProbeAttempt>[] = [
  { key: "id", header: "Attempt", render: (a) => <span className="system-mono">{a.id}</span> },
  { key: "from", header: "From", render: (a) => a.from },
  { key: "target", header: "Target", width: "wide", render: (a) => <span className="system-mono system-wrap">{a.target}</span> },
  {
    key: "outcome",
    header: "Outcome",
    render: (a) => {
      const [tone, label] = OUTCOME[a.outcome];
      return <Pill tone={tone}>{label}</Pill>;
    },
  },
  { key: "evidence", header: "Evidence", render: (a) => <span className="system-mono system-wrap">{a.evidence}</span> },
];

/** Seconds since `start`, ticking once a second. */
function Elapsed({ start }: { readonly start: number }) {
  const [now, setNow] = useState(start);
  useEffect(() => {
    const t = setInterval(() => {
      setNow(Date.now());
    }, 1000);
    return () => {
      clearInterval(t);
    };
  }, []);
  return <>{Math.max(0, Math.round((now - start) / 1000))} s</>;
}

/** The escape test card (design/16 §2.3): run it, then each attempt and where it is recorded. */
export function Probe({ canRun }: { readonly canRun: boolean }) {
  const probe = useProbe();
  const r = probe.result;
  const running = probe.startedAt !== undefined;
  return (
    <Card
      title="Escape test"
      subtitle="tries to break out of a sandbox the way an attacker would"
      action={
        canRun ? (
          <Button variant="primary" size="sm" icon={<Icon name="shield" />} disabled={running} onClick={() => void probe.run()}>
            {running ? "Running…" : "Run escape test"}
          </Button>
        ) : (
          <span className="system-needs">
            <Icon name="lock" size={14} /> Needs <span className="fort-mono fort-mono--chip">system:admin</span>
          </span>
        )
      }
    >
      {!canRun && (
        <p className="system-muted">
          An administrator can run it here, or from the host with <code>fort doctor --probe</code>. Each run is recorded in the ledger.
        </p>
      )}
      {canRun && !running && r === undefined && probe.error === undefined && (
        <p className="system-muted">
          Fort starts two throwaway agents and tries a dozen escapes: unknown hosts, tool backends, Fort's own ports, metadata
          addresses, forged and replayed attestations, and grant replay. It takes a few minutes; every attempt should be blocked.
        </p>
      )}
      {running && probe.startedAt !== undefined && (
        <Notice tone="info">
          Running the escape test… <Elapsed start={probe.startedAt} />
        </Notice>
      )}
      {probe.error !== undefined && <Notice tone="error">{probeError(probe.error)}</Notice>}
      {r !== undefined && (
        <>
          <div className="system-probe-result">
            <Pill tone={RESULT[r.result][0]}>{RESULT[r.result][1]}</Pill>
            <span>{RESULT[r.result][2]}</span>
            <span className="system-muted">
              {r.attempts.length} attempts · {(r.durationMs / 1000).toFixed(0)} s
            </span>
          </div>
          <div className="system-probe-table">
            <Table columns={COLUMNS} rows={r.attempts} rowKey={(a) => a.id} empty="No attempts were reported." caption="Escape attempts" />
          </div>
          <p className="system-probe-ledger">
            Recorded in the ledger: <Link to="/ledger?stream=system">system #{Number(r.ledgerSeq).toLocaleString("en-US")}</Link>, covered by
            signed checkpoint #{Number(r.checkpointSeq).toLocaleString("en-US")}.
          </p>
        </>
      )}
    </Card>
  );
}
