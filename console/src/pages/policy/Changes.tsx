import { Card, type Column, Pill, Table } from "../../design/index.js";
import type { DiffBundleResponse } from "../../gen/fort/v1/policy_service_pb.js";
import { RuntimeEffect } from "../../gen/fort/v1/policy_service_pb.js";
import { applySummary, type ChangeRow, changeRows, changeText, effectText } from "./effects.js";

const NAMES: Partial<Record<RuntimeEffect, [string, string]>> = {
  [RuntimeEffect.RECREATE]: ["recreated", "a new generation"],
  [RuntimeEffect.CREATE]: ["created", ""],
  [RuntimeEffect.UPDATE_IN_PLACE]: ["updated in place", ""],
  [RuntimeEffect.DELETE]: ["deleted", ""],
  [RuntimeEffect.NONE]: ["gate-only, at once", ""],
};

const COLUMNS: readonly Column<ChangeRow>[] = [
  {
    key: "object",
    header: "Object",
    render: (r) => (
      <div className="policy-obj">
        <span className="policy-obj__kind">{r.what}</span>
        <span className="policy-obj__name">
          {r.what === "project" ? (
            <strong>{r.change.project}</strong>
          ) : (
            <>
              {r.change.project}/<strong>{r.change.name}</strong>
            </>
          )}
        </span>
      </div>
    ),
  },
  {
    key: "change",
    header: "Change",
    render: (r) => {
      const c = changeText(r.change.kind);
      return (
        <span className="policy-change">
          <Pill tone={c.tone} dot="none">
            {c.label}
          </Pill>
          {r.change.sections.length > 0 && <span className="policy-change__sections">{r.change.sections.join(", ")}</span>}
        </span>
      );
    },
  },
  {
    key: "effect",
    header: "Runtime effect",
    render: (r) => {
      const e = effectText(r.change.effect);
      if (e === undefined) return <span className="policy-muted">—</span>;
      return (
        <span className="policy-effect">
          <Pill tone={e.tone} dot={e.dot} mono>
            {e.label}
          </Pill>
          <span className="policy-effect__meaning">{e.meaning}</span>
        </span>
      );
    },
  },
];

/** "What changes" (design/17 §3.6): the change table with runtime-effect pills, and the summary. */
export function Changes({ diff, onOpen }: { readonly diff: DiffBundleResponse; readonly onOpen: (row: ChangeRow) => void }) {
  const rows = changeRows(diff.diff);
  const summary = applySummary(rows);
  return (
    <Card
      title="What changes"
      action={
        <span className="fort-card__subtitle">
          {rows.length} {rows.length === 1 ? "change" : "changes"} · effect on running agents
        </span>
      }
      flush
    >
      <Table columns={COLUMNS} rows={rows} rowKey={(r) => r.key} onRowClick={onOpen} empty="No semantic change: only comments or formatting differ." caption="Changes" />
      {diff.diff?.globalSectionsChanged === true && (
        <p className="policy-changes__note">Bundle-level settings in fort.yaml change too (needs policy:apply globally).</p>
      )}
      {summary.length > 0 && (
        <div className="policy-changes__summary">
          <div className="policy-changes__eyebrow">If you apply</div>
          <p>
            {summary.map((s, i) => {
              const [verb, extra] = NAMES[s.effect] ?? ["", ""];
              return (
                <span key={s.effect}>
                  {i > 0 && " · "}
                  <strong>{s.count}</strong> {verb}
                  {extra !== "" && <span className="policy-muted"> ({extra}: {s.names.join(", ")})</span>}
                </span>
              );
            })}
          </p>
        </div>
      )}
    </Card>
  );
}
