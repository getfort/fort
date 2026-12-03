import { type Diagnostic, DiagnosticSeverity } from "../../gen/fort/v1/common_pb.js";

/** Where a diagnostic points: `file:line:column`, or the bundle. */
function where(d: Diagnostic): string {
  if (d.file === "") return "bundle";
  if (d.line === 0) return d.file;
  return d.column === 0 ? `${d.file}:${d.line}` : `${d.file}:${d.line}:${d.column}`;
}

/** Validate's diagnostics by file and line (design/17 §3.6): errors in red, warnings in amber. */
export function Diagnostics({ items }: { readonly items: readonly Diagnostic[] }) {
  if (items.length === 0) return null;
  return (
    <ul className="policy-diags" aria-label="Diagnostics">
      {items.map((d, i) => {
        const tone = d.severity === DiagnosticSeverity.WARNING ? "warn" : "error";
        return (
          <li key={`${d.code}:${where(d)}:${i}`} className={`policy-diag policy-diag--${tone}`}>
            <span className="policy-diag__icon" aria-hidden="true">
              {tone === "warn" ? "⚠" : "✕"}
            </span>
            <span className="policy-diag__code">{d.code}</span>
            <span className="policy-diag__message">{d.message}</span>
            <span className="policy-diag__where">{where(d)}</span>
          </li>
        );
      })}
    </ul>
  );
}
