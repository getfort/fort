import { useMemo } from "react";

import type { Diagnostic } from "../../gen/fort/v1/common_pb.js";
import { DiagnosticSeverity } from "../../gen/fort/v1/common_pb.js";
import type { BundleFile } from "../../policy/canonical.js";
import { diffLines } from "../../policy/linediff.js";

/** A file that differs between the active bundle and the candidate. */
export interface ChangedFile {
  readonly path: string;
  readonly before: string;
  readonly after: string;
}

/** The files that differ, by path. */
export function changedFiles(active: readonly BundleFile[], candidate: readonly BundleFile[]): ChangedFile[] {
  const before = new Map(active.map((f) => [f.path, f.content]));
  const after = new Map(candidate.map((f) => [f.path, f.content]));
  const paths = [...new Set([...before.keys(), ...after.keys()])].sort();
  return paths.flatMap((path) => {
    const a = before.get(path) ?? "";
    const b = after.get(path) ?? "";
    // Only the shown file is diffed line by line (RuleDiff), never every file at once.
    return a === b ? [] : [{ path, before: a, after: b }];
  });
}

/** The rule diff of design/17 §3.6: one file's +/− lines against the active bundle's source. */
export function RuleDiff(props: {
  readonly files: readonly ChangedFile[] | undefined;
  readonly selected: string | undefined;
  readonly onSelect: (path: string) => void;
  readonly diagnostics: readonly Diagnostic[];
}) {
  const files = props.files;
  // Until a file is picked, show the first one with a finding, as policy.png does.
  const flaggedFirst = files?.find((f) => props.diagnostics.some((d) => d.file === f.path));
  const file = files?.find((f) => f.path === props.selected) ?? flaggedFirst ?? files?.[0];
  const hunks = useMemo(() => (file ? diffLines(file.before, file.after) : []), [file]);
  const lines = hunks.flatMap((h) => h.lines);
  const added = lines.filter((l) => l.kind === "add").length;
  const removed = lines.filter((l) => l.kind === "del").length;
  if (files === undefined) {
    return (
      <section className="policy-rules" aria-label="Rule diff">
        <p className="policy-rules__empty">The active bundle's source can't be read, so the line diff isn't shown.</p>
      </section>
    );
  }
  const flagged = (line: number | undefined) =>
    line === undefined || file === undefined ? [] : props.diagnostics.filter((d) => d.file === file.path && d.line === line);
  return (
    <section className="policy-rules" aria-label="Rule diff">
      {files.length > 1 && (
        <div className="policy-rules__files" role="tablist" aria-label="Changed files">
          {files.map((f) => (
            <button
              key={f.path}
              type="button"
              role="tab"
              aria-selected={f === file}
              className={`policy-rules__file${f === file ? " policy-rules__file--on" : ""}`}
              onClick={() => {
                props.onSelect(f.path);
              }}
            >
              {f.path.replace(/^projects\//, "").replace(/\.yaml$/, "")}
            </button>
          ))}
        </div>
      )}
      {file === undefined ? (
        <p className="policy-rules__empty">No file differs from the active bundle.</p>
      ) : (
        <>
          <header className="policy-rules__head">
            <span className="policy-rules__path">{file.path}</span>
            <span className="policy-rules__count">
              <span className="policy-rules__plus">+{added}</span> <span className="policy-rules__minus">−{removed}</span>
            </span>
          </header>
          <table className="policy-code">
            <tbody>
              {hunks.map((h) => (
                <HunkRows key={`${h.oldStart}:${h.newStart}`} hunk={h} flagged={flagged} />
              ))}
            </tbody>
          </table>
        </>
      )}
    </section>
  );
}

function HunkRows({ hunk, flagged }: { readonly hunk: ReturnType<typeof diffLines>[number]; readonly flagged: (line: number | undefined) => Diagnostic[] }) {
  return (
    <>
      <tr className="policy-code__hunk">
        <td colSpan={4}>
          @@ -{hunk.oldStart},{hunk.oldLines} +{hunk.newStart},{hunk.newLines} @@
        </td>
      </tr>
      {hunk.lines.map((l, i) => {
        const marks = l.kind === "del" ? [] : flagged(l.new);
        const warn = marks.some((d) => d.severity === DiagnosticSeverity.WARNING);
        const err = marks.some((d) => d.severity !== DiagnosticSeverity.WARNING);
        const tone = err ? " policy-code__line--err" : warn ? " policy-code__line--warn" : "";
        return (
          <tr key={i} className={`policy-code__line policy-code__line--${l.kind}${tone}`}>
            <td className="policy-code__num">{l.old ?? ""}</td>
            <td className="policy-code__num">{l.new ?? ""}</td>
            <td className="policy-code__sign" aria-hidden="true">
              {marks.length > 0 ? "⚠" : l.kind === "add" ? "+" : l.kind === "del" ? "−" : ""}
            </td>
            <td className="policy-code__text">
              <span className="visually-hidden">{l.kind === "add" ? "added: " : l.kind === "del" ? "removed: " : ""}</span>
              {l.text}
              {marks.map((d) => (
                <span key={d.code} className="policy-code__flag">
                  {d.code}
                </span>
              ))}
            </td>
          </tr>
        );
      })}
    </>
  );
}
