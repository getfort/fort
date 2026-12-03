import { timestampDate } from "@bufbuild/protobuf/wkt";
import { useState } from "react";

import { Icon } from "../../design/index.js";
import type { GetActiveBundleResponse, ValidateBundleResponse } from "../../gen/fort/v1/policy_service_pb.js";
import { DiagnosticSeverity } from "../../gen/fort/v1/common_pb.js";
import type { Candidate } from "./flow.js";

/** The short form of a bundle hash, as in policy.png: 12 hex digits, no `sha256:`. */
export function shortHash(hash: string): string {
  return hash.replace(/^sha256:/, "").slice(0, 12);
}

function ago(ms: number, now: number): string {
  const min = Math.max(0, Math.round((now - ms) / 60_000));
  if (min < 1) return "just now";
  if (min < 60) return `${min} min ago`;
  const h = Math.round(min / 60);
  return h < 48 ? `${h} h ago` : `${Math.round(h / 24)} days ago`;
}

const plural = (n: number, one: string) => `${n} ${one}${n === 1 ? "" : "s"}`;

/** The active bundle's panel: hash, who applied it and when, engine and counts. */
function Active({ active, missing }: { readonly active: GetActiveBundleResponse | undefined; readonly missing: boolean }) {
  // "2 h ago" is relative to when the page opened.
  const [now] = useState(Date.now);
  if (missing) {
    return (
      <div className="policy-sum__cell">
        <div className="policy-sum__label">Active</div>
        <div className="policy-sum__hash policy-sum__hash--none">none</div>
        <div className="policy-sum__meta">No bundle applied yet.</div>
      </div>
    );
  }
  if (active === undefined) {
    return (
      <div className="policy-sum__cell">
        <div className="policy-sum__label">Active</div>
        <div className="policy-sum__meta">Loading…</div>
      </div>
    );
  }
  const by = active.appliedBy?.display ?? "";
  const when = active.appliedTime ? ago(timestampDate(active.appliedTime).getTime(), now) : "";
  return (
    <div className="policy-sum__cell">
      <div className="policy-sum__label">Active</div>
      <div className="policy-sum__hash">{shortHash(active.bundleHash)}</div>
      <div className="policy-sum__meta">
        Applied by {by} {when} · {active.engineId}
      </div>
      <div className="policy-sum__meta">
        {plural(active.projectCount, "project")} · {plural(active.agentCount, "agent")} · {plural(active.toolServerCount, "tool server")}
      </div>
    </div>
  );
}

/** The candidate's panel: hash, where it came from, how many files. */
function Pending({ cand, serverHash }: { readonly cand: Candidate; readonly serverHash: string | undefined }) {
  const hash = serverHash ?? cand.localHash;
  return (
    <div className="policy-sum__cell policy-sum__cell--candidate">
      <div className="policy-sum__label">Candidate</div>
      <div className="policy-sum__hash policy-sum__hash--brand">{hash !== undefined ? shortHash(hash) : "—"}</div>
      <div className="policy-sum__meta policy-sum__meta--mono">
        <Icon name={cand.source === "folder" ? "projects" : "file"} size={14} /> {cand.name !== "" ? cand.name : "policy folder"}
      </div>
      <div className="policy-sum__meta policy-sum__meta--mono">
        <Icon name="file" size={14} /> {cand.files !== undefined ? plural(cand.files.length, "file") : "unreadable tar"}
      </div>
    </div>
  );
}

/** The validate panel: OK with counts, failed, or still running. */
function Validated({ validate, running }: { readonly validate: ValidateBundleResponse | undefined; readonly running: boolean }) {
  const count = (s: DiagnosticSeverity) => validate?.diagnostics.filter((d) => d.severity === s).length ?? 0;
  const errors = count(DiagnosticSeverity.ERROR);
  const warnings = count(DiagnosticSeverity.WARNING);
  return (
    <div className="policy-sum__cell">
      <div className="policy-sum__label">Validate</div>
      {validate === undefined ? (
        <div className="policy-sum__meta">{running ? "Checking with Fort…" : "Not checked yet"}</div>
      ) : (
        <>
          <div className={`policy-sum__verdict policy-sum__verdict--${validate.ok ? "ok" : "fail"}`}>
            <span aria-hidden="true">{validate.ok ? "✓" : "✕"}</span> {validate.ok ? "OK" : "Invalid"}
          </div>
          <div className="policy-sum__meta">
            <strong>{errors}</strong> {errors === 1 ? "error" : "errors"}
            <span className={warnings > 0 ? "policy-sum__warn" : undefined}>
              {" "}
              <strong>{warnings}</strong> {warnings === 1 ? "warning" : "warnings"}
            </span>
          </div>
        </>
      )}
    </div>
  );
}

/** The strip at the top of the page: active → candidate, and the validate result. */
export function Summary(props: {
  readonly active: GetActiveBundleResponse | undefined;
  readonly activeMissing: boolean;
  readonly cand: Candidate | undefined;
  readonly validate: ValidateBundleResponse | undefined;
  readonly running: boolean;
  readonly serverHash: string | undefined;
}) {
  return (
    <section className={`policy-sum${props.cand ? "" : " policy-sum--single"}`} aria-label="Bundles">
      <Active active={props.active} missing={props.activeMissing} />
      {props.cand && (
        <>
          <div className="policy-sum__arrow" aria-hidden="true">
            <Icon name="arrow" />
          </div>
          <Pending cand={props.cand} serverHash={props.serverHash} />
          <Validated validate={props.validate} running={props.running} />
        </>
      )}
    </section>
  );
}
