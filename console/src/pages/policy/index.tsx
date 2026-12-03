// Policy (design/17 §2.4, §3.6; policy.png): the active bundle, a candidate from a folder or a
// .tar, validate diagnostics, the change table, the rule diff, and apply.
import "./policy.css";

import { useMemo, useState } from "react";

import { useClient } from "../../api/clients.js";
import { useRpc } from "../../api/useRpc.js";
import { Button, Icon, MonoId, Notice } from "../../design/index.js";
import { DiagnosticSeverity, ErrorCode } from "../../gen/fort/v1/common_pb.js";
import { IdentityService } from "../../gen/fort/v1/identity_service_pb.js";
import { PolicyService } from "../../gen/fort/v1/policy_service_pb.js";
import { Applied, NOT_CANONICAL, NotCanonical, PolicyError } from "./ApplyResult.js";
import { Changes } from "./Changes.js";
import { Diagnostics } from "./Diagnostics.js";
import { type Candidate, usePolicyFlow } from "./flow.js";
import { Pickers, Start, UploadList } from "./Pickers.js";
import { RemovalConfirm } from "./RemovalConfirm.js";
import { changedFiles, RuleDiff } from "./RuleDiff.js";
import { shortHash, Summary } from "./Summary.js";

/** The candidate of a step, if it has one. */
function candidateOf(step: ReturnType<typeof usePolicyFlow>["step"]): Candidate | undefined {
  return "cand" in step ? step.cand : undefined;
}

/** Policy (design/17 §3.6). */
export default function Page() {
  const policy = useClient(PolicyService);
  const identity = useClient(IdentityService);
  const flow = usePolicyFlow();
  const { step } = flow;
  const [selected, setSelected] = useState<string>();

  const active = useRpc(`active:${flow.activeVersion}`, (signal) => policy.getActiveBundle({}, { signal }));
  const who = useRpc("whoami", (signal) => identity.whoAmI({}, { signal }));
  // The server decides per diff (RBAC-005); this only hides the button from people who can't.
  const canApply = who.data?.effectivePermissions.some((p) => p.permission === "policy:apply") ?? false;
  const activeMissing = active.error?.code === ErrorCode.NOT_FOUND;

  const cand = candidateOf(step);
  const checked = step.kind === "checked" ? step : undefined;
  // A failed diff or apply (which compiles again, against what is configured now) explains
  // itself in diagnostics as much as validate does: show them all.
  const diagnostics = [
    ...(checked?.validate?.diagnostics ?? []),
    ...(checked?.error?.diagnostics ?? []),
    ...(flow.applyError?.diagnostics ?? []),
  ];
  const notCanonical = diagnostics.some((d) => d.code === NOT_CANONICAL) || checked?.error?.reason === "bundle_not_canonical";
  const errors = diagnostics.filter((d) => d.severity !== DiagnosticSeverity.WARNING);
  const warnings = diagnostics.filter((d) => d.severity === DiagnosticSeverity.WARNING);
  const diff = checked?.diff;
  const serverHash = diff?.bundleHash ?? (checked?.validate?.bundleHash !== "" ? checked?.validate?.bundleHash : undefined);

  const base = checked?.base;
  const candFiles = cand?.files;
  const files = useMemo(() => (base !== undefined && candFiles !== undefined ? changedFiles(base, candFiles) : undefined), [base, candFiles]);

  const reviewing = cand !== undefined && step.kind !== "applied" && step.kind !== "packed";
  return (
    <div className="fort-page policy">
      <header className="policy__head">
        <div>
          <p className="policy__eyebrow">Policy · {reviewing ? "candidate bundle" : "active bundle"}</p>
          <h1>{reviewing ? "Review and apply" : "Policy"}</h1>
        </div>
        <div className="policy__actions">
          {canApply && (
            <span className="policy__needs">
              <Icon name="lock" size={14} /> Needs <MonoId value="policy:apply" tone="chip" />
            </span>
          )}
          {cand !== undefined && step.kind !== "applied" && <Button onClick={flow.discard}>Discard candidate</Button>}
          {step.kind === "applied" && <Pickers compact onFolder={(f) => void flow.pickFolder(f)} onTar={(f) => void flow.pickTar(f)} />}
          {diff !== undefined && canApply && (
            <Button variant="primary" icon={<Icon name="shield" />} disabled={flow.applying || flow.removal !== undefined} onClick={() => void flow.apply()}>
              {flow.applying ? "Applying…" : `Apply bundle ${shortHash(diff.bundleHash)}`}
            </Button>
          )}
        </div>
      </header>

      <Summary
        active={active.data}
        activeMissing={activeMissing}
        cand={reviewing ? cand : undefined}
        validate={checked?.validate}
        running={step.kind === "checking"}
        serverHash={serverHash}
      />
      {active.error !== undefined && !activeMissing && <PolicyError error={active.error} source="folder" />}

      {(step.kind === "empty" || step.kind === "refused" || step.kind === "tooLarge" || step.kind === "unreadable") && (
        <Start onFolder={(f) => void flow.pickFolder(f)} onTar={(f) => void flow.pickTar(f)} />
      )}
      {step.kind === "packing" && <Notice tone="info">Packing {step.name}…</Notice>}
      {step.kind === "unreadable" && <Notice tone="error">The browser could not read {step.name !== "" ? step.name : "the picked files"}. Nothing was sent to Fort; pick it again.</Notice>}
      {step.kind === "tooLarge" && <Notice tone="error">{step.name} is larger than 16 MiB, the most Fort accepts for a bundle.</Notice>}
      {step.kind === "refused" && (
        <>
          <Notice tone="error">
            {step.name !== "" ? step.name : "This folder"} can't be packed as a policy bundle. Nothing was sent to Fort.
          </Notice>
          <Diagnostics items={step.diagnostics} />
        </>
      )}
      {step.kind === "packed" && <UploadList cand={step.cand} onSend={() => void flow.send()} />}
      {step.kind === "applied" && <Applied result={step.result} />}

      {flow.removal !== undefined && (
        <RemovalConfirm projects={flow.removal} applying={flow.applying} onConfirm={() => void flow.apply(true)} onCancel={flow.cancelRemoval} />
      )}
      {flow.applyError !== undefined && !notCanonical && cand !== undefined && <PolicyError error={flow.applyError} source={cand.source} />}
      {notCanonical && cand !== undefined && <NotCanonical source={cand.source} />}
      {checked?.error !== undefined && !notCanonical && cand !== undefined && <PolicyError error={checked.error} source={cand.source} />}
      {checked !== undefined && <Diagnostics items={[...errors, ...warnings]} />}

      {diff !== undefined && step.kind === "checked" && (
        <div className="policy__grid">
          <Changes
            diff={diff}
            onOpen={(row) => {
              setSelected(row.file);
            }}
          />
          <RuleDiff files={files} selected={selected} onSelect={setSelected} diagnostics={diagnostics} />
        </div>
      )}
    </div>
  );
}
