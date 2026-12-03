// The Policy page's flow (design/17 §3.6): pick → pack → list the files → validate → diff →
// apply. Apply sends `expected_active_bundle_hash` = the active hash the diff was made against,
// so a concurrent apply gives BUNDLE_CONFLICT instead of a silent overwrite, and one
// `request_id` per review: a double click or a retry reuses it (API-007), and every new review
// of a candidate (a pick, a re-check, a conflict's re-diff) makes a new one.
import { useCallback, useRef, useState } from "react";

import { useClient, useSessionLifetime } from "../../api/clients.js";
import { type FortError, toFortError } from "../../api/errors.js";
import type { Diagnostic } from "../../gen/fort/v1/common_pb.js";
import { ErrorCode } from "../../gen/fort/v1/common_pb.js";
import {
  type ApplyBundleResponse,
  BundleFormat,
  type DiffBundleResponse,
  PolicyService,
  type ValidateBundleResponse,
} from "../../gen/fort/v1/policy_service_pb.js";
import { type BundleFile, bundleFiles, canonicalBundle } from "../../policy/canonical.js";
import { folderFiles, tarBytes } from "./pick.js";
import { type RemovedProject, removedProjects } from "./RemovalConfirm.js";

/** A candidate bundle, packed and listed but maybe not yet sent. */
export interface Candidate {
  readonly name: string;
  readonly source: "folder" | "tar";
  readonly tar: Uint8Array;
  /** Its files, for the upload list and the rule diff; `undefined` for an unreadable tar. */
  readonly files: readonly BundleFile[] | undefined;
  /** The packer's hash of a folder; a tar's hash is the server's. */
  readonly localHash: string | undefined;
}

/** Where the page is. */
type Step =
  | { readonly kind: "empty" }
  | { readonly kind: "packing"; readonly name: string }
  | { readonly kind: "refused"; readonly name: string; readonly diagnostics: readonly Diagnostic[] }
  | { readonly kind: "tooLarge"; readonly name: string }
  | { readonly kind: "unreadable"; readonly name: string }
  | { readonly kind: "packed"; readonly cand: Candidate }
  | { readonly kind: "checking"; readonly cand: Candidate }
  | {
      readonly kind: "checked";
      readonly cand: Candidate;
      readonly validate: ValidateBundleResponse | undefined;
      readonly diff: DiffBundleResponse | undefined;
      readonly error: FortError | undefined;
      /** The files of the active bundle the diff was made against; `undefined` when unreadable. */
      readonly base: readonly BundleFile[] | undefined;
      /** This review's apply request id. */
      readonly requestId: string;
    }
  | { readonly kind: "applied"; readonly cand: Candidate; readonly result: ApplyBundleResponse };

/** The page's state and actions. */
export interface PolicyFlow {
  readonly step: Step;
  readonly applying: boolean;
  readonly applyError: FortError | undefined;
  /** The projects the server refused to remove unconfirmed (API-012); the confirm step. */
  readonly removal: readonly RemovedProject[] | undefined;
  /** Bumped after an apply or a conflict, so the active bundle reloads. */
  readonly activeVersion: number;
  readonly pickFolder: (files: readonly File[]) => Promise<void>;
  readonly pickTar: (file: File) => Promise<void>;
  readonly send: () => Promise<void>;
  /** `allowRemovals` only after the confirm step (API-012). */
  readonly apply: (allowRemovals?: boolean) => Promise<void>;
  readonly cancelRemoval: () => void;
  readonly discard: () => void;
}

function source(cand: Candidate) {
  return { format: BundleFormat.TAR, archive: cand.tar };
}

/** The Policy page's flow. */
export function usePolicyFlow(): PolicyFlow {
  const lifetime = useSessionLifetime();
  const policy = useClient(PolicyService);
  const [step, setStep] = useState<Step>({ kind: "empty" });
  const [applying, setApplying] = useState(false);
  const [applyError, setApplyError] = useState<FortError>();
  const [removal, setRemoval] = useState<readonly RemovedProject[]>();
  const [activeVersion, setActiveVersion] = useState(0);
  // Latest-wins: an answer for an older pick or check is dropped.
  const run = useRef(0);
  // A synchronous guard: two clicks in one tick both see `applying` false.
  const inFlight = useRef(false);

  const begin = useCallback(() => {
    lifetime.assertCurrent();
    run.current += 1;
    setApplyError(undefined);
    setRemoval(undefined);
    return run.current;
  }, [lifetime]);

  /** The active bundle's hash and files: nothing applied yet is `""` with no files, unreadable is `undefined`. */
  const activeBase = useCallback(async (): Promise<{ hash: string | undefined; files: BundleFile[] | undefined }> => {
    try {
      lifetime.assertCurrent();
      const a = await policy.getActiveBundle({ includeSource: true });
      lifetime.assertCurrent();
      const src = a.source;
      return { hash: a.bundleHash, files: src?.format === BundleFormat.TAR ? bundleFiles(src.archive) : undefined };
    } catch (e) {
      lifetime.assertCurrent();
      if (toFortError(e).code === ErrorCode.NOT_FOUND) return { hash: "", files: [] };
      return { hash: undefined, files: undefined };
    }
  }, [policy, lifetime]);

  const check = useCallback(
    async (cand: Candidate) => {
      if (!lifetime.isCurrent()) return;
      const token = begin();
      setStep({ kind: "checking", cand });
      const checked = { kind: "checked" as const, cand, requestId: crypto.randomUUID() };
      let validate: ValidateBundleResponse | undefined;
      try {
        validate = await policy.validateBundle({ bundle: source(cand) });
        if (!lifetime.isCurrent()) return;
        if (!validate.ok) {
          if (lifetime.isCurrent() && token === run.current) setStep({ ...checked, validate, diff: undefined, error: undefined, base: undefined });
          return;
        }
        // The line diff must compare against the bundle the diff was made against: if another
        // apply lands in between, diff again (a few times), else show no line diff.
        let diff = await policy.diffBundle({ bundle: source(cand) });
        if (!lifetime.isCurrent()) return;
        let base = await activeBase();
        if (!lifetime.isCurrent()) return;
        for (let i = 0; i < 2 && base.hash !== diff.activeBundleHash; i++) {
          diff = await policy.diffBundle({ bundle: source(cand) });
          if (!lifetime.isCurrent()) return;
          base = await activeBase();
          if (!lifetime.isCurrent()) return;
        }
        if (!lifetime.isCurrent() || token !== run.current) return;
        setActiveVersion((v) => v + 1);
        setStep({ ...checked, validate, diff, error: undefined, base: base.hash === diff.activeBundleHash ? base.files : undefined });
      } catch (e) {
        if (lifetime.isCurrent() && token === run.current) setStep({ ...checked, validate, diff: undefined, error: toFortError(e), base: undefined });
      }
    },
    [activeBase, begin, policy, lifetime],
  );

  const pickFolder = useCallback(
    async (picked: readonly File[]) => {
      if (!lifetime.isCurrent()) return;
      const { name, files } = folderFiles(picked);
      const token = begin();
      setStep({ kind: "packing", name });
      try {
        const packed = await canonicalBundle({ kind: "dir", files });
        if (!lifetime.isCurrent() || token !== run.current) return;
        if (!packed.ok) setStep({ kind: "refused", name, diagnostics: packed.diagnostics });
        else {
          const { tar, files: included, hash } = packed.bundle;
          setStep({ kind: "packed", cand: { name, source: "folder", tar, files: included, localHash: hash } });
        }
      } catch {
        if (lifetime.isCurrent() && token === run.current) setStep({ kind: "unreadable", name });
      }
    },
    [begin, lifetime],
  );

  const pickTar = useCallback(
    async (file: File) => {
      if (!lifetime.isCurrent()) return;
      const token = begin();
      setStep({ kind: "packing", name: file.name });
      try {
        const read = await tarBytes(file);
        if (!lifetime.isCurrent() || token !== run.current) return;
        if (!("bytes" in read)) setStep({ kind: "tooLarge", name: file.name });
        else setStep({ kind: "packed", cand: { name: file.name, source: "tar", tar: read.bytes, files: bundleFiles(read.bytes), localHash: undefined } });
      } catch {
        // The browser couldn't read the file (moved, permissions): pick another.
        if (lifetime.isCurrent() && token === run.current) setStep({ kind: "unreadable", name: file.name });
      }
    },
    [begin, lifetime],
  );

  const send = useCallback(async () => {
    if (!lifetime.isCurrent()) return;
    if (step.kind === "packed" || step.kind === "checked") await check(step.cand);
  }, [check, step, lifetime]);

  const apply = useCallback(async (allowRemovals = false) => {
    if (!lifetime.isCurrent() || step.kind !== "checked" || step.diff === undefined || inFlight.current) return;
    const { cand, diff, requestId } = step;
    inFlight.current = true;
    setApplying(true);
    setApplyError(undefined);
    const token = run.current;
    try {
      const result = await policy.applyBundle({
        bundle: source(cand),
        expectedActiveBundleHash: diff.activeBundleHash,
        requestId,
        dryRun: false,
        allowRemovals,
      });
      if (lifetime.isCurrent() && token === run.current) {
        setRemoval(undefined);
        setStep({ kind: "applied", cand, result });
      }
      if (lifetime.isCurrent()) setActiveVersion((v) => v + 1);
    } catch (e) {
      if (!lifetime.isCurrent()) return;
      const error = toFortError(e);
      // Not confirmed: the refusal's list is the confirm step. Same review, same request id.
      if (error.reason === "project_removal_not_confirmed") {
        if (lifetime.isCurrent() && token === run.current) setRemoval(removedProjects(error.fieldViolations));
        return;
      }
      if (lifetime.isCurrent() && token === run.current) setApplyError(error);
      // Someone applied meanwhile: diff against the new active bundle again, a new review with
      // a new request id.
      if (error.code === ErrorCode.BUNDLE_CONFLICT && token === run.current) {
        await check(cand);
        if (lifetime.isCurrent()) setApplyError(error);
      }
    } finally {
      if (lifetime.isCurrent()) { inFlight.current = false; setApplying(false); }
    }
  }, [check, policy, step, lifetime]);

  const discard = useCallback(() => {
    if (!lifetime.isCurrent()) return;
    begin();
    setStep({ kind: "empty" });
  }, [begin, lifetime]);

  const cancelRemoval = useCallback(() => {
    if (lifetime.isCurrent()) setRemoval(undefined);
  }, [lifetime]);

  return { step, applying, applyError, removal, activeVersion, cancelRemoval, pickFolder, pickTar, send, apply, discard };
}
