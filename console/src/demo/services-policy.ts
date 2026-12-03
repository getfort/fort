// The demo's PolicyService (card M22f; coordinator's decision on PR #176): validate, diff and
// apply whatever folder or .tar is picked, against the demo's active bundle. It runs the
// console's own canonical packer, then a small imitation of the compiler: layout, `kind` and
// `name` checks, one warning, and design/06 §3.4's runtime effects per changed YAML section.
// `explainAgent` is M22d's (its own spread in services.ts).
import { clone, create, type MessageInitShape } from "@bufbuild/protobuf";
import { timestampFromMs } from "@bufbuild/protobuf/wkt";
import { Code, ConnectError, type ServiceImpl } from "@connectrpc/connect";

import { type Diagnostic, DiagnosticSchema, DiagnosticSeverity, ErrorCode, ErrorDetailSchema, PrincipalKind, PrincipalRefSchema } from "../gen/fort/v1/common_pb.js";
import {
  type ApplyBundleResponse,
  ApplyBundleResponseSchema,
  type BundleDiff,
  BundleDiffSchema,
  BundleFormat,
  type BundleSource,
  BundleSourceSchema,
  ChangeKind,
  GetActiveBundleResponseSchema,
  PolicyService,
  ObjectChangeSchema,
  RuntimeEffect,
} from "../gen/fort/v1/policy_service_pb.js";
import { type BundleFile, canonicalBundle } from "../policy/canonical.js";
import type { DemoSeed } from "./seed.js";
import { counts, type DemoBundle, demoActiveBundle } from "./seed-policy.js";

function fail(code: Code, detail: MessageInitShape<typeof ErrorDetailSchema>, message: string): ConnectError {
  return new ConnectError(message, code, undefined, [{ desc: ErrorDetailSchema, value: create(ErrorDetailSchema, { message, ...detail }) }]);
}

const diag = (severity: DiagnosticSeverity, code: string, message: string, file: string, line: number, column: number) =>
  create(DiagnosticSchema, { severity, code, message, file, line, column });

const KINDS: Record<string, string> = { agents: "Agent", "tool-servers": "ToolServer", rulesets: "Ruleset" };

/** The imitation compiler's findings for one file. */
function lint(file: BundleFile): Diagnostic[] {
  const out: Diagnostic[] = [];
  const lines = file.content.split("\n");
  const parts = file.path.split("/");
  const dir = parts[2];
  const expected = file.path === "fort.yaml" ? "Bundle" : parts[2] === "project.yaml" ? "Project" : dir !== undefined ? KINDS[dir] : undefined;
  const stem = parts[2] === "project.yaml" ? parts[1] : (parts.at(-1) ?? "").replace(/\.yaml$/, "");
  lines.forEach((text, i) => {
    const kind = /^kind:\s*(\S+)/.exec(text)?.[1];
    if (kind !== undefined && expected !== undefined && kind !== expected) {
      out.push(diag(DiagnosticSeverity.ERROR, "POL-E0207", `kind ${kind} does not belong here: expected ${expected}`, file.path, i + 1, 7));
    }
    const name = /^name:\s*(\S+)/.exec(text)?.[1];
    if (name !== undefined && file.path !== "fort.yaml" && name !== stem) {
      out.push(diag(DiagnosticSeverity.ERROR, "POL-E0206", `name ${name} differs from the file name ${stem ?? ""}`, file.path, i + 1, 7));
    }
    const grant = /^(\s*)allow_run_grant:\s*true\b/.exec(text);
    if (grant) {
      const id = lines.slice(0, i).reverse().map((l) => /^\s*- id:\s*(\S+)/.exec(l)?.[1]).find((v) => v !== undefined) ?? "?";
      out.push(diag(DiagnosticSeverity.WARNING, "POL-W0412", `rule ${id} allows run grants for a destructive tool`, file.path, i + 1, (grant[1]?.length ?? 0) + 1));
    }
  });
  return out;
}

interface Checked {
  readonly hash: string;
  readonly tar: Uint8Array<ArrayBuffer>;
  readonly files: readonly BundleFile[];
  readonly diagnostics: readonly Diagnostic[];
  readonly ok: boolean;
}

/** Packs and checks a bundle as the server would. */
async function check(bundle: BundleSource | undefined): Promise<Checked> {
  if (bundle === undefined || bundle.format !== BundleFormat.TAR) {
    throw fail(Code.InvalidArgument, { code: ErrorCode.INVALID_REQUEST }, "The demo accepts only uncompressed bundle tars.");
  }
  const packed = await canonicalBundle({ kind: "tar", bytes: bundle.archive });
  // A tar that doesn't re-pack identically is POL-E0306 among the diagnostics, as on the server.
  if (!packed.ok) return { hash: "", tar: new Uint8Array(), files: [], diagnostics: packed.diagnostics, ok: false };
  const diagnostics = packed.bundle.files.flatMap(lint);
  const ok = !diagnostics.some((d) => d.severity === DiagnosticSeverity.ERROR);
  return { hash: packed.bundle.hash, tar: packed.bundle.tar, files: packed.bundle.files, diagnostics, ok };
}

/** Top-level YAML keys and their text: what "sections" a change touches. */
function sections(text: string): Map<string, string> {
  const out = new Map<string, string>();
  let key: string | undefined;
  for (const line of text.split("\n")) {
    const top = /^([a-z_]+):/.exec(line)?.[1];
    if (top !== undefined) key = top;
    if (key !== undefined && !/^\s*(#.*)?$/.test(line)) out.set(key, `${out.get(key) ?? ""}${line.replace(/\s+#.*$/, "")}\n`);
  }
  return out;
}

const RECREATE_AGENT = new Set(["image", "command", "args", "env", "binaries", "resources", "restart", "providers"]);
const servers = (block: string | undefined) => [...(block ?? "").matchAll(/^\s*- server:\s*(\S+)/gm)].map((m) => m[1]).sort().join(",");

/** design/06 §3.4: what a changed agent or tool server does to the runtime. */
function changed(what: "agents" | "tool-servers", before: string, after: string): { names: string[]; effect: RuntimeEffect } {
  const [a, b] = [sections(before), sections(after)];
  const keys = [...new Set([...a.keys(), ...b.keys()])].filter((k) => a.get(k) !== b.get(k) && k !== "kind" && k !== "name");
  if (what === "tool-servers") {
    const effect = keys.every((k) => k === "tools" || k === "description") ? RuntimeEffect.NONE : RuntimeEffect.RECREATE;
    return { names: keys, effect };
  }
  const names = keys.map((k) => (k === "tool_access" ? (servers(a.get(k)) !== servers(b.get(k)) ? "tools" : "rules") : k === "tcp_egress" ? "egress" : k));
  if (names.some((n) => RECREATE_AGENT.has(n))) return { names, effect: RuntimeEffect.RECREATE };
  if (names.some((n) => n === "egress" || n === "tools")) return { names, effect: RuntimeEffect.UPDATE_IN_PLACE };
  return { names, effect: RuntimeEffect.NONE };
}

/** The object-level diff of two bundles' files. */
function diffBundles(from: readonly BundleFile[], to: readonly BundleFile[]): BundleDiff {
  const before = new Map(from.map((f) => [f.path, f.content]));
  const after = new Map(to.map((f) => [f.path, f.content]));
  const out = create(BundleDiffSchema, { globalSectionsChanged: before.get("fort.yaml") !== after.get("fort.yaml") });
  const rulesetProjects = new Set<string>();
  for (const path of [...new Set([...before.keys(), ...after.keys()])].sort()) {
    const [a, b] = [before.get(path), after.get(path)];
    const [, project = "", dir = "", file = ""] = path.split("/");
    if (a === b || path === "fort.yaml") continue;
    const name = file.replace(/\.yaml$/, "");
    const kind = a === undefined ? ChangeKind.ADDED : b === undefined ? ChangeKind.REMOVED : ChangeKind.CHANGED;
    const effect = a === undefined ? RuntimeEffect.CREATE : RuntimeEffect.DELETE;
    if (dir === "project.yaml") {
      out.projects.push(create(ObjectChangeSchema, { kind, project, sections: kind === ChangeKind.CHANGED ? ["description"] : [] }));
    } else if (dir === "rulesets") {
      rulesetProjects.add(project);
    } else if (dir === "agents" || dir === "tool-servers") {
      const c = kind === ChangeKind.CHANGED ? changed(dir, a ?? "", b ?? "") : { names: [], effect };
      const change = create(ObjectChangeSchema, { kind, project, name, sections: c.names, effect: c.effect });
      (dir === "agents" ? out.agents : out.toolServers).push(change);
    }
  }
  // A changed ruleset changes the rules of every agent in its project (gate-only, R58).
  for (const project of rulesetProjects) {
    for (const f of to.filter((f) => f.path.startsWith(`projects/${project}/agents/`))) {
      const name = f.path.split("/")[3]?.replace(/\.yaml$/, "") ?? "";
      const known = out.agents.find((c) => c.project === project && c.name === name);
      if (known === undefined) {
        out.agents.push(create(ObjectChangeSchema, { kind: ChangeKind.CHANGED, project, name, sections: ["rules"], effect: RuntimeEffect.NONE }));
      } else if (!known.sections.includes("rules")) known.sections.push("rules");
    }
  }
  return out;
}

/** RBAC-005's per-diff permissions (design/05 §3.7) that `seed`'s user lacks. */
function missing(seed: DemoSeed, diff: BundleDiff, files: readonly BundleFile[], active: readonly BundleFile[]) {
  const held = (permission: string, scope: string) =>
    seed.whoAmI.effectivePermissions.some((p) => p.permission === permission && (p.scope === "global" || p.scope === scope || p.scope === scope.replace("prj_", "")));
  const need: { permission: string; scope: string; object: string }[] = [];
  const add = (permission: string, scope: string, object: string) => {
    if (!held(permission, scope) && !need.some((n) => n.permission === permission && n.scope === scope)) need.push({ permission, scope, object });
  };
  if (diff.globalSectionsChanged) add("policy:apply", "global", "fort.yaml");
  for (const p of diff.projects) {
    if (p.kind === ChangeKind.ADDED) add("projects:create", "global", `project ${p.project}`);
    if (p.kind === ChangeKind.REMOVED) add("projects:delete", `project:prj_${p.project}`, `project ${p.project}`);
    if (p.kind !== ChangeKind.CHANGED) add("policy:apply", "global", `project ${p.project}`);
  }
  const touched = new Set([...files, ...active].map((f) => f.path.split("/")[1]).filter((p): p is string => p !== undefined));
  for (const project of touched) {
    const differs = (f: BundleFile, other: readonly BundleFile[]) => other.find((o) => o.path === f.path)?.content !== f.content;
    const inProject = (f: BundleFile) => f.path.startsWith(`projects/${project}/`);
    if (files.filter(inProject).some((f) => differs(f, active)) || active.filter(inProject).some((f) => differs(f, files))) {
      add("policy:apply", `project:prj_${project}`, `project ${project}`);
    }
  }
  return need;
}

/** The PolicyService handlers of the demo, minus M22d's `explainAgent`. */
export function policyDemoHandlers(seed: DemoSeed): Partial<ServiceImpl<typeof PolicyService>> {
  let active: Promise<DemoBundle> = demoActiveBundle(seed.bundle.bundleHash, Date.now(), seed.scenario ?? "sre");
  const applies = new Map<string, { hash: string; response: ApplyBundleResponse }>();

  const reviewed = async (bundle: BundleSource | undefined) => {
    const c = await check(bundle);
    if (!c.ok) throw fail(Code.InvalidArgument, { code: ErrorCode.BUNDLE_INVALID, diagnostics: [...c.diagnostics] }, "The bundle has errors.");
    const a = await active;
    return { c, a, diff: diffBundles(a.files, c.files) };
  };

  return {
    async getActiveBundle(req) {
      const a = await active;
      const info = clone(GetActiveBundleResponseSchema, a.info);
      if (req.includeSource) info.source = create(BundleSourceSchema, { format: BundleFormat.TAR, archive: a.tar });
      return info;
    },
    async validateBundle(req) {
      const c = await check(req.bundle);
      return { ok: c.ok, bundleHash: c.ok ? c.hash : "", diagnostics: [...c.diagnostics] };
    },
    async diffBundle(req) {
      const { c, a, diff } = await reviewed(req.bundle);
      return { activeBundleHash: a.hash, bundleHash: c.hash, diff, diagnostics: [...c.diagnostics] };
    },
    async applyBundle(req) {
      const { c, a, diff } = await reviewed(req.bundle);
      const replay = applies.get(req.requestId);
      if (replay !== undefined) {
        if (replay.hash === c.hash) return replay.response;
        throw fail(Code.AlreadyExists, { code: ErrorCode.IDEMPOTENCY_MISMATCH }, "This request id was already used for another bundle.");
      }
      const need = missing(seed, diff, c.files, a.files);
      if (need.length > 0) throw fail(Code.PermissionDenied, { code: ErrorCode.PERMISSION_DENIED, missingPermissions: need }, "You don't have permission to apply this bundle.");
      if (req.expectedActiveBundleHash !== a.hash) {
        throw fail(Code.Aborted, { code: ErrorCode.BUNDLE_CONFLICT, activeBundleHash: a.hash }, "The active bundle changed.");
      }
      if (req.dryRun || c.hash === a.hash) {
        return create(ApplyBundleResponseSchema, { bundleHash: c.hash, previousBundleHash: a.hash, diff, noop: c.hash === a.hash, diagnostics: [...c.diagnostics] });
      }
      const applyId = `apl_01JCKDEMO${String(applies.size + 2).padStart(3, "0")}`;
      const response = create(ApplyBundleResponseSchema, { applyId, bundleHash: c.hash, previousBundleHash: a.hash, diff, diagnostics: [...c.diagnostics] });
      applies.set(req.requestId, { hash: c.hash, response });
      const p = seed.whoAmI.principal;
      active = Promise.resolve({
        hash: c.hash,
        tar: c.tar,
        files: c.files,
        info: {
          ...a.info,
          bundleHash: c.hash,
          applyId,
          appliedTime: timestampFromMs(Date.now()),
          appliedBy: create(PrincipalRefSchema, { id: p?.id ?? "", kind: p?.kind ?? PrincipalKind.USER, display: p?.display ?? "" }),
          ...counts(c.files),
        },
      });
      return response;
    },
  };
}
