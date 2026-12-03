// The demo's Policy flow (card M22f; coordinator's decision on PR #176): the sample change in
// src/demo/policy/change/ validates, diffs and applies against the demo's active bundle, and the
// fake's runtime effects follow design/06 §3.4.
import { readdirSync, readFileSync, statSync } from "node:fs";
import { join, relative, sep } from "node:path";

import { Code, ConnectError, createClient } from "@connectrpc/connect";
import { describe, expect, it } from "vitest";

import { demoSeed } from "../src/demo/seed.js";
import { demoTransport } from "../src/demo/services.js";
import { DiagnosticSeverity, ErrorCode, ErrorDetailSchema } from "../src/gen/fort/v1/common_pb.js";
import { BundleFormat, ChangeKind, PolicyService, RuntimeEffect } from "../src/gen/fort/v1/policy_service_pb.js";
import { canonicalBundle } from "../src/policy/canonical.js";

const DEMO = join(import.meta.dirname, "../src/demo/policy");

function read(dir: string): Record<string, string> {
  const out: Record<string, string> = {};
  const walk = (d: string) => {
    for (const name of readdirSync(d)) {
      const full = join(d, name);
      if (statSync(full).isDirectory()) walk(full);
      else out[relative(dir, full).split(sep).join("/")] = readFileSync(full, "utf8");
    }
  };
  walk(dir);
  return out;
}

async function pack(files: Record<string, string>) {
  const utf8 = new TextEncoder();
  const r = await canonicalBundle({
    kind: "dir",
    files: Object.entries(files).map(([path, text]) => ({ path, size: text.length, read: () => Promise.resolve(utf8.encode(text)) })),
  });
  if (!r.ok) throw new Error(JSON.stringify(r.diagnostics.map((d) => d.code)));
  return r.bundle;
}

function client() {
  return createClient(PolicyService, demoTransport(demoSeed(new Date("2026-11-03T12:06:00Z"))));
}

const ACTIVE = read(join(DEMO, "active"));
const AGENT = "projects/billing/agents/refund-assistant.yaml";

describe("policy demo", () => {
  it("policy_demo_flow", async () => {
    const policy = client();
    const change = await pack(read(join(DEMO, "change")));
    // The same hash `fort policy validate src/demo/policy/change` prints: the console and the CLI pack alike.
    expect(change.hash).toBe("sha256:91568db66378e8440110c6bc0320b318ec0552134ac93e4f64c1e5b08b8c3f86");
    expect((await pack(ACTIVE)).hash).toBe("sha256:cd3f5f2d9df31bd237751919f4f1dc31d67460d82e1ce6421fe50817cdfdb56a");
    const bundle = { format: BundleFormat.TAR, archive: change.tar };

    const v = await policy.validateBundle({ bundle });
    expect([v.ok, v.bundleHash]).toEqual([true, change.hash]);
    expect(v.diagnostics.map((d) => [d.severity, d.code, d.file, d.line])).toEqual([
      [DiagnosticSeverity.WARNING, "POL-W0412", "projects/platform-ops/agents/sre-agent.yaml", 29],
    ]);

    const d = await policy.diffBundle({ bundle });
    const active = await policy.getActiveBundle({ includeSource: true });
    expect(d.activeBundleHash).toBe(active.bundleHash);
    expect(active.source?.archive.length).toBeGreaterThan(0);
    const rows = [...(d.diff?.agents ?? []), ...(d.diff?.toolServers ?? [])].map((c) => [c.kind, `${c.project}/${c.name}`, c.sections.join(","), c.effect]);
    expect(rows).toEqual([
      [ChangeKind.CHANGED, "billing/invoice-recon", "egress", RuntimeEffect.UPDATE_IN_PLACE],
      [ChangeKind.CHANGED, "billing/refund-assistant", "providers", RuntimeEffect.RECREATE],
      [ChangeKind.ADDED, "platform-ops/cost-watcher", "", RuntimeEffect.CREATE],
      [ChangeKind.CHANGED, "platform-ops/sre-agent", "rules", RuntimeEffect.NONE],
      [ChangeKind.CHANGED, "platform-ops/ops", "image", RuntimeEffect.RECREATE],
    ]);

    const req = { bundle, expectedActiveBundleHash: d.activeBundleHash, requestId: crypto.randomUUID(), dryRun: false };
    const applied = await policy.applyBundle(req);
    expect([applied.bundleHash, applied.previousBundleHash]).toEqual([change.hash, active.bundleHash]);
    expect((await policy.getActiveBundle({})).bundleHash).toBe(change.hash);
    // The same request id replays the stored answer instead of applying twice (API-007).
    expect((await policy.applyBundle(req)).applyId).toBe(applied.applyId);
    // The old active hash is now stale.
    const stale = await policy.applyBundle({ ...req, requestId: crypto.randomUUID() }).catch((e: unknown) => ConnectError.from(e));
    expect(stale).toBeInstanceOf(ConnectError);
    expect((stale as ConnectError).code).toBe(Code.Aborted);
    expect((stale as ConnectError).findDetails(ErrorDetailSchema)[0]?.code).toBe(ErrorCode.BUNDLE_CONFLICT);
  });

  it("policy_demo_effects", async () => {
    // design/06 §3.4: providers are static (recreate), egress is network (update in place), and
    // rules are gate-only (none).
    const effect = async (edit: (text: string) => string) => {
      const files = { ...ACTIVE, [AGENT]: edit(ACTIVE[AGENT] ?? "") };
      const d = await client().diffBundle({ bundle: { format: BundleFormat.TAR, archive: (await pack(files)).tar } });
      return d.diff?.agents.map((c) => [c.sections.join(","), c.effect]);
    };
    expect(await effect((t) => t.replace("providers: [anthropic]", "providers: [anthropic, bedrock]"))).toEqual([["providers", RuntimeEffect.RECREATE]]);
    expect(await effect((t) => t.replace("egress: []", "egress:\n  - name: api\n    host: api.acme.example\n    ports: [443]\n"))).toEqual([["egress", RuntimeEffect.UPDATE_IN_PLACE]]);
    expect(await effect((t) => `${t}    rules:\n      - id: r\n        tools: [describe_table]\n        outcome: allow\n`)).toEqual([["rules", RuntimeEffect.NONE]]);
  });

  it("policy_demo_refuses_outside_the_users_projects", async () => {
    // RBAC-005 in the demo: the demo user may apply only in platform-ops and billing.
    const files = { ...ACTIVE, "projects/support/agents/ticket-triage.yaml": `${ACTIVE["projects/support/agents/ticket-triage.yaml"] ?? ""}# edited\n` };
    const bundle = { format: BundleFormat.TAR, archive: (await pack(files)).tar };
    const policy = client();
    const d = await policy.diffBundle({ bundle });
    const e = await policy
      .applyBundle({ bundle, expectedActiveBundleHash: d.activeBundleHash, requestId: crypto.randomUUID(), dryRun: false })
      .catch((err: unknown) => ConnectError.from(err));
    expect((e as ConnectError).code).toBe(Code.PermissionDenied);
    expect((e as ConnectError).findDetails(ErrorDetailSchema)[0]?.missingPermissions.map((m) => `${m.permission}@${m.scope}`)).toEqual([
      "policy:apply@project:prj_support",
    ]);
  });
});
