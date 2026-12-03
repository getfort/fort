// The demo's payments story (FU #186): Sorami Pay, chosen with `?demo=payments` or
// VITE_DEMO_SCENARIO=payments, behind the same handlers as the SRE story, which stays the default
// and unchanged. Names and numbers follow artifacts/ui-mocks/A-field-station-fintech/.
import { readdirSync, readFileSync, statSync } from "node:fs";
import { join, relative, sep } from "node:path";

import { createClient } from "@connectrpc/connect";
import { afterEach, describe, expect, it, vi } from "vitest";

import { PAYMENTS_TABLES } from "../src/demo/payments/agents.js";
import { PAYMENTS_APPROVALS } from "../src/demo/payments/approvals.js";
import { agentTables, approvalTables, scenarioFor, scenarioSeed } from "../src/demo/scenario.js";
import { demoTransport } from "../src/demo/services.js";
import { SRE_TABLES } from "../src/demo/seed-agents.js";
import { SRE_APPROVALS } from "../src/demo/seed-approvals.js";
import { AgentService, AgentState } from "../src/gen/fort/v1/agent_service_pb.js";
import { ApprovalService, ApprovalState } from "../src/gen/fort/v1/approval_service_pb.js";
import { BundleFormat, ChangeKind, PolicyService, RuntimeEffect } from "../src/gen/fort/v1/policy_service_pb.js";
import { canonicalBundle } from "../src/policy/canonical.js";

const NOW = new Date("2026-11-03T02:06:00Z");
const POLICY = join(import.meta.dirname, "../src/demo/payments/policy");
/** Words of the SRE story that must never show in the payments one. */
const SRE_WORDS = ["restart_deployment", "scale_deployment", "k8s", "sre-agent", "platform-ops", "acme", "billing-db", "zendesk"];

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

const bigint = (_: string, v: unknown) => (typeof v === "bigint" ? v.toString() : v);

afterEach(() => {
  vi.restoreAllMocks();
});

describe("demo scenario choice", () => {
  it("the URL wins, then the build, and the SRE story is the default", () => {
    expect(scenarioFor("?demo=payments", undefined)).toBe("payments");
    expect(scenarioFor("?demo=sre", "payments")).toBe("sre");
    expect(scenarioFor("", "payments")).toBe("payments");
    expect(scenarioFor("?other=1", "")).toBe("sre");
    expect(scenarioFor("", undefined)).toBe("sre");
  });

  it("an unknown name is reported and ignored", () => {
    const warn = vi.spyOn(console, "warn").mockImplementation(() => undefined);
    expect(scenarioFor("?demo=crypto", undefined)).toBe("sre");
    expect(scenarioFor("?demo=crypto", "payments")).toBe("payments");
    expect(warn).toHaveBeenCalledWith('Unknown demo scenario "crypto"; showing the SRE demo');
  });

  it("the SRE story is unchanged and picks the SRE tables", () => {
    const sre = scenarioSeed("sre", NOW);
    expect(sre.scenario).toBeUndefined();
    expect(sre.agents.map((a) => `${a.projectName}/${a.name}`)).toContain("platform-ops/sre-agent");
    expect(agentTables(sre)).toBe(SRE_TABLES);
    expect(approvalTables(sre)).toBe(SRE_APPROVALS);
  });
});

describe("payments seed", () => {
  const seed = scenarioSeed("payments", NOW);

  it("is Sorami Pay in prod-tokyo-1, as the content spec says", () => {
    expect(seed.scenario).toBe("payments");
    expect(seed.session.environmentName).toBe("prod-tokyo-1");
    expect(seed.whoAmI.principal?.display).toBe("Aiko Mori");
    expect(seed.whoAmI.principal?.oidcSubject).toBe("aiko@sorami-pay.example");
    expect(seed.projects.map((p) => p.name).sort()).toEqual(["payments-ops", "risk", "support", "treasury"]);
    expect(seed.stats.gateDecisionsSinceBoot).toBe(29_730n);
    expect(seed.stats.ledgerEntries).toBe(2_418_906n);
    expect(agentTables(seed)).toBe(PAYMENTS_TABLES);
    expect(approvalTables(seed)).toBe(PAYMENTS_APPROVALS);
  });

  it("has the spec's seven agents in their states", () => {
    const rows = seed.agents.map((a) => [`${a.projectName}/${a.name}`, a.state, Number(a.generation)]);
    expect(rows).toEqual([
      ["treasury/payout-agent", AgentState.RUNNING, 6],
      ["treasury/fx-report", AgentState.CRASHED, 3],
      ["payments-ops/refunds", AgentState.RUNNING, 11],
      ["payments-ops/disputes", AgentState.STOPPED, 4],
      ["risk/fraud-triage", AgentState.RUNNING, 9],
      ["risk/merchant-kyc", AgentState.RUNNING, 5],
      ["support/ticket-triage", AgentState.UPDATING, 23],
    ]);
  });

  it("waits on the spec's three approvals: the transfer at 1 of 2, the others for one approver", () => {
    const pending = seed.approvals.filter((a) => a.state === ApprovalState.PENDING);
    expect(pending.map((a) => `${a.toolServer}/${a.tool}`)).toEqual([
      "payouts/create_bank_transfer",
      "payments/issue_refund",
      "merchants/freeze_merchant",
    ]);
    expect(JSON.parse(pending[0]?.argumentsJson ?? "{}")).toMatchObject({ amount: 12_500_000, currency: "JPY" });
    // The transfer needs Treasury and Finance; Treasury has approved (M22k).
    expect(pending.map((a) => a.requiredApprovals)).toEqual([2, 1, 1]);
    expect(pending.map((a) => a.approvalsCounted)).toEqual([1, 0, 0]);
  });

  it("carries none of the SRE story's names", () => {
    const text = JSON.stringify([seed, PAYMENTS_TABLES, PAYMENTS_APPROVALS.extras, PAYMENTS_APPROVALS.history(NOW.getTime())], bigint);
    const policy = JSON.stringify(read(POLICY));
    for (const word of SRE_WORDS) {
      expect(text, word).not.toContain(word);
      expect(policy, word).not.toContain(word);
    }
  });
});

describe("payments demo handlers", () => {
  const transport = () => demoTransport(scenarioSeed("payments", NOW));

  it("serves the payments agents, their cards and approvals", async () => {
    const t = transport();
    const agents = await createClient(AgentService, t).listAgents({});
    expect(agents.agents.map((a) => a.name)).toContain("payout-agent");
    const payout = agents.agents.find((a) => a.name === "payout-agent");
    const card = await createClient(PolicyService, t).explainAgent({ agentId: payout?.id ?? "" });
    expect(card.card?.servers.map((s) => s.server)).toEqual(["payouts", "ledger-db"]);
    const approvals = await createClient(ApprovalService, t).listApprovals({});
    expect(approvals.approvals.map((a) => a.tool)).toEqual(["create_bank_transfer", "issue_refund", "freeze_merchant"]);
  });

  it("validates and diffs the payments change against the payments active bundle", async () => {
    const policy = createClient(PolicyService, transport());
    const change = await pack(read(join(POLICY, "change")));
    // The same hashes `fort policy validate src/demo/payments/policy/{active,change}` prints, with
    // 0 errors: the real compiler accepts both, and the console and the CLI pack alike.
    expect(change.hash).toBe("sha256:115d7bc2d736e24dfcfe533616a7ce55017fbd4c885b70dcba267d2e67b643a5");
    expect((await pack(read(join(POLICY, "active")))).hash).toBe("sha256:636c2922ebd251722808908641b3fc135934a2af9bb1285f2c53a78dd82eca19");
    const bundle = { format: BundleFormat.TAR, archive: change.tar };
    const v = await policy.validateBundle({ bundle });
    expect(v.ok).toBe(true);
    const active = await policy.getActiveBundle({});
    expect(active.appliedBy?.display).toBe("Yuki Nakamura");
    const d = await policy.diffBundle({ bundle });
    const rows = [...(d.diff?.agents ?? []), ...(d.diff?.toolServers ?? [])].map((c) => [c.kind, `${c.project}/${c.name}`, c.effect]);
    expect(rows).toEqual([
      [ChangeKind.CHANGED, "payments-ops/refunds", RuntimeEffect.NONE],
      [ChangeKind.CHANGED, "risk/fraud-triage", RuntimeEffect.RECREATE],
      [ChangeKind.ADDED, "treasury/ap-agent", RuntimeEffect.CREATE],
      [ChangeKind.CHANGED, "treasury/fx-report", RuntimeEffect.RECREATE],
      [ChangeKind.CHANGED, "treasury/payouts", RuntimeEffect.RECREATE],
    ]);
    // Aiko may apply it: the change touches treasury, payments-ops and risk, all hers.
    const req = { bundle, expectedActiveBundleHash: d.activeBundleHash, requestId: crypto.randomUUID(), dryRun: false };
    const applied = await policy.applyBundle(req);
    expect([applied.bundleHash, applied.previousBundleHash]).toEqual([change.hash, active.bundleHash]);
    expect((await policy.getActiveBundle({})).bundleHash).toBe(change.hash);
  });
});
