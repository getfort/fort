// Which story the demo tells (FU #186): the SRE team by default, Sorami Pay's payments with
// `?demo=payments` in the URL or a build with `VITE_DEMO_SCENARIO=payments` (the hosted demo).
import { PAYMENTS_TABLES } from "./payments/agents.js";
import { PAYMENTS_APPROVALS } from "./payments/approvals.js";
import { paymentsSeed } from "./payments/seed.js";
import { type DemoSeed, demoSeed } from "./seed.js";
import { type AgentTables, SRE_TABLES } from "./seed-agents.js";
import { type ApprovalTables, SRE_APPROVALS } from "./seed-approvals.js";

/** The demo's stories. */
export type Scenario = "sre" | "payments";

const KNOWN: readonly Scenario[] = ["sre", "payments"];

const known = (v: string | null | undefined): v is Scenario => KNOWN.includes(v as Scenario);

/**
 * The story for a page at `search` (its `location.search`) in a build whose
 * `VITE_DEMO_SCENARIO` is `build`. The URL wins, then the build; anything else is the SRE story.
 * An unknown name is reported once on the console and ignored.
 */
export function scenarioFor(search: string, build: string | undefined): Scenario {
  const asked = new URLSearchParams(search).get("demo");
  for (const v of [asked, build]) {
    if (v === null || v === undefined || v === "") continue;
    if (known(v)) return v;
    console.warn(`Unknown demo scenario "${v}"; showing the SRE demo`);
  }
  return "sre";
}

/** The seed of `scenario` at `now`. */
export function scenarioSeed(scenario: Scenario, now: Date): DemoSeed {
  return scenario === "payments" ? paymentsSeed(now) : demoSeed(now);
}

/** The agent data that goes with `seed`'s story. */
export function agentTables(seed: DemoSeed): AgentTables {
  return seed.scenario === "payments" ? PAYMENTS_TABLES : SRE_TABLES;
}

/** The approval data that goes with `seed`'s story. */
export function approvalTables(seed: DemoSeed): ApprovalTables {
  return seed.scenario === "payments" ? PAYMENTS_APPROVALS : SRE_APPROVALS;
}
