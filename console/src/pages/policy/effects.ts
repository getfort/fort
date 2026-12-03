// What each `RuntimeEffect` means for running agents (design/06 §3.4, R58), and the "If you
// apply" summary of a diff.
import type { Tone } from "../../design/index.js";
import { type BundleDiff, ChangeKind, type ObjectChange, RuntimeEffect } from "../../gen/fort/v1/policy_service_pb.js";

interface EffectText {
  readonly label: string;
  readonly tone: Tone;
  readonly dot: "filled" | "ring";
  readonly meaning: string;
}

const EFFECTS: Partial<Record<RuntimeEffect, EffectText>> = {
  [RuntimeEffect.NONE]: { label: "none", tone: "neutral", dot: "ring", meaning: "gate-only, takes effect at once" },
  [RuntimeEffect.CREATE]: { label: "create", tone: "allow", dot: "filled", meaning: "new sandbox" },
  [RuntimeEffect.UPDATE_IN_PLACE]: { label: "update in place", tone: "allow", dot: "filled", meaning: "network only, keeps running" },
  [RuntimeEffect.RECREATE]: { label: "recreate", tone: "ask", dot: "filled", meaning: "new generation" },
  [RuntimeEffect.DELETE]: { label: "delete", tone: "deny", dot: "filled", meaning: "sandbox removed" },
};

/** The pill and one-line meaning of an effect; `undefined` for a change with no runtime object. */
export function effectText(effect: RuntimeEffect): EffectText | undefined {
  return EFFECTS[effect];
}

/** The kind pill of a change. */
export function changeText(kind: ChangeKind): { label: string; tone: Tone } {
  if (kind === ChangeKind.ADDED) return { label: "Added", tone: "allow" };
  if (kind === ChangeKind.REMOVED) return { label: "Removed", tone: "deny" };
  return { label: "Changed", tone: "ask" };
}

/** One row of the change table. */
export interface ChangeRow {
  readonly key: string;
  readonly what: "project" | "agent" | "tool server";
  readonly change: ObjectChange;
  /** The file the object is declared in, for the rule diff. */
  readonly file: string;
}

/** The rows of a diff, projects first, as in policy.png. */
export function changeRows(diff: BundleDiff | undefined): ChangeRow[] {
  if (diff === undefined) return [];
  return [
    ...diff.projects.map((c) => ({ key: `p:${c.project}`, what: "project" as const, change: c, file: `projects/${c.project}/project.yaml` })),
    ...diff.agents.map((c) => ({ key: `a:${c.project}/${c.name}`, what: "agent" as const, change: c, file: `projects/${c.project}/agents/${c.name}.yaml` })),
    ...diff.toolServers.map((c) => ({ key: `t:${c.project}/${c.name}`, what: "tool server" as const, change: c, file: `projects/${c.project}/tool-servers/${c.name}.yaml` })),
  ];
}

/** "If you apply": how many objects each effect touches, in a fixed order. */
export function applySummary(rows: readonly ChangeRow[]): { effect: RuntimeEffect; count: number; names: string[] }[] {
  const order = [RuntimeEffect.RECREATE, RuntimeEffect.CREATE, RuntimeEffect.UPDATE_IN_PLACE, RuntimeEffect.DELETE, RuntimeEffect.NONE];
  return order
    .map((effect) => {
      const hit = rows.filter((r) => r.what !== "project" && r.change.effect === effect);
      return { effect, count: hit.length, names: hit.map((r) => r.change.name) };
    })
    .filter((s) => s.count > 0);
}
