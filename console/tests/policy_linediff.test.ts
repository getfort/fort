// @vitest-environment node
// The Policy page's line diff (design/17 §3.6: the rule diff, file-level +/- lines).
import { describe, expect, it } from "vitest";

import { diffLines, type Hunk } from "../src/policy/linediff.js";

/** linediff.ts's edit budget. */
const MAX_EDITS = 1_000;

const text = (lines: readonly string[]) => lines.map((l) => `${l}\n`).join("");
const marks = (h: Hunk) => h.lines.map((l) => `${l.kind === "same" ? " " : l.kind === "del" ? "-" : "+"}${l.text}`);
const numbered = Array.from({ length: 20 }, (_, i) => `line ${i + 1}`);

describe("line diff", () => {
  it("linediff_hunks_and_line_numbers", () => {
    const after = [...numbered];
    after[9] = "line 10 changed";
    const [h, ...rest] = diffLines(text(numbered), text(after));
    expect(rest).toHaveLength(0);
    expect(h && [h.oldStart, h.oldLines, h.newStart, h.newLines]).toEqual([7, 7, 7, 7]);
    expect(h && marks(h)).toEqual([" line 7", " line 8", " line 9", "-line 10", "+line 10 changed", " line 11", " line 12", " line 13"]);
    expect(h?.lines[3]).toMatchObject({ old: 10, new: undefined });
    expect(h?.lines[4]).toMatchObject({ old: undefined, new: 10 });
  });

  it("linediff_context_joins_and_splits", () => {
    const near = [...numbered];
    near[4] = "x";
    near[10] = "y";
    expect(diffLines(text(numbered), text(near))).toHaveLength(1);
    const far = [...numbered];
    far[1] = "x";
    far[18] = "y";
    expect(diffLines(text(numbered), text(far))).toHaveLength(2);
    const added = [...numbered.slice(0, 5), "new", ...numbered.slice(5)];
    const [h] = diffLines(text(numbered), text(added));
    expect(h && [h.oldStart, h.oldLines, h.newStart, h.newLines]).toEqual([3, 6, 3, 7]);
  });

  it("linediff_identical_and_empty_files", () => {
    expect(diffLines(text(numbered), text(numbered))).toEqual([]);
    expect(diffLines("", "")).toEqual([]);
    const [created] = diffLines("", "a\nb\n");
    expect(created && marks(created)).toEqual(["+a", "+b"]);
    const [removed] = diffLines("a\n", "");
    expect(removed && marks(removed)).toEqual(["-a"]);
  });

  it("linediff_budget_fallback", () => {
    // Two files within the 256 KiB limit with every line different: the budget stops the search
    // and the file shows as wholly replaced, quickly.
    const a = Array.from({ length: 19_000 }, (_, i) => `# a ${i}`);
    const b = Array.from({ length: 19_000 }, (_, i) => `# b ${i}`);
    const started = performance.now();
    const [h, ...rest] = diffLines(text(a), text(b));
    expect(performance.now() - started).toBeLessThan(1_000);
    expect(rest).toHaveLength(0);
    expect(h && [h.oldLines, h.newLines]).toEqual([19_000, 19_000]);
    expect(h?.lines.slice(0, 19_000).every((l) => l.kind === "del")).toBe(true);

    // Exactly the budget is searched; one edit more falls back. Here the shortest script keeps
    // "z" unchanged and needs `deletes` + 2 edits.
    const pair = (deletes: number) =>
      diffLines(text([...Array.from({ length: deletes }, (_, i) => `d${i}`), "z", "t1"]), text(["z", "t2"]));
    const kinds = (hunks: Hunk[]) => hunks.flatMap((h) => h.lines.filter((l) => l.text === "z").map((l) => l.kind));
    expect(kinds(pair(MAX_EDITS - 2))).toEqual(["same"]);
    expect(kinds(pair(MAX_EDITS - 1))).toEqual(["del", "add"]);
  });
});
