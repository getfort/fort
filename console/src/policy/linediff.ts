// A line diff for the Policy page's rule diff (design/17 §3.6): Myers' O((N+M)·D) algorithm on
// the lines left after trimming the common head and tail, with an edit budget so a large,
// wholly different pair can't hold the browser's thread.

/** At most this many edits are searched for; past it the file shows as wholly replaced. */
const MAX_EDITS = 1_000;

/** One line of a hunk, with its line numbers (1-based) in the old and new file. */
interface DiffLine {
  readonly kind: "same" | "del" | "add";
  readonly old: number | undefined;
  readonly new: number | undefined;
  readonly text: string;
}

/** A run of changes with its context, as in `@@ -oldStart,oldLines +newStart,newLines @@`. */
export interface Hunk {
  readonly oldStart: number;
  readonly oldLines: number;
  readonly newStart: number;
  readonly newLines: number;
  readonly lines: readonly DiffLine[];
}

type Op = "same" | "del" | "add";

function lines(text: string): string[] {
  return text === "" ? [] : text.replace(/\n$/, "").split("\n");
}

/** The edit script turning `a` into `b`, or `undefined` past the budget. */
function myers(a: readonly string[], b: readonly string[], budget: number): Op[] | undefined {
  const n = a.length;
  const m = b.length;
  const maxD = Math.min(n + m, budget);
  const off = maxD + 1;
  const v = new Int32Array(2 * maxD + 3);
  const trace: Int32Array[] = [];
  let found = -1;
  for (let d = 0; d <= maxD && found < 0; d++) {
    for (let k = -d; k <= d; k += 2) {
      const down = k === -d || (k !== d && (v[off + k - 1] ?? 0) < (v[off + k + 1] ?? 0));
      let x = down ? (v[off + k + 1] ?? 0) : (v[off + k - 1] ?? 0) + 1;
      let y = x - k;
      while (x < n && y < m && a[x] === b[y]) {
        x++;
        y++;
      }
      v[off + k] = x;
      if (x >= n && y >= m) found = d;
    }
    trace.push(v.slice(off - d, off + d + 1));
  }
  if (found < 0) return undefined;
  const ops: Op[] = [];
  let x = n;
  let y = m;
  for (let d = found; d > 0; d--) {
    const prev = trace[d - 1];
    if (prev === undefined) return undefined;
    const at = (k: number) => prev[k + d - 1] ?? 0;
    const k = x - y;
    const down = k === -d || (k !== d && at(k - 1) < at(k + 1));
    const pk = down ? k + 1 : k - 1;
    const px = at(pk);
    const py = px - pk;
    while (x > px && y > py) {
      ops.push("same");
      x--;
      y--;
    }
    ops.push(down ? "add" : "del");
    if (down) y--;
    else x--;
  }
  while (x > 0 && y > 0) {
    ops.push("same");
    x--;
    y--;
  }
  return ops.reverse();
}

/** The hunks turning `before` into `after`, each with `context` unchanged lines around it. */
export function diffLines(before: string, after: string, context = 3): Hunk[] {
  const a = lines(before);
  const b = lines(after);
  let head = 0;
  while (head < a.length && head < b.length && a[head] === b[head]) head++;
  let tail = 0;
  while (tail < a.length - head && tail < b.length - head && a[a.length - 1 - tail] === b[b.length - 1 - tail]) tail++;
  const midA = a.slice(head, a.length - tail);
  const midB = b.slice(head, b.length - tail);
  const mid = myers(midA, midB, MAX_EDITS) ?? [...midA.map((): Op => "del"), ...midB.map((): Op => "add")];
  const ops: Op[] = [...Array<Op>(head).fill("same"), ...mid, ...Array<Op>(tail).fill("same")];

  const all: DiffLine[] = [];
  let i = 0;
  let j = 0;
  for (const op of ops) {
    if (op === "same") {
      all.push({ kind: op, old: i + 1, new: j + 1, text: a[i] ?? "" });
      i++;
      j++;
    } else if (op === "del") {
      all.push({ kind: op, old: i + 1, new: undefined, text: a[i] ?? "" });
      i++;
    } else {
      all.push({ kind: op, old: undefined, new: j + 1, text: b[j] ?? "" });
      j++;
    }
  }

  const hunks: Hunk[] = [];
  let k = 0;
  while (k < all.length) {
    if (all[k]?.kind === "same") {
      k++;
      continue;
    }
    const start = Math.max(0, k - context);
    let end = k;
    // A change within 2 × context lines of the last one joins the same hunk.
    for (;;) {
      while (end < all.length && all[end]?.kind !== "same") end++;
      let next = end;
      while (next < all.length && all[next]?.kind === "same") next++;
      if (next < all.length && next - end <= 2 * context) end = next;
      else break;
    }
    const stop = Math.min(all.length, end + context);
    hunks.push(hunk(all.slice(start, stop)));
    k = stop;
  }
  return hunks;
}

function hunk(lines: readonly DiffLine[]): Hunk {
  const olds = lines.filter((l) => l.old !== undefined);
  const news = lines.filter((l) => l.new !== undefined);
  // An empty side starts at the line before the change, as unified diffs number it.
  const oldStart = olds[0]?.old ?? (news[0]?.new ?? 1) - 1;
  const newStart = news[0]?.new ?? (olds[0]?.old ?? 1) - 1;
  return { oldStart, oldLines: olds.length, newStart, newLines: news.length, lines };
}
