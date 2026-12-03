// Which paths are part of a bundle, which are ignored (and never read), and the bundle limits
// of `schema_version: 1` (design/01 §2.1, §2.2). Mirrors
// crates/fort-warden-policy/src/source/layout.rs: same classes, codes and limits.
import { create } from "@bufbuild/protobuf";

import { type Diagnostic, DiagnosticSchema, DiagnosticSeverity } from "../gen/fort/v1/common_pb.js";
import { normalize } from "./normalize.js";
import { splitPath } from "./tar.js";

/** At most this many included files per bundle. */
export const MAX_FILES = 2_000;
/** At most this many bytes of normalised content per bundle. */
export const MAX_BUNDLE_BYTES = 4 << 20;
/** At most this many bytes of normalised content per file (E0106). */
const MAX_FILE_BYTES = 256 << 10;
const MAX_PROJECTS = 50;
const MAX_PATH_BYTES = 255;
const MAX_PER_PROJECT: readonly [string, number][] = [["agents", 100], ["tool-servers", 50], ["rulesets", 100]];
/** A raw file over this can't normalise to MAX_FILE_BYTES (CRLF → LF at most halves it): refused unread. */
const MAX_RAW_FILE_BYTES = 2 * MAX_FILE_BYTES + 4;
/** At most this many errors are reported (then `E0001 too many errors`). */
const MAX_ERRORS = 200;

const utf8 = new TextEncoder();

/** One included file with its normalised content. */
export interface BundleFile {
  readonly path: string;
  readonly content: string;
}

/** One file of a source: its repo-relative path (`/` separators), size, and how to read it. */
export interface SourceFile {
  readonly path: string;
  readonly size: number;
  readonly read: () => Promise<Uint8Array>;
}

type Class = { kind: "include" | "walk" | "ignore" } | { kind: "reject"; code: string; why: string };

const INCLUDE: Class = { kind: "include" };
const WALK: Class = { kind: "walk" };
const IGNORE: Class = { kind: "ignore" };
const reject = (code: string, why: string): Class => ({ kind: "reject", code, why });

/** The extension, compared case-sensitively. */
function ext(name: string): string | undefined {
  const at = name.lastIndexOf(".");
  return at < 0 ? undefined : name.slice(at + 1);
}

function unexpected(name: string, isDir: boolean): Class {
  if (isDir) return reject("E0301", "unexpected directory");
  if (ext(name) === "yml") return reject("E0301", "unexpected file: only `.yaml` is accepted");
  return reject("E0301", "unexpected file");
}

/** Classifies `name` inside the directory `parent` (components from the repo root). */
function classify(parent: readonly string[], name: string, isDir: boolean): Class {
  if (name.startsWith(".")) return IGNORE;
  if (name === "") return unexpected(name, isDir);
  const [p0, , p2] = parent;
  if (parent.length === 0) {
    if (isDir) {
      if (name === "projects") return WALK;
      if (name === "docs") return IGNORE;
      if (name === "tests") return reject("E0302", "`tests/` is reserved");
      if (name === "roles" || name === "rbac" || name === "bindings") {
        return reject("E0702", "roles and bindings are not part of a policy bundle");
      }
      return unexpected(name, true);
    }
    if (name === "fort.yaml") return INCLUDE;
    if (["README", "LICENSE", "NOTICE"].some((p) => name.startsWith(p)) || ext(name) === "md") return IGNORE;
    return unexpected(name, false);
  }
  if (parent.length === 1 && p0 === "projects" && isDir) return WALK;
  if (parent.length === 2 && p0 === "projects") {
    if (isDir && (name === "agents" || name === "tool-servers" || name === "rulesets")) return WALK;
    if (!isDir && name === "project.yaml") return INCLUDE;
    if (!isDir && ext(name) === "md") return IGNORE;
  }
  if (parent.length === 3 && p0 === "projects" && !isDir && ext(name) === "yaml") {
    if (p2 === "agents" || p2 === "tool-servers" || p2 === "rulesets") return INCLUDE;
  }
  return unexpected(name, isDir);
}

/** Whether an included path follows the path rules (E0304). */
function pathOk(path: string): boolean {
  return (
    /^[a-z0-9][a-z0-9._/-]*$/.test(path) &&
    path.length <= MAX_PATH_BYTES &&
    path.split("/").every((s) => s !== "") &&
    splitPath(path) !== undefined
  );
}

function diagnostic(code: string, file: string | undefined, message: string): Diagnostic {
  return create(DiagnosticSchema, {
    severity: DiagnosticSeverity.ERROR,
    code: `POL-${code}`,
    message,
    ...(file !== undefined ? { file } : {}),
  });
}

/** Sorts like design/01's `diag::finish` (file, line, column, code, message), and caps errors. */
function finishDiagnostics(diags: Diagnostic[]): Diagnostic[] {
  const key = (d: Diagnostic) => [d.file, d.line, d.column, d.code, d.message] as const;
  const cmp = (a: Diagnostic, b: Diagnostic) => {
    const [ka, kb] = [key(a), key(b)];
    for (let i = 0; i < ka.length; i++) {
      const [x, y] = [ka[i] ?? "", kb[i] ?? ""];
      if (x !== y) return x < y ? -1 : 1;
    }
    return 0;
  };
  const sorted = [...diags].sort(cmp).filter((d, i, all) => i === 0 || cmp(d, all[i - 1] ?? d) !== 0);
  if (sorted.length <= MAX_ERRORS) return sorted;
  return [diagnostic("E0001", undefined, `more than ${MAX_ERRORS} errors; output truncated`), ...sorted.slice(0, MAX_ERRORS)];
}

/** Collects included files and layout diagnostics, as `layout.rs`'s `Collector` does. */
class Collector {
  readonly files: BundleFile[] = [];
  readonly diags: Diagnostic[] = [];
  readonly folded = new Set<string>();
  readonly projects = new Set<string>();
  count = 0;
  bytes = 0;

  reject(path: string, code: string, message: string): void {
    // `RepoPath`'s rule (fort-core): 1-4096 bytes, no NUL or backslash, no empty, . or .. segment.
    const valid =
      path.length >= 1 &&
      utf8.encode(path).length <= 4096 &&
      !/[\0\\]/.test(path) &&
      path.split("/").every((seg) => seg !== "" && seg !== "." && seg !== "..");
    this.diags.push(diagnostic(code, valid ? path : undefined, valid ? message : `${message}: ${JSON.stringify(path)}`));
  }

  overLimit(): boolean {
    return this.count > MAX_FILES || this.bytes > MAX_BUNDLE_BYTES;
  }

  async include(file: SourceFile, checkSize: boolean): Promise<void> {
    const { path } = file;
    if (!pathOk(path)) {
      this.reject(path, "E0304", "path breaks the path rules (`^[a-z0-9][a-z0-9._/-]*$`, at most 255 bytes)");
      return;
    }
    const folded = path.toLowerCase();
    if (this.folded.has(folded)) {
      this.reject(path, "E0304", "path appears twice (after ASCII case-folding)");
      return;
    }
    this.folded.add(folded);
    this.count += 1;
    if (this.overLimit()) return;
    // A folder's file over the raw limit is refused unread; a tar entry is already in memory.
    if (checkSize && file.size > MAX_RAW_FILE_BYTES) {
      this.reject(path, "E0106", "file is larger than 256 KiB");
      return;
    }
    let raw: Uint8Array;
    try {
      raw = await file.read();
    } catch {
      this.reject(path, "E0303", "cannot read file");
      return;
    }
    if (checkSize && raw.length > MAX_RAW_FILE_BYTES) {
      this.reject(path, "E0106", "file is larger than 256 KiB");
      return;
    }
    const content = normalize(raw);
    if (content === undefined) {
      this.reject(path, "E0105", "file is not valid UTF-8, or starts with two byte-order marks");
      return;
    }
    const size = utf8.encode(content).length;
    if (size > MAX_FILE_BYTES) {
      this.reject(path, "E0106", "file is larger than 256 KiB");
      return;
    }
    this.bytes += size;
    this.files.push({ path, content });
  }

  finish(): { files: BundleFile[] } | { diagnostics: Diagnostic[] } {
    if (this.overLimit()) {
      this.diags.push(diagnostic("E0106", undefined, `bundle is too large: at most ${MAX_FILES} files and ${MAX_BUNDLE_BYTES >> 20} MiB of content`));
    }
    const projects = new Map<string, Map<string, number>>([...this.projects].map((p) => [p, new Map()]));
    for (const path of this.folded) {
      const [top, project, dir, ...rest] = path.split("/");
      if (top !== "projects" || project === undefined || dir === undefined) continue;
      const counts = projects.get(project) ?? new Map<string, number>();
      projects.set(project, counts);
      if (rest.length === 1) counts.set(dir, (counts.get(dir) ?? 0) + 1);
    }
    const missing: string[] = [];
    if (!this.folded.has("fort.yaml")) missing.push("fort.yaml");
    for (const [project, counts] of [...projects].sort(([a], [b]) => (a < b ? -1 : 1))) {
      const required = `projects/${project}/project.yaml`;
      if (!this.folded.has(required)) missing.push(required);
      for (const [dir, max] of MAX_PER_PROJECT) {
        if ((counts.get(dir) ?? 0) > max) {
          this.diags.push(diagnostic("E0106", undefined, `project ${project} has more than ${max} files in \`${dir}/\``));
        }
      }
    }
    if (projects.size > MAX_PROJECTS) this.diags.push(diagnostic("E0106", undefined, `bundle has more than ${MAX_PROJECTS} projects`));
    for (const path of missing) this.reject(path, "E0303", "required file is missing");
    if (this.diags.length > 0) return { diagnostics: finishDiagnostics(this.diags) };
    return { files: [...this.files].sort((a, b) => (a.path < b.path ? -1 : a.path > b.path ? 1 : 0)) };
  }
}

/**
 * Applies the layout to a folder's files (`dirs` = true) or a tar's entries (`dirs` = false).
 * A folder reports a refused directory once, as `layout.rs`'s walk does; a tar reports each file
 * under it, as its `read_entries` does. Ignored files are never read.
 */
export async function collect(
  files: readonly SourceFile[],
  dirs: boolean,
): Promise<{ files: BundleFile[] } | { diagnostics: Diagnostic[] }> {
  const c = new Collector();
  const refusedDirs = new Set<string>();
  for (const file of files) {
    const parts = file.path.split("/");
    const name = parts.pop() ?? "";
    if (parts[0] === "projects" && parts[1] !== undefined && parts.length >= 2 && classify(["projects"], parts[1], true).kind === "walk") {
      c.projects.add(parts[1]);
    }
    let cls: Class = WALK;
    let refusedDir: string | undefined;
    for (let i = 0; i < parts.length; i++) {
      cls = classify(parts.slice(0, i), parts[i] ?? "", true);
      if (cls.kind !== "walk") {
        refusedDir = parts.slice(0, i + 1).join("/");
        break;
      }
    }
    if (cls.kind === "walk") cls = classify(parts, name, false);
    if (cls.kind === "include") await c.include(file, dirs);
    else if (cls.kind === "reject") {
      const where = dirs && refusedDir !== undefined ? refusedDir : file.path;
      if (!refusedDirs.has(where)) c.reject(where, cls.code, cls.why);
      if (dirs && refusedDir !== undefined) refusedDirs.add(where);
    }
  }
  return c.finish();
}
