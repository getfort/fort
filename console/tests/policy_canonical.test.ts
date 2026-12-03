// @vitest-environment node
// The console's canonical packer (design/01 §2.3, design/17 §3.6) against the warden's golden
// vectors, and the cases of crates/fort-warden-policy/src/source/*_tests.rs mirrored.
import { readdirSync, readFileSync, statSync } from "node:fs";
import { join, relative, sep } from "node:path";

import { describe, expect, it } from "vitest";

import { bundleFiles, canonicalBundle, type SourceFile } from "../src/policy/canonical.js";
import { normalize } from "../src/policy/normalize.js";
import { readTar, splitPath, writeTar } from "../src/policy/tar.js";

const VECTORS = join(import.meta.dirname, "../../crates/fort-warden-policy/tests/vectors/bundle");
const utf8 = new TextEncoder();

/** Every file under `root`, as the folder picker would list them. */
function folder(root: string): SourceFile[] {
  const out: SourceFile[] = [];
  const walk = (dir: string) => {
    for (const name of readdirSync(dir)) {
      const full = join(dir, name);
      if (statSync(full).isDirectory()) walk(full);
      else {
        const bytes = new Uint8Array(readFileSync(full));
        out.push({ path: relative(root, full).split(sep).join("/"), size: bytes.length, read: () => Promise.resolve(bytes) });
      }
    }
  };
  walk(root);
  return out;
}

function files(entries: readonly (readonly [string, string | Uint8Array])[]): SourceFile[] {
  return entries.map(([path, data]) => {
    const bytes = typeof data === "string" ? utf8.encode(data) : data;
    return { path, size: bytes.length, read: () => Promise.resolve(bytes) };
  });
}

const ROOT = ["fort.yaml", "kind: Bundle\n"] as const;
const PROJECT = ["projects/p/project.yaml", "kind: Project\n"] as const;

async function pack(entries: readonly (readonly [string, string | Uint8Array])[], kind: "dir" | "tar" = "dir") {
  if (kind === "dir") return canonicalBundle({ kind: "dir", files: files(entries) });
  // A tar of the entries in path order: what is under test is the layout, not the order.
  const sorted = [...entries].sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0));
  const tar = writeTar(sorted.map(([path, d]) => ({ path, data: typeof d === "string" ? utf8.encode(d) : d })));
  if (tar === undefined) throw new Error("unwritable");
  return canonicalBundle({ kind: "tar", bytes: tar });
}

async function errs(entries: readonly (readonly [string, string | Uint8Array])[], kind: "dir" | "tar" = "tar") {
  const r = await pack(entries, kind);
  if (r.ok) throw new Error("expected diagnostics");
  return r.diagnostics.map((d) => [d.code, d.file] as const);
}

async function included(entries: readonly (readonly [string, string | Uint8Array])[], kind: "dir" | "tar" = "tar") {
  const r = await pack(entries, kind);
  if (!r.ok) throw new Error(JSON.stringify(r.diagnostics.map((d) => d.code)));
  return r.bundle.files.map((f) => f.path);
}

describe("canonical bundle", () => {
  it("pol_001_console_canonical_vectors", async () => {
    // contract: POL-001 (C-20: the console packs design/01's vector byte for byte; the golden
    // hash is the warden's, so the same hash means the same tar)
    const golden = readFileSync(join(VECTORS, "basic.sha256"), "utf8").trim();
    const r = await canonicalBundle({ kind: "dir", files: folder(join(VECTORS, "basic")) });
    if (!r.ok) throw new Error(JSON.stringify(r.diagnostics));
    expect(r.bundle.hash).toBe(golden);
    // The tar it wrote is itself canonical: a server re-emitting it gets the same bytes.
    const again = await canonicalBundle({ kind: "tar", bytes: r.bundle.tar });
    expect(again.ok && again.bundle.hash).toBe(golden);
    expect(bundleFiles(r.bundle.tar)?.map((f) => f.path)).toEqual(r.bundle.files.map((f) => f.path));
  });

  it("pol_001_console_normalisation", () => {
    // contract: POL-001
    const norm = (s: string | Uint8Array) => normalize(typeof s === "string" ? utf8.encode(s) : s);
    expect(norm("a: 1\r\nb: 2\r\n")).toBe("a: 1\nb: 2\n");
    expect(norm("a: 1\rb: 2")).toBe("a: 1\nb: 2\n");
    expect(norm("a\r\r\nb")).toBe("a\n\nb\n");
    expect(norm("\u{feff}a: 1\n")).toBe("a: 1\n");
    expect(norm("a\u{feff}\n")).toBe("a\u{feff}\n");
    expect(norm("")).toBe("");
    expect(norm("\u{feff}")).toBe("");
    expect(norm("x  \t# kept \n")).toBe("x  \t# kept \n");
    expect(norm(new Uint8Array([0x61, 0x3a, 0x20, 0xff, 0x0a]))).toBeUndefined();
    expect(norm(new Uint8Array([0xef, 0xbb]))).toBeUndefined();
    expect(norm("\u{feff}\u{feff}a\n")).toBeUndefined();
  });

  it("pol_001_console_layout", async () => {
    // contract: POL-001 (design/01 §2.1: included, ignored and refused paths)
    expect(
      await included([
        ["projects/p/rulesets/r.yaml", "x\n"], ROOT, ["README.md", "x"], ["README", "x"], ["LICENSE-APACHE", "x"],
        ["NOTICE", "x"], ["CHANGES.md", "x"], ["docs/x.yaml", "x"], [".github/workflows/ci.yml", "x"],
        ["projects/.hidden/x", "x"], ["projects/p/.keep", "x"], ["projects/p/notes.md", "x"],
        ["projects/p/agents/.a.yaml", "x"], ["projects/p/agents/a.yaml", "x\n"], ["projects/p/tool-servers/s.yaml", "x\n"], PROJECT,
      ], "dir"),
    ).toEqual(["fort.yaml", "projects/p/agents/a.yaml", "projects/p/project.yaml", "projects/p/rulesets/r.yaml", "projects/p/tool-servers/s.yaml"]);

    const one = (path: string) => errs([ROOT, PROJECT, [path, "x: 1\n"]]);
    const at = (code: string, path: string | undefined) => [[`POL-${code}`, path]];
    expect(await one("projects/p/agents/a.yml")).toEqual(at("E0301", "projects/p/agents/a.yml"));
    expect(await one("fort.yml")).toEqual(at("E0301", "fort.yml"));
    expect(await one("projects/x.md")).toEqual(at("E0301", "projects/x.md"));
    expect(await one("projects/p/agents/sub/a.yaml")).toEqual(at("E0301", "projects/p/agents/sub/a.yaml"));
    expect(await one("src/x.yaml")).toEqual(at("E0301", "src/x.yaml"));
    expect(await one("tests/x.yaml")).toEqual(at("E0302", "tests/x.yaml"));
    for (const dir of ["roles", "rbac", "bindings"]) expect(await one(`${dir}/admin.yaml`)).toEqual(at("E0702", `${dir}/admin.yaml`));
    // A folder reports a refused directory once, as the CLI's walk does.
    expect(await errs([ROOT, PROJECT, ["tests/a.yaml", "x"], ["tests/b.yaml", "x"]], "dir")).toEqual(at("E0302", "tests"));

    expect(await one("projects/p/agents/A.yaml")).toEqual(at("E0304", "projects/p/agents/A.yaml"));
    expect(await one("projects/p/agents/a b.yaml")).toEqual(at("E0304", "projects/p/agents/a b.yaml"));
    expect(await included([ROOT, PROJECT, [`projects/p/agents/${"a".repeat(95)}.yaml`, "x\n"]])).toHaveLength(3);
    // Paths no ustar header can hold only exist in a folder.
    expect((await errs([ROOT, PROJECT, [`projects/p/agents/${"a".repeat(96)}.yaml`, "x\n"]], "dir"))[0]?.[0]).toBe("POL-E0304");
    expect((await errs([ROOT, [`projects/${"p".repeat(240)}/agents/a.yaml`, "x\n"]], "dir"))[0]?.[0]).toBe("POL-E0304");
    expect(await errs([ROOT, PROJECT, ROOT])).toEqual(at("E0304", "fort.yaml"));
    expect((await errs([ROOT, PROJECT, ["projects//project.yaml", "x\n"]]))[0]?.[0]).toBe("POL-E0301");

    expect(await errs([PROJECT])).toEqual(at("E0303", "fort.yaml"));
    expect(await errs([ROOT, ["projects/q/agents/a.yaml", "x\n"]])).toEqual(at("E0303", "projects/q/project.yaml"));
    expect(await errs([ROOT, ["projects/q/README.md", "x"]])).toEqual(at("E0303", "projects/q/project.yaml"));
    expect(await included([ROOT, ["projects/.q/README.md", "x"]], "dir")).toEqual(["fort.yaml"]);

    expect(await errs([["fort.yaml", new Uint8Array([0x61, 0xff, 0x0a])]])).toEqual(at("E0105", "fort.yaml"));
    expect(await errs([["fort.yaml", `${"x".repeat(256 << 10)}\n`]])).toEqual(at("E0106", "fort.yaml"));
    const crlf = "x\r\n".repeat(128 << 10);
    expect(await included([["fort.yaml", crlf.slice(0, -2)]], "dir")).toEqual(["fort.yaml"]);
  });

  it("pol_001_console_limits", async () => {
    // contract: POL-001 (2,000 files, 4 MiB, 50 projects, per-project counts)
    const agents = Array.from({ length: 101 }, (_, i) => [`projects/p/agents/a${i}.yaml`, "x\n"] as const);
    expect(await errs([...agents, ROOT, PROJECT])).toEqual([["POL-E0106", ""]]);
    expect(await included([...agents.slice(1), ROOT, PROJECT])).toHaveLength(102);
    const projects = Array.from({ length: 51 }, (_, i) => [`projects/p${i}/project.yaml`, "x\n"] as const);
    expect(await errs([...projects, ROOT])).toEqual([["POL-E0106", ""]]);
    const chunk = `${"x".repeat((200 << 10) - 1)}\n`;
    const big = Array.from({ length: 21 }, (_, i) => [`projects/p/rulesets/r${i}.yaml`, chunk] as const);
    expect(await errs([...big, ROOT, PROJECT])).toEqual([["POL-E0106", ""]]);
  });

  it("pol_001_console_tar", async () => {
    // contract: POL-001 (the ustar layout, and non-canonical tars refused like the server does)
    expect(splitPath("fort.yaml")).toEqual(["", "fort.yaml"]);
    const long = `projects/${"p".repeat(60)}/agents/${"a".repeat(60)}.yaml`;
    expect(splitPath(long)).toEqual([`projects/${"p".repeat(60)}/agents`, `${"a".repeat(60)}.yaml`]);
    expect(splitPath(`projects/p/agents/${"a".repeat(96)}.yaml`)).toBeUndefined();

    const FILES = [ROOT, ["projects/p/agents/a.yaml", "kind: Agent\n"], PROJECT] as const;
    const tar = writeTar(FILES.map(([path, d]) => ({ path, data: utf8.encode(d) })));
    if (tar === undefined) throw new Error("unwritable");
    const field = (from: number, to: number) => new TextDecoder().decode(tar.subarray(from, to));
    expect(field(100, 148)).toBe("0000644\u00000000000\u00000000000\u000000000000015\u000000000000000\u0000");
    expect([field(156, 157), field(257, 265)]).toEqual(["0", "ustar\u000000"]);
    const block = tar.slice(0, 512);
    block.set(utf8.encode("        "), 148);
    const sum = block.reduce((n, b) => n + b, 0);
    expect(field(148, 156)).toBe(`${sum.toString(8).padStart(6, "0")}\u0000 `);
    expect(tar.length).toBe(3 * 1024 + 1024);
    expect(readTar(tar, 10)?.map((e) => new TextDecoder().decode(e.path))).toEqual(FILES.map(([p]) => p));
    const ok = await canonicalBundle({ kind: "tar", bytes: tar });
    expect(ok.ok && ok.bundle.files[1]?.content).toBe("kind: Agent\n");

    const refusedAs = async (bytes: Uint8Array | undefined) => {
      if (bytes === undefined) throw new Error("unwritable");
      const r = await canonicalBundle({ kind: "tar", bytes });
      return r.ok ? "accepted" : r.diagnostics.map((d) => d.code).join(",");
    };
    expect(await refusedAs(writeTar([...FILES].reverse().map(([path, d]) => ({ path, data: utf8.encode(d) }))))).toBe("POL-E0306");
    const mtime = tar.slice();
    mtime.set(utf8.encode("14677256120"), 136);
    expect(await refusedAs(mtime)).toBe("POL-E0306");
    const mode = tar.slice();
    mode.set(utf8.encode("0000755\0"), 100);
    expect(await refusedAs(mode)).toBe("POL-E0306");
    expect(await refusedAs(writeTar([{ path: "fort.yaml", data: utf8.encode("kind: Bundle\r\n") }, { path: PROJECT[0], data: utf8.encode(PROJECT[1]) }]))).toBe("POL-E0306");
    expect(await refusedAs(writeTar([{ path: "README.md", data: utf8.encode("x\n") }, { path: ROOT[0], data: utf8.encode(ROOT[1]) }]))).toBe("POL-E0306");
    const padded = new Uint8Array(tar.length + 512);
    padded.set(tar);
    expect(await refusedAs(padded)).toBe("POL-E0306");
    expect(await refusedAs(new Uint8Array())).toBe("POL-E0306");
    expect(await refusedAs(writeTar([{ path: "fort.yml", data: utf8.encode("x\n") }]))).toBe("POL-E0303,POL-E0301");
  });
});
