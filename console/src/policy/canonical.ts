// The canonical bundle and its hash (design/01 §2.3, POL-001; design/17 §3.6). Mirrors
// crates/fort-warden-policy/src/source/hash.rs: a folder is packed exactly as `fort` packs it,
// and a tar must already be canonical. The server re-canonicalises whatever it receives and
// refuses it unless the bytes are identical, so a packing bug can only produce a refusal.
import { create } from "@bufbuild/protobuf";

import { type Diagnostic, DiagnosticSchema, DiagnosticSeverity } from "../gen/fort/v1/common_pb.js";
import { type BundleFile, collect, MAX_BUNDLE_BYTES, MAX_FILES, type SourceFile } from "./layout.js";
import { readTar, writeTar } from "./tar.js";

export type { BundleFile, SourceFile } from "./layout.js";

/** The largest tar a bundle within its limits can produce; larger input is refused unread. */
const MAX_TAR_BYTES = MAX_FILES * 1024 + MAX_BUNDLE_BYTES + 1024;

/** Where a bundle comes from. */
export type BundleSource =
  | { readonly kind: "dir"; readonly files: readonly SourceFile[] }
  | { readonly kind: "tar"; readonly bytes: Uint8Array };

/** A bundle in canonical form. */
interface CanonicalBundle {
  /** The canonical POSIX ustar bytes. */
  readonly tar: Uint8Array<ArrayBuffer>;
  /** `sha256:<64 lowercase hex>` of `tar`. */
  readonly hash: string;
  /** The included files with their normalised content, sorted by path. */
  readonly files: readonly BundleFile[];
}

/** The packer's answer: the bundle, or the diagnostics that refuse it. */
export type PackResult =
  | { readonly ok: true; readonly bundle: CanonicalBundle }
  | { readonly ok: false; readonly diagnostics: readonly Diagnostic[] };

const utf8 = new TextEncoder();
const lenient = new TextDecoder("utf-8");

function refused(code: string, message: string): PackResult {
  return {
    ok: false,
    diagnostics: [create(DiagnosticSchema, { severity: DiagnosticSeverity.ERROR, code: `POL-${code}`, message })],
  };
}

const NOT_CANONICAL = "bundle tar is not canonical: re-emitting it gives different bytes";

/** `sha256:<hex>` of `bytes`, with the browser's Web Crypto. */
async function sha256(bytes: Uint8Array<ArrayBuffer>): Promise<string> {
  const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", bytes));
  return `sha256:${Array.from(digest, (b) => b.toString(16).padStart(2, "0")).join("")}`;
}

function sameBytes(a: Uint8Array, b: Uint8Array): boolean {
  return a.length === b.length && a.every((x, i) => x === b[i]);
}

/** The tar's entries as source files, or `undefined` when it isn't a readable tar. */
function tarFiles(bytes: Uint8Array): SourceFile[] | undefined {
  // Every entry takes at least one block, so this never cuts a bundle short.
  const entries = readTar(bytes, Math.floor(MAX_TAR_BYTES / 512));
  if (entries === undefined) return undefined;
  const files: SourceFile[] = [];
  for (const e of entries) {
    let path: string;
    try {
      path = new TextDecoder("utf-8", { fatal: true }).decode(e.path);
    } catch {
      path = lenient.decode(e.path);
    }
    files.push({ path, size: e.data.length, read: () => Promise.resolve(e.data) });
  }
  return files;
}

/** Packs a source into its canonical tar and hash (design/01 §2.3). */
export async function canonicalBundle(source: BundleSource): Promise<PackResult> {
  let files: readonly SourceFile[];
  if (source.kind === "dir") {
    files = source.files;
  } else {
    if (source.bytes.length > MAX_TAR_BYTES) return refused("E0106", "bundle tar is larger than any bundle within the limits");
    const entries = tarFiles(source.bytes);
    if (entries === undefined) return refused("E0306", NOT_CANONICAL);
    files = entries;
  }
  const layout = await collect(files, source.kind === "dir");
  if ("diagnostics" in layout) return { ok: false, diagnostics: layout.diagnostics };
  const tar = writeTar(layout.files.map((f) => ({ path: f.path, data: utf8.encode(f.content) })));
  if (tar === undefined) return refused("E0901", "internal error: an included path does not fit a ustar header");
  if (source.kind === "tar" && !sameBytes(source.bytes, tar)) return refused("E0306", NOT_CANONICAL);
  return { ok: true, bundle: { tar, hash: await sha256(tar), files: layout.files } };
}

/**
 * The files of a stored or picked tar, for showing them (the rule diff). It reads leniently:
 * every regular file of the tar, decoded as UTF-8, whatever the layout says.
 */
export function bundleFiles(bytes: Uint8Array): BundleFile[] | undefined {
  const entries = readTar(bytes, Math.floor(MAX_TAR_BYTES / 512));
  if (entries === undefined) return undefined;
  return entries.map((e) => ({ path: lenient.decode(e.path), content: lenient.decode(e.data) }));
}
