// The deterministic POSIX ustar writer and the reader for bundle tars (design/01 §2.3 step 4).
// Mirrors crates/fort-warden-policy/src/source/tar.rs byte for byte: the server re-emits every
// tar it receives and refuses it unless the bytes are identical.

const BLOCK = 512;
const NAME_LEN = 100;
const PREFIX_LEN = 155;
const CHKSUM_AT = 148;

const utf8 = new TextEncoder();

/** One regular file of a tar. */
export interface TarEntry {
  readonly path: Uint8Array;
  readonly data: Uint8Array;
}

/**
 * Splits a path into ustar `[prefix, name]`: the whole path as the name when it fits in 100
 * bytes, else split at the last `/` so that prefix ≤ 155 and name ≤ 100 bytes. `undefined` when
 * no split fits (E0304).
 */
export function splitPath(path: string): [string, string] | undefined {
  if (utf8.encode(path).length <= NAME_LEN) return ["", path];
  const at = path.lastIndexOf("/");
  if (at < 0) return undefined;
  const prefix = path.slice(0, at);
  const name = path.slice(at + 1);
  const nameLen = utf8.encode(name).length;
  return utf8.encode(prefix).length <= PREFIX_LEN && nameLen > 0 && nameLen <= NAME_LEN ? [prefix, name] : undefined;
}

function put(h: Uint8Array, at: number, text: string): void {
  h.set(utf8.encode(text), at);
}

function header(path: string, size: number): Uint8Array | undefined {
  const split = splitPath(path);
  if (split === undefined) return undefined;
  const sizeField = size.toString(8).padStart(11, "0");
  if (sizeField.length !== 11) return undefined;
  const h = new Uint8Array(BLOCK);
  put(h, 0, split[1]); // name
  put(h, 100, "0000644\0"); // mode
  put(h, 108, "0000000\0"); // uid
  put(h, 116, "0000000\0"); // gid
  put(h, 124, `${sizeField}\0`);
  put(h, 136, "00000000000\0"); // mtime
  put(h, CHKSUM_AT, "        "); // chksum, as spaces while summing
  put(h, 156, "0"); // typeflag: regular file
  put(h, 257, "ustar\0");
  put(h, 263, "00");
  put(h, 345, split[0]); // prefix; linkname, uname, gname, devmajor, devminor stay NUL
  const sum = h.reduce((n, b) => n + b, 0);
  put(h, CHKSUM_AT, `${sum.toString(8).padStart(6, "0")}\0 `);
  return h;
}

/** Writes the canonical tar of files already sorted by path; `undefined` when a path can't be stored. */
export function writeTar(files: readonly { readonly path: string; readonly data: Uint8Array }[]): Uint8Array<ArrayBuffer> | undefined {
  const parts: Uint8Array[] = [];
  let length = 0;
  for (const f of files) {
    const h = header(f.path, f.data.length);
    if (h === undefined) return undefined;
    parts.push(h, f.data);
    length += BLOCK + Math.ceil(f.data.length / BLOCK) * BLOCK;
  }
  const out = new Uint8Array(length + 2 * BLOCK);
  let at = 0;
  for (let i = 0; i < parts.length; i += 2) {
    const h = parts[i];
    const data = parts[i + 1];
    if (h === undefined || data === undefined) return undefined;
    out.set(h, at);
    out.set(data, at + BLOCK);
    at += BLOCK + Math.ceil(data.length / BLOCK) * BLOCK;
  }
  return out;
}

function cstr(field: Uint8Array): Uint8Array {
  const end = field.indexOf(0);
  return end < 0 ? field : field.subarray(0, end);
}

function octal(field: Uint8Array): number | undefined {
  const digits = cstr(field);
  if (digits.length === 0) return undefined;
  let n = 0;
  for (const d of digits) {
    if (d < 0x30 || d > 0x37) return undefined;
    n = n * 8 + (d - 0x30);
    if (!Number.isSafeInteger(n)) return undefined;
  }
  return n;
}

/**
 * Reads the regular files of a tar. `undefined` for anything a canonical tar never contains or
 * a truncated archive: another entry type, a bad size field, data past the end, or no
 * end-of-archive block. At most `maxEntries` entries are read (`undefined` beyond).
 */
export function readTar(bytes: Uint8Array, maxEntries: number): TarEntry[] | undefined {
  const entries: TarEntry[] = [];
  let at = 0;
  for (;;) {
    if (at + BLOCK > bytes.length) return undefined;
    const h = bytes.subarray(at, at + BLOCK);
    if (h.every((b) => b === 0)) return entries;
    if (entries.length === maxEntries || h[156] !== 0x30) return undefined;
    const size = octal(h.subarray(124, 136));
    if (size === undefined) return undefined;
    const start = at + BLOCK;
    if (start + size > bytes.length) return undefined;
    const name = cstr(h.subarray(0, NAME_LEN));
    const prefix = cstr(h.subarray(345, 345 + PREFIX_LEN));
    const path = new Uint8Array(prefix.length + (prefix.length > 0 ? 1 : 0) + name.length);
    path.set(prefix);
    if (prefix.length > 0) path[prefix.length] = 0x2f;
    path.set(name, path.length - name.length);
    entries.push({ path, data: bytes.slice(start, start + size) });
    at = start + Math.ceil(size / BLOCK) * BLOCK;
  }
}
