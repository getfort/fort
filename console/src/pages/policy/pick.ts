// The two candidate sources of design/17 §3.6: a picked folder, packed by the canonical packer,
// and a `.tar` sent as it is.
import type { SourceFile } from "../../policy/canonical.js";

/** API-009: bundle RPCs take at most 16 MiB. */
const MAX_TAR_UPLOAD = 16 << 20;

/** The files of a folder picked with `webkitdirectory`, relative to the folder itself. */
export function folderFiles(picked: readonly File[]): { name: string; files: SourceFile[] } {
  let name = "";
  const files = picked.map((file) => {
    const rel = file.webkitRelativePath !== "" ? file.webkitRelativePath : file.name;
    const [top, ...rest] = rel.split("/");
    if (name === "" && top !== undefined && rest.length > 0) name = top;
    // The browser names every file after the picked folder: drop that first component.
    const path = rest.length > 0 ? rest.join("/") : rel;
    return { path, size: file.size, read: async () => new Uint8Array(await file.arrayBuffer()) };
  });
  return { name, files };
}

/** A picked `.tar`'s bytes, or why it can't be sent. */
export async function tarBytes(file: File): Promise<{ bytes: Uint8Array } | { tooLarge: true }> {
  if (file.size > MAX_TAR_UPLOAD) return { tooLarge: true };
  return { bytes: new Uint8Array(await file.arrayBuffer()) };
}
