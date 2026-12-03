// Content normalisation: UTF-8, BOM, line endings (design/01 §2.3 step 2). Mirrors
// crates/fort-warden-policy/src/source/normalize.rs.

const BOM = "\u{feff}";

/**
 * Normalises one included file: valid UTF-8 (else `undefined`, E0105), one leading U+FEFF
 * removed (a second one is refused, so normalising canonical content never changes it), CRLF
 * and then lone CR turned into LF, and a final LF added to non-empty content that lacks one.
 * Nothing else changes: trailing spaces, tabs and comments are kept.
 */
export function normalize(raw: Uint8Array): string | undefined {
  let text: string;
  try {
    // ignoreBOM keeps the BOM in the text, so it is stripped here exactly once.
    text = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(raw);
  } catch {
    return undefined;
  }
  if (text.startsWith(BOM)) text = text.slice(BOM.length);
  if (text.startsWith(BOM)) return undefined;
  const out = text.replace(/\r\n?/g, "\n");
  return out !== "" && !out.endsWith("\n") ? `${out}\n` : out;
}
