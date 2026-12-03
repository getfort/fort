// Tool logs are untrusted bytes (CON-010). They are decoded as UTF-8 (invalid bytes become
// U+FFFD), split into lines across chunk boundaries, and every control, bidi or invisible
// character is shown as a visible `\uXXXX` escape. The buffer keeps the newest lines only.

const MAX_LINES = 2_000;

/** True for characters a reader can't see but that change what text looks like. */
function hidden(cp: number): boolean {
  return (
    (cp < 0x20 && cp !== 0x09) ||
    (cp >= 0x7f && cp <= 0x9f) ||
    cp === 0x061c ||
    (cp >= 0x200b && cp <= 0x200f) ||
    (cp >= 0x2028 && cp <= 0x202e) ||
    (cp >= 0x2060 && cp <= 0x206f) ||
    cp === 0xfeff ||
    (cp >= 0xfff9 && cp <= 0xfffb) ||
    (cp >= 0xe0000 && cp <= 0xe0fff)
  );
}

/** `line` with every hidden character replaced by `\uXXXX`. @internal (tests) */
export function visible(line: string): string {
  let out = "";
  for (const ch of line) {
    const cp = ch.codePointAt(0) ?? 0;
    out += hidden(cp) ? `\\u${cp.toString(16).padStart(4, "0")}` : ch;
  }
  return out;
}

/** Lines of one log stream. */
export class LogBuffer {
  private readonly decoder = new TextDecoder("utf-8");
  private partial = "";
  private lines: string[] = [];

  /** Adds a chunk of bytes. */
  push(bytes: Uint8Array): void {
    const text = this.partial + this.decoder.decode(bytes, { stream: true });
    const parts = text.split("\n");
    this.partial = parts.pop() ?? "";
    for (const p of parts) this.lines.push(visible(p.endsWith("\r") ? p.slice(0, -1) : p));
    if (this.lines.length > MAX_LINES) this.lines = this.lines.slice(-MAX_LINES);
  }

  /** The lines so far, including an unfinished last line. */
  snapshot(): string[] {
    return this.partial === "" ? [...this.lines] : [...this.lines, visible(this.partial)];
  }
}
