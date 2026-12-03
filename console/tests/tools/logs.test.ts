// The log buffer (CON-010): partial lines, CRLF, the line cap and visible escapes.
import { describe, expect, it } from "vitest";

import { LogBuffer, visible } from "../../src/pages/tools/logText.js";

const enc = (s: string) => new TextEncoder().encode(s);

describe("log buffer", () => {
  it("joins a line split across chunks and a multi-byte character split across chunks", () => {
    const b = new LogBuffer();
    b.push(enc("hel"));
    expect(b.snapshot()).toEqual(["hel"]);
    const euro = enc("€\n");
    b.push(euro.slice(0, 1));
    b.push(euro.slice(1));
    b.push(enc("next\r\n"));
    expect(b.snapshot()).toEqual(["hel€", "next"]);
  });

  it("keeps the newest 2,000 lines", () => {
    const b = new LogBuffer();
    b.push(enc(Array.from({ length: 2_100 }, (_, i) => `l${String(i)}\n`).join("")));
    const lines = b.snapshot();
    expect(lines).toHaveLength(2_000);
    expect(lines[0]).toBe("l100");
  });

  it("shows hidden characters as escapes and keeps tabs", () => {
    expect(visible("a\tb")).toBe("a\tb");
    expect(visible("\u0007​⁦x\u{E0041}")).toBe("\\u0007\\u200b\\u2066x\\ue0041");
  });
});
