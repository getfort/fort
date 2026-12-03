// contract: CON-010
// Tool logs are text: markup, bidi overrides, terminal escapes and invalid UTF-8 render
// literally, and a line split across chunks is shown whole (design/17 §3.8).
import { fireEvent, screen, within } from "@testing-library/react";
import { describe, expect, it } from "vitest";

import ToolsPage from "../../src/pages/tools/index.js";
import { expectLiteral } from "../support/payloads.js";
import { fakeFortd, renderAt } from "../projects/support.js";

const enc = (s: string) => new TextEncoder().encode(s);

describe("con_010_tool_logs_text_only", () => {
  it("renders hostile log bytes as literal text", async () => {
    const { transport } = fakeFortd({
      tools: {
        async *getToolLogs() {
          await Promise.resolve();
          yield { part: { case: "chunk", value: enc("<img src=x onerror=alert(1)>\n<b>x</b>\n") } };
          yield { part: { case: "chunk", value: enc("bidi \u202Eevil\u202C\ncolour \x1b[31mred\x1b[0m\n") } };
          yield { part: { case: "chunk", value: new Uint8Array([0x62, 0x61, 0x64, 0x20, 0xff, 0xfe, 0x0a]) } };
          yield { part: { case: "chunk", value: enc("hello wo") } };
          yield { part: { case: "heartbeat", value: {} } };
          yield { part: { case: "chunk", value: enc("rld\n") } };
        },
      },
    });
    renderAt("/tools", "/tools?server=ts_ops", ToolsPage, transport);
    const detail = await screen.findByRole("region", { name: /Tool server .*ops/ });
    fireEvent.click(within(detail).getByRole("button", { name: "Show logs" }));
    const log = await screen.findByRole("log");
    await within(log).findByText("hello world");
    expectLiteral(log, "<img src=x onerror=alert(1)>");
    expectLiteral(log, "<b>x</b>");
    // Invisible and control characters become visible escapes.
    expect(log.textContent).toContain("bidi \\u202eevil\\u202c");
    expect(log.textContent).toContain("colour \\u001b[31mred\\u001b[0m");
    expect(log.textContent).not.toContain("\u202E");
    expect(log.textContent).not.toContain("\x1b");
    // Invalid UTF-8 becomes the replacement character.
    expect(log.textContent).toContain("bad \uFFFD\uFFFD");
    expect(log.querySelector("b, img, [onerror], a")).toBeNull();
  });
});
