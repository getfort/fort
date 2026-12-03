// contract: CON-010
// CommandLine (card M22h; coordinator decision on PR #181): the command as plain text, a copy
// button that uses the clipboard or else selects the text, and never anything but the command.
import { fireEvent, render, screen } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";

import { CommandLine } from "../src/design/index.js";
import { expectLiteral, PAYLOADS } from "./support/payloads.js";

afterEach(() => {
  vi.restoreAllMocks();
  Reflect.deleteProperty(navigator, "clipboard");
});

describe("CommandLine", () => {
  it("snapshot", () => {
    expect(render(<CommandLine command="fort tool secret set ops/TOKEN --kind opaque --from-file TOKEN.txt" label="set TOKEN" />).container.innerHTML).toMatchSnapshot();
  });

  it.each(PAYLOADS)("renders %j as text", (p) => {
    const { container } = render(<CommandLine command={`fort x ${p}`} label={p} />);
    expectLiteral(container, p);
  });

  it("copies with the clipboard", async () => {
    const writeText = vi.fn(() => Promise.resolve());
    Object.defineProperty(navigator, "clipboard", { value: { writeText }, configurable: true });
    render(<CommandLine command="fort provider get anthropic" label="get" />);
    fireEvent.click(screen.getByRole("button", { name: /Copy/ }));
    expect(writeText).toHaveBeenCalledWith("fort provider get anthropic");
    expect(await screen.findByRole("button", { name: /Copied/ })).toBeTruthy();
  });

  it("selects the text when there is no clipboard", () => {
    render(<CommandLine command="fort provider get anthropic" label="get" />);
    fireEvent.click(screen.getByRole("button", { name: /Copy/ }));
    expect(window.getSelection()?.toString()).toBe("fort provider get anthropic");
    expect(screen.getByText(/press ⌘C or Ctrl\+C/)).toBeTruthy();
  });
});
