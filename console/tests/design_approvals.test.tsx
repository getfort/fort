// contract: CON-010
// The design components card M22e adds (build-plan §6a): a snapshot each, API text rendered
// literally, the tab bar's keys, and the code panel's contrast (the console is light only).
import { readFileSync } from "node:fs";

import { act, fireEvent, render } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { ChoiceCard, CodeBlock, Countdown, Spinner, Tabs } from "../src/design/index.js";
import { contrast, parseTokens } from "./support/contrast.js";
import { expectLiteral, PAYLOADS } from "./support/payloads.js";

const noop = () => undefined;
const NOW = Date.parse("2026-11-03T12:06:00Z");

beforeEach(() => {
  vi.useFakeTimers({ now: NOW });
});
afterEach(() => {
  vi.useRealTimers();
});

describe("approval components", () => {
  const cases: [string, React.ReactElement][] = [
    ["CodeBlock", <CodeBlock label="Arguments" text={'{\n  "namespace": "checkout"\n}'} />],
    ["Tabs", <Tabs label="Approvals" active="pending" onChange={noop} tabs={[{ id: "pending", label: "Pending", count: 3 }, { id: "decided", label: "Decided" }]} />],
    ["ChoiceCard", <ChoiceCard name="scope" value="once" checked title="This call once" detail="Only these exact arguments, one time." onSelect={noop} />],
    ["ChoiceCard disabled", <ChoiceCard name="scope" value="run" checked={false} disabled title="Rest of this run" detail="Not allowed by this rule." onSelect={noop} />],
    ["Countdown", <Countdown deadlineMs={NOW + 13 * 60_000 + 42_000} />],
    ["Countdown urgent with bar", <Countdown deadlineMs={NOW + 4 * 60_000 + 5_000} windowMs={15 * 60_000} size="lg" />],
    ["Countdown expired", <Countdown deadlineMs={NOW - 1} />],
    ["Spinner", <Spinner label="Waiting for sign-in" />],
  ];
  it.each(cases)("%s", (_name, element) => {
    expect(render(element).container.innerHTML).toMatchSnapshot();
  });

  it("Countdown ticks and turns red under five minutes", () => {
    const { container } = render(<Countdown deadlineMs={NOW + 5 * 60_000 + 2_000} />);
    expect(container.textContent).toBe("5:02");
    expect(container.querySelector(".fort-countdown--running")).not.toBeNull();
    act(() => {
      vi.advanceTimersByTime(3_000);
    });
    expect(container.textContent).toBe("4:59");
    expect(container.querySelector(".fort-countdown--urgent")).not.toBeNull();
  });

  it("Tabs move with the arrow keys", () => {
    const seen: string[] = [];
    const { getAllByRole } = render(
      <Tabs label="t" active="a" onChange={(id) => seen.push(id)} tabs={[{ id: "a", label: "A" }, { id: "b", label: "B" }]} />,
    );
    fireEvent.keyDown(getAllByRole("tab")[0]!, { key: "ArrowRight" });
    fireEvent.keyDown(getAllByRole("tab")[0]!, { key: "ArrowLeft" });
    expect(seen).toEqual(["b", "b"]);
  });

  for (const p of PAYLOADS) {
    it(`renders ${JSON.stringify(p)} as text`, () => {
      for (const element of [
        <CodeBlock label="x" text={`{\n  "x": "${p}"\n}`} />,
        <ChoiceCard name="n" value="v" checked={false} title={p} detail={p} onSelect={noop} />,
        <Tabs label="t" active="a" onChange={noop} tabs={[{ id: "a", label: p }]} />,
      ]) {
        const { container, unmount } = render(element);
        expectLiteral(container, p);
        unmount();
      }
    });
  }
});

describe("code panel contrast", () => {
  const css = readFileSync("src/design/approvals-kit.css", "utf8"); // vitest runs in console/
  const tokens = parseTokens(css);
  it("has no dark-theme override", () => {
    expect(css).not.toContain("prefers-color-scheme");
  });
  it.each([["code-fg", "code-bg"], ["code-muted", "code-bg"]])("--%s on --%s meets 4.5:1", (fg, bg) => {
    const a = tokens.get(fg);
    const b = tokens.get(bg);
    expect(a && b ? contrast(a, b) : 0).toBeGreaterThanOrEqual(4.5);
  });
});
