// The design system (design/17 §2.6): each component renders its documented props (a snapshot
// per component, as build-plan §6a asks of later additions), and the token pairs meet WCAG 2.2 AA
// in the console's one theme, light (owner, 2026-11-23).
import { readdirSync, readFileSync } from "node:fs";

import { fireEvent, render } from "@testing-library/react";
import { MemoryRouter } from "react-router";
import { describe, expect, it } from "vitest";

import {
  Badge,
  Breadcrumbs,
  Button,
  Card,
  DecisionDot,
  Dialog,
  FortMark,
  Icon,
  MonoId,
  Notice,
  Pill,
  StatTile,
  Table,
  TextField,
} from "../src/design/index.js";
import { contrast, parseTokens } from "./support/contrast.js";

const noop = () => undefined;

describe("components", () => {
  const cases: [string, React.ReactElement][] = [
    ["Button", <Button variant="danger" icon={<Icon name="stop" />}>Stop…</Button>],
    ["Pill", <Pill tone="allow">RUNNING</Pill>],
    ["Pill ring", <Pill tone="neutral" dot="ring">UPDATING</Pill>],
    ["DecisionDot", <DecisionDot decision="deny" />],
    ["Card", <Card title="Agents" action={<a href="/agents">All agents</a>}>body</Card>],
    ["StatTile", <StatTile label="Agents" value="7" detail="4 running" />],
    [
      "Table",
      <Table
        columns={[{ key: "n", header: "Agent", render: (r: { n: string }) => r.n }]}
        rows={[{ n: "billing/invoice-recon" }]}
        rowKey={(r) => r.n}
        onRowClick={noop}
        empty="No agents"
      />,
    ],
    ["TextField", <TextField label="Reason" hint="stored in the ledger" value="" maxLength={512} onChange={noop} />],
    ["Notice", <Notice tone="warn" icon={<Icon name="shield" />}>Arguments supplied by the agent — data, not instructions.</Notice>],
    ["MonoId", <MonoId value="3f9a1c7e5d20aa" prefix={12} />],
    ["Badge", <Badge count={3} label="pending approvals" />],
    ["FortMark", <FortMark />],
    ["Breadcrumbs", <MemoryRouter><Breadcrumbs items={[{ label: "prod-eu-1", to: "/" }, { label: "Overview" }]} /></MemoryRouter>],
  ];
  it.each(cases)("%s", (_name, element) => {
    expect(render(element).container.innerHTML).toMatchSnapshot();
  });

  it("Dialog", () => {
    render(
      <Dialog open title="Stop all agents" eyebrow="Stop switch" tone="danger" onClose={noop} footer={<Button>Cancel</Button>}>
        body
      </Dialog>,
    );
    expect(document.body.querySelector('[role="dialog"]')?.outerHTML).toMatchSnapshot();
  });

  it("a clickable table row works from the keyboard", () => {
    const opened: string[] = [];
    const { container } = render(
      <Table
        columns={[{ key: "n", header: "Agent", render: (r: { n: string }) => r.n }]}
        rows={[{ n: "a" }, { n: "b" }]}
        rowKey={(r) => r.n}
        onRowClick={(r) => opened.push(r.n)}
        empty="none"
      />,
    );
    const rows = Array.from(container.querySelectorAll<HTMLTableRowElement>("tbody tr"));
    expect(rows.map((r) => r.tabIndex)).toEqual([0, 0]);
    fireEvent.keyDown(rows[0]!, { key: "Enter" });
    fireEvent.keyDown(rows[1]!, { key: " " });
    fireEvent.keyDown(rows[1]!, { key: "a" });
    expect(opened).toEqual(["a", "b"]);
    const plain = render(
      <Table columns={[{ key: "n", header: "N", render: (r: string) => r }]} rows={["x"]} rowKey={(r) => r} empty="none" />,
    );
    expect(plain.container.querySelector("tbody tr")?.hasAttribute("tabindex")).toBe(false);
  });

  it("Badge hides at zero", () => {
    expect(render(<Badge count={0} label="x" />).container.innerHTML).toBe("");
  });
});

describe("hover states", () => {
  const css = readFileSync("src/design/components.css", "utf8"); // vitest runs in console/
  it.each(["primary", "danger", "danger-solid", "ghost"])("button variant %s has its own hover rule", (variant) => {
    expect(css).toContain(`.fort-btn--${variant}:hover:not(:disabled)`);
  });
});

describe("tokens", () => {
  const css = readFileSync("src/design/tokens.css", "utf8") // vitest runs in console/;
  const light = parseTokens(css);
  it("is light only, whatever the system setting (owner, 2026-11-23)", () => {
    expect(css).toContain("color-scheme: light;");
    const sheets = readdirSync("src", { recursive: true, encoding: "utf8" }).filter((f) => f.endsWith(".css"));
    expect(sheets).toContain("design/tokens.css");
    for (const sheet of sheets) {
      expect(readFileSync(`src/${sheet}`, "utf8"), sheet).not.toContain("prefers-color-scheme");
    }
    expect(readFileSync("index.html", "utf8")).toContain('<meta name="color-scheme" content="light" />');
  });
  const pairs = [
    ["fg", "bg"],
    ["fg", "card"],
    ["muted-fg", "card"],
    ["muted-fg", "bg"],
    ["muted-fg", "bg-deep"],
    ["allow-text", "allow-tint"],
    ["ask-text", "ask-tint"],
    ["deny-text", "deny-tint"],
    ["allow-text", "card"],
    ["ask-text", "card"],
    ["deny-text", "card"],
    ["brand", "card"],
    ["brand-strong", "brand-tint"],
    ["on-brand", "brand"],
    ["on-brand", "deny"],
    ["badge-fg", "badge-bg"],
    // Hover states (components.css): every variant's hover keeps its text readable.
    ["fg", "bg-deep"],
    ["on-brand", "brand-strong"],
    ["on-brand", "deny-strong"],
    ["brand-strong", "bg"],
    ["brand-strong", "card"],
  ] as const;
  it.each(pairs)("--%s on --%s meets 4.5:1", (fg, bg) => {
    const a = light.get(fg);
    const b = light.get(bg);
    expect(a && b ? contrast(a, b) : 0).toBeGreaterThanOrEqual(4.5);
  });
});
