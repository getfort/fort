// contract: CON-010
// Every shared component that shows API text renders it literally: no element, no attribute,
// no markup parsed (design/17 §3.8, C-18 unit half).
import { render } from "@testing-library/react";
import { MemoryRouter } from "react-router";
import { describe, it } from "vitest";

import {
  Breadcrumbs,
  Card,
  DecisionDot,
  Dialog,
  MonoId,
  Notice,
  Pill,
  StatTile,
  Table,
  TextField,
} from "../src/design/index.js";
import { expectLiteral, PAYLOADS } from "./support/payloads.js";

const noop = () => undefined;

describe("con_010_text_only_components", () => {
  for (const p of PAYLOADS) {
    it(`renders ${JSON.stringify(p)} as text in every component`, () => {
      const cases = [
        <Pill tone="deny">{p}</Pill>,
        <DecisionDot decision="ask" label={p} />,
        <Card title={p} subtitle={p}>{p}</Card>,
        <StatTile label={p} value={p} detail={p} />,
        <Table columns={[{ key: "a", header: p, render: (r: string) => r }]} rows={[p]} rowKey={(r) => r} empty={p} />,
        <Table columns={[{ key: "a", header: "h", render: (r: string) => r }]} rows={[]} rowKey={(r) => r} empty={p} />,
        <TextField label={p} hint={p} value={p} error={p} onChange={noop} />,
        <TextField label={p} value={p} multiline onChange={noop} />,
        <Notice tone="warn">{p}</Notice>,
        <MonoId value={p} />,
        <MonoId value={`${p}${p}`} prefix={3} />,
        <MemoryRouter>
          <Breadcrumbs items={[{ label: p, to: "/" }, { label: p }]} />
        </MemoryRouter>,
      ];
      for (const element of cases) {
        const { container, unmount } = render(element);
        expectLiteral(textWithValues(container), p);
        unmount();
      }
      const { unmount } = render(
        <Dialog open title={p} eyebrow={p} onClose={noop} footer={p}>
          {p}
        </Dialog>,
      );
      expectLiteral(document.body, p);
      unmount();
    });
  }
});

/** Text plus input/textarea values, which are text the browser never parses as markup. */
function textWithValues(root: HTMLElement): HTMLElement {
  const clone = root.cloneNode(true) as HTMLElement;
  const fields = root.querySelectorAll<HTMLInputElement | HTMLTextAreaElement>("input, textarea");
  for (const f of Array.from(fields)) {
    const span = document.createElement("span");
    span.textContent = f.value;
    clone.append(span);
  }
  return clone;
}
