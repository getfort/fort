// contract: CON-010
// Markup-like API strings stay text on the Overview, Agents and Agent pages and in the stop
// dialog (design/17 §3.8, C-18): no element is created, no href is built from them, no title.
import { create } from "@bufbuild/protobuf";
import { timestampFromMs } from "@bufbuild/protobuf/wkt";
import { fireEvent, screen } from "@testing-library/react";
import { describe, expect, it } from "vitest";

import { AgentState } from "../src/gen/fort/v1/agent_service_pb.js";
import { ApprovalState } from "../src/gen/fort/v1/approval_service_pb.js";
import { LedgerEntrySchema } from "../src/gen/fort/v1/ledger_service_pb.js";
import { CardOutcome, ToolSummary } from "../src/gen/fort/v1/policy_service_pb.js";
import { expectLiteral, PAYLOADS } from "./support/payloads.js";
import { agent, fakeFort, renderAt } from "./support/stop_fixtures.js";

const HOSTILE = [...PAYLOADS, '<a href="javascript:alert(1)">x</a>', "javascript:alert(1)"];

function transport(p: string) {
  const bot = agent("bot", { providers: [p], toolServers: [p], sandboxName: p, binaries: [p], imageDigest: p });
  const named = agent(p, { id: "agt_named", state: AgentState.FAILED, stateReason: p });
  return fakeFort({
    agents: [bot, named],
    permissions: [["agents:stop", "project:prj_ops"]],
    systemService: { getRuntimeInfo: () => ({ connected: false, lastError: p }) },
    policyService: {
      getActiveBundle: () => ({ bundleHash: p, engineId: p, appliedBy: { display: p } }),
      explainAgent: () => ({
        card: {
          bundleHash: p,
          providers: [p],
          servers: [{ server: p, tools: [{ tool: p, summary: ToolSummary.CONDITIONAL, lines: [{ outcome: CardOutcome.ASK, reason: p, conditions: [{ path: p, phrase: p }], ask: { summary: p } }] }] }],
          egress: [{ name: "e", host: p, access: p, rules: [p], allowedIps: [p], binaries: [p] }],
          tcpEgress: [{ name: "t", host: p }],
        },
      }),
    },
    ledgerService: {
      listStreams: () => ({ streams: [{ streamId: p }] }),
      queryLedger: () => ({
        entries: [
          create(LedgerEntrySchema, { streamId: "agent:agt_bot", seq: 1n, ts: p, kind: "stop_applied", entryJson: JSON.stringify({ payload: { reason: p } }) }),
          create(LedgerEntrySchema, { streamId: "agent:agt_bot", seq: 2n, ts: p, kind: "tool_call_decided", entryJson: JSON.stringify({ decision: { verdict: "deny", reason_code: p }, payload: { server: { path: p }, items: [{ tool: p }] } }) }),
          create(LedgerEntrySchema, { streamId: "agent:agt_bot", seq: 3n, ts: p, kind: p, entryJson: p }),
        ],
      }),
    },
    approvalService: {
      // Pending and decided approvals carry different notice and hash text, so each display is
      // checked on its own.
      listApprovals: (req) => {
        const pending = req.states.includes(ApprovalState.PENDING);
        const tag = pending ? "" : "decided ";
        return {
        approvals: [
          {
            id: p, agentId: "agt_bot", agentName: p, state: pending ? ApprovalState.PENDING : ApprovalState.DENIED,
            toolServer: p, tool: p, argumentsJson: p, argumentsNotice: `${tag}notice ${p}`, ruleIds: [p], grantHashPrefix: `${tag}hash ${p}`,
            refusalReason: p, decidedBy: { display: p }, decidedVia: p, expiresTime: timestampFromMs(Date.now() + 60_000),
            decisions: [{ comment: p }],
          },
        ],
        };
      },
    },
  });
}

/** CON-010 over everything on the page now. */
function expectTextOnly(p: string) {
  expectLiteral(document.body, p);
  expect(document.querySelectorAll("[title]")).toHaveLength(0);
  for (const a of Array.from(document.querySelectorAll("a"))) {
    const href = a.getAttribute("href") ?? "";
    expect(href.startsWith("/")).toBe(true);
    expect(href.toLowerCase()).not.toContain("javascript");
    expect(href).not.toContain(p);
  }
}

describe("con_010_agent_pages_text_only", () => {
  for (const p of HOSTILE) {
    it(`keeps ${JSON.stringify(p)} as text on the three pages and in the stop dialog`, { timeout: 30_000 }, async () => {
      let view = renderAt("/", transport(p));
      expect(await screen.findByText(`notice ${p}`)).toBeDefined();
      expect(await screen.findByText(`hash ${p}`)).toBeDefined();
      // The recently decided rows show both on their own (APR-008, APR-017).
      expect(await screen.findByText(`decided notice ${p}`)).toBeDefined();
      expect(await screen.findByText(`decided hash ${p}`)).toBeDefined();
      await screen.findAllByText("bot");
      expectTextOnly(p);
      view.unmount();

      view = renderAt("/agents", transport(p));
      await screen.findAllByText("bot");
      expectTextOnly(p);
      view.unmount();

      renderAt("/agents/ops/bot", transport(p));
      await screen.findByRole("heading", { level: 1, name: "bot" });
      await screen.findByText("Opaque TCP connections (not inspected by Fort)");
      await screen.findAllByText(`Stop applied · ${p}`);
      expectTextOnly(p);
      fireEvent.click(screen.getByRole("button", { name: "Stop agent" }));
      await screen.findByRole("dialog", { name: "Stop ops/bot" });
      await screen.findByText("1 pending approval will be refused");
      expectTextOnly(p);
    });
  }
});
