// Recent activity rows: OCSF numeric outcomes are mapped (unknown is never an allow), and a batch
// names every call with its own verdict instead of pinning the entry's verdict on the first one.
import { create } from "@bufbuild/protobuf";
import { describe, expect, it } from "vitest";

import { LedgerEntrySchema } from "../src/gen/fort/v1/ledger_service_pb.js";
import { activityRow } from "../src/pages/agent/activityRow.js";

const entry = (kind: string, json: object) =>
  create(LedgerEntrySchema, { streamId: "agent:agt_x", seq: 7n, ts: "2026-11-03T12:03:58.000Z", kind, entryJson: JSON.stringify(json) });
const ocsf = (summary: object) => activityRow(entry("ocsf", { payload: { summary: { dst_host: "db.corp.internal", ...summary } } }));

describe("agent_activity_rows", () => {
  it("maps OCSF action and disposition ids, and keeps anything else unknown", () => {
    expect(ocsf({ disposition: "2" })).toMatchObject({ verdict: "deny", outcome: "Egress blocked" });
    expect(ocsf({ action: "2" })).toMatchObject({ verdict: "deny", outcome: "Egress blocked" });
    expect(ocsf({ action: "1", disposition: "1" })).toMatchObject({ verdict: "allow", outcome: "Egress" });
    expect(ocsf({ action: "Allowed", disposition: "Blocked" })).toMatchObject({ verdict: "deny" });
    expect(ocsf({})).toMatchObject({ verdict: undefined, outcome: "Egress, outcome unknown" });
    expect(ocsf({ disposition: "7" })).toMatchObject({ verdict: undefined, outcome: "Egress, outcome unknown" });
    expect(ocsf({ action: "99" })).toMatchObject({ verdict: undefined });
  });

  it("shows each call of a batch with its own verdict and outcome", () => {
    const row = activityRow(
      entry("tool_call_decided", {
        decision: { verdict: "deny", reason_code: "arc_deny_destructive" },
        payload: {
          server: { path: "/tools/ops/mcp" },
          batch: true,
          items: [
            { index: 0, tool: "get_logs", verdict: "allow" },
            { index: 1, tool: "delete_pod", verdict: "deny", reason_code: "arc_deny_destructive" },
            { index: 2, tool: "restart_deployment", verdict: "ask", approval_id: "apr_9" },
          ],
        },
      }),
    );
    expect(row).toMatchObject({ verdict: "deny", call: "3 calls" });
    expect(row.items.map((i) => [i.call, i.verdict, i.outcome, i.code])).toEqual([
      ["ops/get_logs", "allow", "Allowed by policy · not forwarded (batch denied)", undefined],
      ["ops/delete_pod", "deny", "Reason", "arc_deny_destructive"],
      ["ops/restart_deployment", "ask", "Approval", "apr_9"],
    ]);
  });

  it("says an allowed call in a batch waiting for approval is not forwarded yet", () => {
    const items = [{ tool: "get_logs", verdict: "allow" }, { tool: "restart_deployment", verdict: "ask", approval_id: "apr_9" }];
    const row = activityRow(entry("tool_call_decided", { decision: { verdict: "ask" }, payload: { server: { path: "/tools/ops/mcp" }, items } }));
    expect(row.items[0]?.outcome).toBe("Allowed by policy · waits for the batch approval");
  });

  it("keeps a single call on one line", () => {
    const row = activityRow(entry("tool_call_decided", { decision: { verdict: "allow" }, payload: { server: { path: "/tools/ops/mcp" }, items: [{ tool: "get_logs", verdict: "allow" }] } }));
    expect(row).toMatchObject({ verdict: "allow", call: "ops/get_logs", outcome: "Forwarded to tool server ops", items: [] });
  });
});
