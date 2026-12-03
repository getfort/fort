// @vitest-environment node
// Reading ledger entries for display (design/04 §2.2–§2.3): actor, decision record, summaries.
import { create } from "@bufbuild/protobuf";
import { describe, expect, it } from "vitest";

import { LedgerEntrySchema } from "../src/gen/fort/v1/ledger_service_pb.js";
import { parseEntry, summary } from "../src/pages/ledger/entry.js";
import { exportCommands, fromSearch, NO_FILTERS, toRequest } from "../src/pages/ledger/query.js";
import { Order } from "../src/gen/fort/v1/ledger_service_pb.js";

const entry = (kind: string, core: Record<string, unknown>) =>
  create(LedgerEntrySchema, { streamId: "agent:a1", seq: 7n, ts: "2026-11-03T12:04:11.000Z", kind, entryJson: JSON.stringify({ kind, ...core }), hash: "ab".repeat(32) });

describe("ledger entries", () => {
  it("ledger_entry_summaries", () => {
    const decided = parseEntry(
      entry("approval_decided", {
        actor: { kind: "principal", principal_id: "usr_lina", via: "slack", display: "Lina Park" },
        decision: { layer: "fort_approvals", verdict: "allow", rule_ids: ["p/agents/a#r"], bundle_hash: "3f".repeat(32), engine_id: "cedar@4.14.0", call_hash: "c".repeat(64), grant_hash: "d".repeat(64) },
        payload: { approval_id: "apr_1", decision: "approve", scope: "once", step_up: { method: "slack" } },
      }),
    );
    expect(decided.actor).toBe("Lina Park via slack");
    expect(decided.decision).toMatchObject({ verdict: "allow", layer: "fort_approvals", ruleIds: ["p/agents/a#r"], callHash: "c".repeat(64) });
    expect(summary(decided)).toBe("approve · once · via slack");

    const denied = parseEntry(entry("approval_decided", { actor: { kind: "principal", principal_id: "usr_omar", via: "oidc" }, payload: { decision: "deny", comment: "wrong cluster", step_up: { method: "oidc_device" } } }));
    expect(summary(denied)).toBe("deny · via oidc · “wrong cluster”");

    const call = parseEntry(entry("tool_call_decided", { actor: { kind: "agent", agent_id: "a1", generation: 14 }, decision: { verdict: "deny", reason_code: "arc_deny_destructive" }, payload: { server: { scheme: "http", host: "host.openshell.internal", port: 7450, path: "/tools/ops/mcp" }, items: [{ tool: "delete_pod" }] } }));
    expect([call.actor, summary(call), call.decision?.reasonCode]).toEqual(["agent (generation 14)", "ops/delete_pod", "arc_deny_destructive"]);

    // A server reference without a relay path: the tool alone.
    expect(summary(parseEntry(entry("tool_call_decided", { actor: {}, payload: { server: { host: "host.openshell.internal" }, items: [{ tool: "get_logs" }] } })))).toBe("get_logs");
    expect(summary(parseEntry(entry("bundle_applied", { actor: { kind: "principal", principal_id: "u" }, payload: { bundle_hash: "3f9a1c7e5d20aa", diff: { agents_changed: ["a", "b"] } } })))).toBe("bundle 3f9a1c7e5d20 · 2 agents changed");
    expect(summary(parseEntry(entry("probe_run", { actor: {}, payload: { blocked: 12, succeeded: 0, errors: 0 } })))).toBe("escape test · 12 blocked, 0 succeeded, 0 errors");
    expect(summary(parseEntry(entry("stop_applied", { actor: {}, payload: { scope: "all", reason: "incident" } })))).toBe("stop all agents · incident");
    expect(summary(parseEntry(entry("future_kind", { actor: {}, payload: { zeta: 1, alpha: 2 } })))).toBe("alpha, zeta");

    const broken = parseEntry(create(LedgerEntrySchema, { kind: "approval_decided", entryJson: "{not json" }));
    expect([broken.core, summary(broken), broken.decision]).toEqual([undefined, "entry could not be read", undefined]);
  });

  it("ledger_query_request", () => {
    // design/17 §3.7: newest first, 100 per page, bodies never requested.
    const f = { ...fromSearch(new URLSearchParams("stream=agent:a1&approval=apr_1")), from: "2026-11-03T12:00", kind: "approval_decided" };
    const req = toRequest(f, "tok");
    expect(req.streamIds).toEqual(["agent:a1"]);
    expect([req.approvalId, req.kinds, req.pageSize, req.pageToken, req.order, req.includeBody]).toEqual(["apr_1", ["approval_decided"], 100, "tok", Order.DESC, false]);
    expect(Number(req.fromTs?.seconds)).toBe(Date.parse("2026-11-03T12:00:00Z") / 1000);
    expect(req.toTs).toBeUndefined();
    expect(toRequest(NO_FILTERS).streamIds).toEqual([]);
  });

  it("ledger_export_command", () => {
    expect(exportCommands({ ...NO_FILTERS, stream: "agent:a1", from: "2026-11-03T12:00" })).toEqual([
      "fort ledger export --stream agent:a1 --since 2026-11-03T12:00:00.000Z --out ./fort-ledger-export",
      "fort ledger verify ./fort-ledger-export",
    ]);
    expect(exportCommands({ ...NO_FILTERS, stream: "x'; rm -rf /" })[0]).toBe("fort ledger export --stream 'x'\\''; rm -rf /' --out ./fort-ledger-export");
  });
});
