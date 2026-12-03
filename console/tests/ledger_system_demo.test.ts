// The demo's Ledger and System services (card M22g; coordinator's decision on PR #182): every RPC
// the pages call answers, the approval trail is complete, and the all-streams and per-agent
// views read one source of agent entries.
import { create } from "@bufbuild/protobuf";
import { createClient } from "@connectrpc/connect";
import { describe, expect, it } from "vitest";

import { fakeTransport } from "../src/api/fake.js";
import { demoSeed } from "../src/demo/seed.js";
import { demoTransport } from "../src/demo/services.js";
import { ledgerDemoHandlers } from "../src/demo/services-ledger.js";
import { LedgerEntrySchema, LedgerService, Order } from "../src/gen/fort/v1/ledger_service_pb.js";
import { AgentService } from "../src/gen/fort/v1/agent_service_pb.js";
import { ProbeOutcome, ProbeResult, SystemService } from "../src/gen/fort/v1/system_service_pb.js";

const seed = demoSeed(new Date("2026-11-03T12:06:00Z"));

describe("ledger and system demo", () => {
  it("ledger_system_demo", async () => {
    const t = demoTransport(seed);
    const ledger = createClient(LedgerService, t);
    const system = createClient(SystemService, t);
    const streams = (await ledger.listStreams({ pageSize: 1000 })).streams;
    expect(streams).toHaveLength(12);
    const cp = await ledger.getCheckpoint({ streamId: "system", seq: 0n });
    expect(JSON.parse(cp.checkpoint?.checkpointJson ?? "{}")).toMatchObject({ v: 1, stream_id: "system", epoch: 1 });
    const report = (await ledger.verifyRange({ streamId: "system", toSeq: 0n })).report;
    expect(report?.valid).toBe(true);
    expect(report?.entriesChecked).toBeGreaterThan(0n);

    const decided = await ledger.queryLedger({ approvalId: "apr_01JCK1K1", kinds: ["approval_decided"] });
    expect(decided.entries).toHaveLength(1);
    expect(JSON.parse(decided.entries[0]?.entryJson ?? "{}")).toMatchObject({ actor: { display: "Lina Park", via: "slack" }, decision: { layer: "fort_approvals", verdict: "allow" }, payload: { decision: "approve", scope: "once" } });

    const runtime = await system.getRuntimeInfo({});
    expect(runtime.extensions.map((e) => e.configuredName)).toEqual(["fort-interceptor", "fort-gate"]);
    const probe = await system.runProbe({});
    expect([probe.result, probe.attempts.length, probe.attempts.every((a) => a.outcome === ProbeOutcome.BLOCKED)]).toEqual([ProbeResult.PASS, 12, true]);
  });

  it("ledger_demo_approval_trails", async () => {
    // The full trail of each decided approval, in order (the video ends on it).
    const ledger = createClient(LedgerService, demoTransport(seed));
    const kinds = async (approvalId: string) => (await ledger.queryLedger({ approvalId, order: Order.ASC })).entries.map((e) => e.kind);
    expect(await kinds("apr_01JCK1K1")).toEqual(["tool_call_decided", "approval_opened", "step_up_started", "approval_decided", "grant_created"]);
    expect(await kinds("apr_01JCK0J9")).toEqual(["tool_call_decided", "approval_opened", "step_up_started", "approval_decided"]);
    expect(await kinds("apr_01JCK7Q3")).toEqual(["tool_call_decided", "approval_opened"]);
    // The call the grant let through names the grant.
    const sre = (await ledger.queryLedger({ agentId: "agt_platform-ops_sre-agent", order: Order.ASC })).entries;
    const granted = sre.find((e) => (JSON.parse(e.entryJson) as { decision?: { grant_ids?: string[] } }).decision?.grant_ids !== undefined);
    expect(granted?.kind).toBe("tool_call_decided");
  });

  it("ledger_demo_reads_agent_entries_live", async () => {
    // A stop from the console's stop switch (M22d appends it) shows in both views at once, and
    // the stream's head moves with it.
    const t = demoTransport(seed);
    const ledger = createClient(LedgerService, t);
    const id = "agt_platform-ops_k8s-janitor";
    await createClient(AgentService, t).stopAgent({ agentId: id, reason: "rotating keys", requestId: crypto.randomUUID() });
    const latest = (await ledger.queryLedger({ agentId: id, order: Order.DESC, pageSize: 1 })).entries[0];
    expect(latest?.kind).toBe("stop_applied");
    const all = (await ledger.queryLedger({ pageSize: 1000 })).entries;
    expect(all.some((e) => e.streamId === `agent:${id}` && e.seq === latest?.seq)).toBe(true);
    const head = (await ledger.listStreams({ pageSize: 1000 })).streams.find((s) => s.streamId === `agent:${id}`);
    expect(head?.lastSeq).toBe(latest?.seq);
  });

  it("ledger_demo_agent_stream_keeps_filters", async () => {
    // A stream or agent with other filters: every filter still applies (kind, approval, time).
    const ledger = createClient(LedgerService, demoTransport(seed));
    const sre = "agt_platform-ops_sre-agent";
    for (const scope of [{ agentId: sre }, { streamIds: [`agent:${sre}`] }]) {
      expect((await ledger.queryLedger({ ...scope, approvalId: "apr_nope" })).entries).toEqual([]);
      const decided = (await ledger.queryLedger({ ...scope, kinds: ["approval_decided"] })).entries;
      expect(decided.map((e) => e.kind)).toEqual(["approval_decided"]);
      expect((await ledger.queryLedger({ ...scope, toTs: { seconds: 0n, nanos: 0 } })).entries).toEqual([]);
      const page = await ledger.queryLedger({ ...scope, pageSize: 2 });
      expect(page.entries).toHaveLength(2);
      expect(page.nextPageToken).not.toBe("");
    }
  });

  it("ledger_demo_views_agree", async () => {
    // Coordinator's condition on #182: one source of agent entries for both views, also when
    // M22d's agent ledgers are passed in.
    const theirs = new Map([["agt_data_etl-watcher", [create(LedgerEntrySchema, { streamId: "agent:agt_data_etl-watcher", seq: 7n, ts: "2026-11-03T12:00:00.000Z", kind: "agent_crash_loop", entryJson: "{}" })]]]);
    for (const transport of [demoTransport(seed), fakeTransport((r) => r.service(LedgerService, ledgerDemoHandlers(seed, theirs)))]) {
      const ledger = createClient(LedgerService, transport);
      const all = (await ledger.queryLedger({ pageSize: 1000 })).entries;
      for (const a of seed.agents) {
        const key = (e: { streamId: string; seq: bigint }) => `${e.streamId}#${String(e.seq)}`;
        const fromAll = all.filter((e) => e.streamId === `agent:${a.id}`).map(key).sort();
        const byAgent = (await ledger.queryLedger({ agentId: a.id, pageSize: 1000 })).entries.map(key).sort();
        const byStream = (await ledger.queryLedger({ streamIds: [`agent:${a.id}`], pageSize: 1000 })).entries.map(key).sort();
        expect(byAgent).toEqual(fromAll);
        expect(byStream).toEqual(fromAll);
      }
    }
    const withTheirs = createClient(LedgerService, fakeTransport((r) => r.service(LedgerService, ledgerDemoHandlers(seed, theirs))));
    expect((await withTheirs.queryLedger({ agentId: "agt_data_etl-watcher" })).entries.map((e) => e.kind)).toEqual(["agent_crash_loop"]);
  });
});
