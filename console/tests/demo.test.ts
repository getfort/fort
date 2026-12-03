// The demo of `cargo xtask console dev` (coordinator's request on PR #153): the mocks' data, and
// every RPC the shell calls answers from the demo transport.
import { Code, createClient } from "@connectrpc/connect";
import { describe, expect, it } from "vitest";

import { DEMO_MARKER, demoSeed } from "../src/demo/seed.js";
import { demoTransport } from "../src/demo/services.js";
import { AgentService, AgentState } from "../src/gen/fort/v1/agent_service_pb.js";
import { ApprovalService, ApprovalState } from "../src/gen/fort/v1/approval_service_pb.js";
import { IdentityService } from "../src/gen/fort/v1/identity_service_pb.js";
import { LedgerService } from "../src/gen/fort/v1/ledger_service_pb.js";
import { PolicyService } from "../src/gen/fort/v1/policy_service_pb.js";
import { SystemService } from "../src/gen/fort/v1/system_service_pb.js";

const seed = demoSeed(new Date("2026-11-03T12:06:00Z"));
const transport = demoTransport(seed);

describe("demo seed", () => {
  it("matches overview.png", () => {
    const count = (s: AgentState) => seed.agents.filter((a) => a.state === s).length;
    expect(seed.agents).toHaveLength(7);
    expect([count(AgentState.RUNNING), count(AgentState.UPDATING), count(AgentState.STOPPED), count(AgentState.CRASHED)]).toEqual([4, 1, 1, 1]);
    expect(seed.approvals.filter((a) => a.state === ApprovalState.PENDING)).toHaveLength(3);
    expect(seed.bundle.bundleHash.slice(0, 12)).toBe("3f9a1c7e5d20");
    expect(seed.streams).toHaveLength(12);
    expect(seed.session.environmentName).toBe("prod-eu-1");
    expect(DEMO_MARKER).toBe("__FORT_DEMO_SEED__");
    // The marker stays in the seed (the dist scan's catch), on a field no page shows.
    expect(seed.marker).toBe(DEMO_MARKER);
    expect(seed.health.bootId).toMatch(/^[0-9A-HJKMNP-TV-Z]{26}$/);
  });

  it("answers every RPC the shell calls", async () => {
    expect((await createClient(SystemService, transport).health({})).version).toBe("0.1.0");
    expect((await createClient(SystemService, transport).getRuntimeInfo({})).governed).toBe(true);
    expect((await createClient(SystemService, transport).getStats({})).approvalsPending).toBe(3);
    expect((await createClient(IdentityService, transport).whoAmI({})).principal?.display).toBe("Sara Haddad");
    expect((await createClient(ApprovalService, transport).listApprovals({})).approvals).toHaveLength(3);
    expect((await createClient(AgentService, transport).listAgents({ project: "billing" })).agents).toHaveLength(2);
    expect((await createClient(PolicyService, transport).getActiveBundle({})).engineId).toBe("cedar@4.14.0");
    expect((await createClient(LedgerService, transport).listStreams({})).streams).toHaveLength(12);
  });

  it("streams a watch snapshot then stays open until cancelled", async () => {
    const abort = new AbortController();
    const seen: string[] = [];
    const watch = async () => {
      for await (const res of createClient(AgentService, transport).watchAgents({}, { signal: abort.signal })) {
        seen.push(res.event.case ?? "");
        if (res.event.case === "snapshotEnd") abort.abort();
      }
    };
    // The watch only ends because it was cancelled.
    await expect(watch()).rejects.toMatchObject({ code: Code.Canceled });
    expect(seen.filter((c) => c === "upsert")).toHaveLength(7);
    expect(seen.at(-1)).toBe("snapshotEnd");
  });
});
