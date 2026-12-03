// The demo's approvals (coordinator decisions on PR #177): the step-up completes by itself only
// in the demo transport, a person without approvals:decide is refused, the scripted request
// arrives and is decided in Slack, and the seed's permission scopes use the wire form.
import { durationFromMs } from "@bufbuild/protobuf/wkt";
import { Code, createClient } from "@connectrpc/connect";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { DEMO_CONFIRM_MS } from "../../src/demo/services-approvals.js";
import { SRE_APPROVALS } from "../../src/demo/seed-approvals.js";

const ARRIVAL = SRE_APPROVALS.arrival;
import { demoSeed } from "../../src/demo/seed.js";
import { demoTransport } from "../../src/demo/services.js";
import { ApprovalService, ApprovalState, ChallengeState, Decision, GrantScope } from "../../src/gen/fort/v1/approval_service_pb.js";

beforeEach(() => {
  vi.useFakeTimers({ now: Date.parse("2026-11-03T12:06:00Z") });
});
afterEach(() => {
  vi.useRealTimers();
});

function demo() {
  const seed = demoSeed(new Date());
  return { seed, client: createClient(ApprovalService, demoTransport(seed)) };
}

describe("demo approvals", () => {
  it("completes a challenge after the demo's confirm delay", async () => {
    const { client } = demo();
    const begin = await client.beginDecision({ approvalId: "apr_01JCK7Q3", decision: Decision.APPROVE, grantScope: GrantScope.ONCE, comment: "ok" });
    expect(begin.verificationUriComplete.startsWith("https://")).toBe(true);
    expect(begin.bindingSummary).toBe("APPROVE once: sre-agent → ops/restart_deployment, hash 16c815b1209ea100");
    const poll = client.getChallenge({ challengeId: begin.challengeId, wait: durationFromMs(25_000) });
    await vi.advanceTimersByTimeAsync(DEMO_CONFIRM_MS);
    const res = await poll;
    expect(res.state).toBe(ChallengeState.COMPLETED);
    expect(res.approval?.state).toBe(ApprovalState.APPROVED);
    expect(res.approval?.decisions.at(-1)?.comment).toBe("ok");
  });

  it("cancels a waiting challenge, and nothing is decided", async () => {
    const { client } = demo();
    const begin = await client.beginDecision({ approvalId: "apr_01JCK8R2", decision: Decision.DENY });
    expect((await client.cancelChallenge({ challengeId: begin.challengeId })).state).toBe(ChallengeState.CANCELLED);
    await vi.advanceTimersByTimeAsync(DEMO_CONFIRM_MS);
    expect((await client.getApproval({ approvalId: "apr_01JCK8R2" })).approval?.state).toBe(ApprovalState.PENDING);
  });

  it("refuses a project the demo user can't decide in", async () => {
    const { client } = demo();
    await expect(client.beginDecision({ approvalId: "apr_01JCK9S5", decision: Decision.APPROVE })).rejects.toMatchObject({ code: Code.PermissionDenied });
  });

  it("the scripted request arrives, then a teammate decides it in Slack", async () => {
    const { client } = demo();
    const abort = new AbortController();
    const seen: string[] = [];
    const watching = (async () => {
      for await (const res of client.watchApprovals({}, { signal: abort.signal })) {
        if (res.event.case === "upsert" && res.event.value.id === "apr_01JCKAT6") seen.push(`${String(res.event.value.state)}:${res.event.value.decidedVia}`);
      }
    })().catch(() => undefined);
    await vi.advanceTimersByTimeAsync(ARRIVAL.afterMs);
    expect(seen).toEqual([`${String(ApprovalState.PENDING)}:`]);
    await vi.advanceTimersByTimeAsync(ARRIVAL.decidedAfterMs - ARRIVAL.afterMs);
    expect(seen).toEqual([`${String(ApprovalState.PENDING)}:`, `${String(ApprovalState.APPROVED)}:slack`]);
    abort.abort();
    await watching;
  });

  it("reads the shared seed approvals live: an in-place refusal by another demo handler reaches the watch", async () => {
    const { seed, client } = demo();
    const abort = new AbortController();
    const seen: string[] = [];
    const watching = (async () => {
      for await (const res of client.watchApprovals({}, { signal: abort.signal })) {
        if (res.event.case === "upsert" && res.event.value.id === "apr_01JCK8R2") seen.push(String(res.event.value.state));
      }
    })().catch(() => undefined);
    await vi.advanceTimersByTimeAsync(10);
    const shared = seed.approvals.find((a) => a.id === "apr_01JCK8R2");
    if (shared === undefined) throw new Error("seed approval missing");
    // What M22d's demo stop does to the shared object.
    shared.state = ApprovalState.REFUSED;
    shared.refusalReason = "agent_stopped";
    await vi.advanceTimersByTimeAsync(1_500);
    expect(seen).toEqual([String(ApprovalState.PENDING), String(ApprovalState.REFUSED)]);
    expect((await client.getApproval({ approvalId: "apr_01JCK8R2" })).approval?.refusalReason).toBe("agent_stopped");
    abort.abort();
    await watching;
  });

  it("a stop during the step-up fails the challenge with agent_stopped, not a completion", async () => {
    const { seed, client } = demo();
    const begin = await client.beginDecision({ approvalId: "apr_01JCK7Q3", decision: Decision.APPROVE });
    const shared = seed.approvals.find((a) => a.id === "apr_01JCK7Q3");
    if (shared === undefined) throw new Error("seed approval missing");
    shared.state = ApprovalState.REFUSED;
    shared.refusalReason = "agent_stopped";
    const poll = client.getChallenge({ challengeId: begin.challengeId, wait: durationFromMs(25_000) });
    await vi.advanceTimersByTimeAsync(DEMO_CONFIRM_MS);
    const res = await poll;
    expect(res.state).toBe(ChallengeState.FAILED);
    expect(res.failure).toBe("agent_stopped");
    expect(shared.decisions).toHaveLength(0);
  });

  it("a demo decision is written to the shared seed object", async () => {
    const { seed, client } = demo();
    await client.beginDecision({ approvalId: "apr_01JCK7Q3", decision: Decision.DENY, comment: "not now" });
    await vi.advanceTimersByTimeAsync(DEMO_CONFIRM_MS);
    expect(seed.approvals.find((a) => a.id === "apr_01JCK7Q3")?.state).toBe(ApprovalState.DENIED);
  });

  it("every effective_permissions scope is global or a seeded project's id", () => {
    const { seed } = demo();
    const ids = new Set(seed.projects.map((p) => `project:${p.id}`));
    for (const p of seed.whoAmI.effectivePermissions) expect(p.scope === "global" || ids.has(p.scope), p.scope).toBe(true);
  });

  it("keeps the seed's three pending approvals for the other pages", async () => {
    const { client } = demo();
    expect((await client.listApprovals({})).approvals.map((a) => a.id)).toEqual(["apr_01JCK7Q3", "apr_01JCK8R2", "apr_01JCK9S5"]);
  });
});
