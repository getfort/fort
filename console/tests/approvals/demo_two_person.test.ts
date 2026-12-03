// The demo's two-person approval (card M22k): the payments seed's ¥12,500,000 transfer waits at
// 1 of 2, and the demo's decision handlers keep fortd's quorum rules (design/03 §3.15).
import { durationFromMs } from "@bufbuild/protobuf/wkt";
import { Code, createClient } from "@connectrpc/connect";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { paymentsSeed } from "../../src/demo/payments/seed.js";
import { demoSeed } from "../../src/demo/seed.js";
import { DEMO_CONFIRM_MS } from "../../src/demo/services-approvals.js";
import { demoTransport } from "../../src/demo/services.js";
import { ApprovalService, ApprovalState, ChallengeState, Decision, GrantScope } from "../../src/gen/fort/v1/approval_service_pb.js";

const TRANSFER = "apr_01JCK7Q3";

beforeEach(() => {
  vi.useFakeTimers({ now: Date.parse("2026-11-03T12:06:00Z") });
});
afterEach(() => {
  vi.useRealTimers();
});

function demo() {
  const seed = paymentsSeed(new Date());
  return { seed, client: createClient(ApprovalService, demoTransport(seed)) };
}

/** Begins a decision as the demo user and lets the demo's confirm delay pass. */
async function decideAs(client: ReturnType<typeof demo>["client"], decision: Decision, grantScope = GrantScope.ONCE) {
  const begin = await client.beginDecision({ approvalId: TRANSFER, decision, grantScope });
  const poll = client.getChallenge({ challengeId: begin.challengeId, wait: durationFromMs(25_000) });
  await vi.advanceTimersByTimeAsync(DEMO_CONFIRM_MS);
  return poll;
}

describe("demo two-person approval", () => {
  // contract: APR-025
  it("the payments transfer waits at 1 of 2 with Haruto Sato's approve recorded", async () => {
    const { client } = demo();
    const a = (await client.getApproval({ approvalId: TRANSFER })).approval;
    expect(a?.state).toBe(ApprovalState.PENDING);
    expect(a?.requiredApprovals).toBe(2);
    expect(a?.approvalsCounted).toBe(1);
    expect(a?.decisions.map((d) => d.principal?.display)).toEqual(["Haruto Sato"]);
    // The transfer needs a browser sign-in (oidc_only), so the recorded approve came through it too.
    expect(a?.oidcOnly).toBe(true);
    expect(a?.decisions[0]?.via).toBe("oidc");
  });

  it("the demo user's approve reaches 2 of 2 and approves it", async () => {
    const { client } = demo();
    const res = await decideAs(client, Decision.APPROVE);
    expect(res.state).toBe(ChallengeState.COMPLETED);
    expect(res.approval?.state).toBe(ApprovalState.APPROVED);
    expect(res.approval?.approvalsCounted).toBe(2);
    expect(res.approval?.decisions).toHaveLength(2);
  });

  it("a deny ends it, whatever was recorded before", async () => {
    const { client } = demo();
    const res = await decideAs(client, Decision.DENY);
    expect(res.approval?.state).toBe(ApprovalState.DENIED);
    expect(res.approval?.approvalsCounted).toBe(1);
  });

  it("an approve below quorum is recorded and the approval stays pending; the same person cannot decide again", async () => {
    const { seed, client } = demo();
    const live = seed.approvals.find((a) => a.id === TRANSFER);
    if (live === undefined) throw new Error("seed approval missing");
    live.requiredApprovals = 3;
    const res = await decideAs(client, Decision.APPROVE);
    expect(res.state).toBe(ChallengeState.COMPLETED);
    expect(res.approval?.state).toBe(ApprovalState.PENDING);
    expect(res.approval?.approvalsCounted).toBe(2);
    await expect(client.beginDecision({ approvalId: TRANSFER, decision: Decision.APPROVE })).rejects.toMatchObject({ code: Code.FailedPrecondition, rawMessage: "already_decided" });
  });

  it("an approve with another scope than the first is refused", async () => {
    const { seed, client } = demo();
    const live = seed.approvals.find((a) => a.id === TRANSFER);
    if (live === undefined) throw new Error("seed approval missing");
    live.widenAllowed = true;
    await expect(client.beginDecision({ approvalId: TRANSFER, decision: Decision.APPROVE, grantScope: GrantScope.RUN })).rejects.toMatchObject({ code: Code.FailedPrecondition, rawMessage: "scope_mismatch" });
  });

  it("the SRE demo has no two-person approval", async () => {
    const client = createClient(ApprovalService, demoTransport(demoSeed(new Date())));
    const all = (await client.listApprovals({})).approvals;
    expect(all.every((a) => a.requiredApprovals <= 1)).toBe(true);
  });
});
