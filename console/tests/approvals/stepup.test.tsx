// The step-up's helpers and edge cases (design/17 §3.4): which URL opens, the failure guidance,
// cancels that race the outcome, a lost connection, and the cosmetic permission check.
import { create } from "@bufbuild/protobuf";
import { timestampFromMs } from "@bufbuild/protobuf/wkt";
import { Code, ConnectError } from "@connectrpc/connect";
import { fireEvent, screen, within } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import {
  ApprovalState,
  BeginDecisionResponseSchema,
  ChallengeState,
  Decision,
  GrantScope,
} from "../../src/gen/fort/v1/approval_service_pb.js";
import { failureGuidance } from "../../src/pages/approvals/guidance.js";
import { isHttpsUrl, pickVerification } from "../../src/pages/approvals/stepup.js";
import { approval, fakeFortd, renderPage, untilAborted, whoAmI } from "./support.js";

const URI = "https://sso.acme.example/activate";
const begun = () =>
  create(BeginDecisionResponseSchema, {
    challengeId: "chl_1",
    verificationUri: URI,
    verificationUriComplete: `${URI}?c=1`,
    userCode: "DEMO-7Q4K",
    expiresTime: timestampFromMs(Date.now() + 9 * 60_000),
    approval: approval(),
    bindingSummary: "APPROVE once: sre-agent → ops/restart_deployment, hash 16c815b1209ea100",
  });

beforeEach(() => {
  vi.spyOn(window, "open").mockReturnValue({} as Window);
});
afterEach(() => {
  vi.restoreAllMocks();
});

describe("helpers", () => {
  it("picks the complete URI, else the plain one, and opens only https:", () => {
    expect(pickVerification(begun())).toEqual({ url: `${URI}?c=1`, openable: true, complete: true });
    expect(pickVerification(create(BeginDecisionResponseSchema, { verificationUri: URI }))).toEqual({ url: URI, openable: true, complete: false });
    for (const bad of ["http://x.example", "javascript:alert(1)", "data:text/html,x", "//x.example", ""]) expect(isHttpsUrl(bad)).toBe(false);
  });

  it.each([
    "stale_auth", "access_denied", "expired", "idp_unavailable", "agent_stopped", "not_pending",
    "ineligible", "subject_mismatch", "nonce_mismatch", "nonce_missing", "invalid_token", "abandoned",
  ])("has guidance for %s", (code) => {
    expect(failureGuidance(code)).not.toMatch(/didn't complete/);
  });

  it("names an unknown failure code", () => {
    expect(failureGuidance("toString")).toBe("The sign-in didn't complete (toString). Start again.");
  });
});

describe("cancel racing the outcome", () => {
  const waiting = { async getChallengeFirst(signal: AbortSignal) { await untilAborted(signal); } };

  it("COMPLETED from CancelChallenge: reads the challenge once and shows the decision", async () => {
    let reads = 0;
    const { transport, calls } = fakeFortd([approval()], {
      beginDecision: begun,
      async getChallenge(req, ctx) {
        if (req.wait !== undefined) {
          await waiting.getChallengeFirst(ctx.signal);
          return { state: ChallengeState.WAITING };
        }
        reads++;
        return { state: ChallengeState.COMPLETED, approval: approval({ state: ApprovalState.APPROVED, decision: Decision.APPROVE, grantScope: GrantScope.ONCE }) };
      },
      cancelChallenge: () => ({ state: ChallengeState.COMPLETED }),
    });
    renderPage("/approvals/apr_01JCK7Q3", transport);
    fireEvent.click(await screen.findByRole("button", { name: /^Approve once$/ }));
    const dialog = await screen.findByRole("dialog", { name: "Confirm it's you." });
    fireEvent.click(await within(dialog).findByRole("button", { name: "Cancel" }));
    expect(await within(dialog).findByText("Decision recorded")).toBeTruthy();
    expect(within(dialog).getByText(/Approved once/)).toBeTruthy();
    expect(reads).toBe(1);
    expect(calls).toContain("CancelChallenge");
  });

  it("FAILED from CancelChallenge: shows the failure's guidance", async () => {
    const { transport } = fakeFortd([approval()], {
      beginDecision: begun,
      async getChallenge(req, ctx) {
        if (req.wait !== undefined) {
          await waiting.getChallengeFirst(ctx.signal);
          return { state: ChallengeState.WAITING };
        }
        return { state: ChallengeState.FAILED, failure: "expired" };
      },
      cancelChallenge: () => ({ state: ChallengeState.FAILED }),
    });
    renderPage("/approvals/apr_01JCK7Q3", transport);
    fireEvent.click(await screen.findByRole("button", { name: /^Deny$/ }));
    const dialog = await screen.findByRole("dialog", { name: "Confirm it's you." });
    fireEvent.click(await within(dialog).findByRole("button", { name: "Cancel" }));
    expect(await within(dialog).findByText(failureGuidance("expired"))).toBeTruthy();
    expect(within(dialog).getByText("expired")).toBeTruthy();
  });
});

describe("waiting", () => {
  it("a failed cancel keeps watching and offers Cancel again", async () => {
    let cancels = 0;
    let polls = 0;
    const { transport } = fakeFortd([approval()], {
      beginDecision: begun,
      async getChallenge(_req, ctx) {
        polls++;
        await untilAborted(ctx.signal);
        return { state: ChallengeState.WAITING };
      },
      cancelChallenge: () => {
        if (++cancels === 1) throw new ConnectError("down", Code.Unavailable);
        return { state: ChallengeState.CANCELLED };
      },
    });
    renderPage("/approvals/apr_01JCK7Q3", transport);
    fireEvent.click(await screen.findByRole("button", { name: /^Approve once$/ }));
    const dialog = await screen.findByRole("dialog", { name: "Confirm it's you." });
    fireEvent.click(await within(dialog).findByRole("button", { name: "Cancel" }));
    expect(await within(dialog).findByText(/couldn't cancel the sign-in/)).toBeTruthy();
    await vi.waitFor(() => { expect(polls).toBe(2); });
    fireEvent.click(within(dialog).getByRole("button", { name: "Cancel" }));
    expect(await within(dialog).findByText("Step-up cancelled")).toBeTruthy();
    expect(cancels).toBe(2);
  });

  it("keeps polling after a lost connection and shows the outcome", async () => {
    let polls = 0;
    const { transport } = fakeFortd([approval()], {
      beginDecision: begun,
      getChallenge: () => {
        polls++;
        if (polls === 1) throw new ConnectError("down", Code.Unavailable);
        return { state: ChallengeState.COMPLETED };
      },
    });
    renderPage("/approvals/apr_01JCK7Q3", transport);
    fireEvent.click(await screen.findByRole("button", { name: /^Approve once$/ }));
    const dialog = await screen.findByRole("dialog", { name: "Confirm it's you." });
    expect(await within(dialog).findByText(/Lost contact with Fort/)).toBeTruthy();
    expect(await within(dialog).findByText("Decision recorded", {}, { timeout: 4000 })).toBeTruthy();
  });

  it("window.open returning null (as noopener always does) is not reported as a blocked pop-up", async () => {
    vi.spyOn(window, "open").mockReturnValue(null);
    const { transport } = fakeFortd([approval()], {
      beginDecision: begun,
      async getChallenge(_req, ctx) {
        await untilAborted(ctx.signal);
        return {};
      },
    });
    renderPage("/approvals/apr_01JCK7Q3", transport);
    fireEvent.click(await screen.findByRole("button", { name: /^Approve once$/ }));
    const dialog = await screen.findByRole("dialog", { name: "Confirm it's you." });
    expect(await within(dialog).findByText(/No window\? Open this address/)).toBeTruthy();
    expect(within(dialog).queryByText(/didn't open|blocked/)).toBeNull();
    expect(within(dialog).getByText(`${URI}?c=1`)).toBeTruthy();
    expect(within(dialog).getByRole("button", { name: /Reopen window/ })).toBeTruthy();
  });
});

describe("permissions (cosmetic, CON-009)", () => {
  it("hides Approve and Deny without approvals:decide on the approval's project", async () => {
    const { transport } = fakeFortd([approval()], {}, whoAmI("project:prj_other"));
    renderPage("/approvals/apr_01JCK7Q3", transport);
    expect(await screen.findByText("You can't decide approvals in this project.")).toBeTruthy();
    expect(screen.queryByRole("button", { name: /^Approve/ })).toBeNull();
    expect(screen.queryByRole("button", { name: /^Deny$/ })).toBeNull();
  });

  it("offers the run scope only when the rule allows it", async () => {
    const { transport } = fakeFortd([approval({ widenAllowed: false })]);
    renderPage("/approvals/apr_01JCK7Q3", transport);
    expect((await screen.findByRole("radio", { name: /Rest of this run/ })).hasAttribute("disabled")).toBe(true);
  });
});
