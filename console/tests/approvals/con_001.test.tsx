// contract: CON-001
// The console can begin a decision but never complete one (design/17 §3.4, C-26). Every flow the
// page offers calls only BeginDecision, GetChallenge and CancelChallenge to decide, and the page's
// own code can't reach the demo or any other service.
import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";

import { create } from "@bufbuild/protobuf";
import { timestampFromMs } from "@bufbuild/protobuf/wkt";
import { fireEvent, screen, within } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, type MockInstance, vi } from "vitest";

import {
  ApprovalState,
  type BeginDecisionRequest,
  BeginDecisionResponseSchema,
  ChallengeState,
  Decision,
  GrantScope,
} from "../../src/gen/fort/v1/approval_service_pb.js";
import { approval, fakeFortd, renderPage, untilAborted } from "./support.js";

const ALLOWED = new Set(["WhoAmI", "ListProjects", "WatchApprovals", "GetApproval", "BeginDecision", "GetChallenge", "CancelChallenge"]);
const URI = "https://sso.acme.example/activate";

function begun(req: BeginDecisionRequest, uris: { verificationUri: string; verificationUriComplete?: string }) {
  return create(BeginDecisionResponseSchema, {
    challengeId: "chl_1",
    userCode: "WDJB-MJHT",
    expiresTime: timestampFromMs(Date.now() + 9 * 60_000),
    approval: approval(),
    bindingSummary: `${req.decision === Decision.APPROVE ? "APPROVE" : "DENY"} once: sre-agent → ops/restart_deployment, hash 16c815b1209ea100`,
    ...uris,
  });
}

let open: MockInstance<typeof window.open>;
beforeEach(() => {
  open = vi.spyOn(window, "open").mockReturnValue({} as Window);
});
afterEach(() => {
  vi.restoreAllMocks();
});

async function startDecision(label: RegExp) {
  fireEvent.click(await screen.findByRole("button", { name: label }));
  return screen.findByRole("dialog", { name: "Confirm it's you." });
}

describe("con_001_console_cannot_complete", () => {
  it("approve, then fortd completes it: only the three step-up RPCs decide", async () => {
    let polls = 0;
    const begins: BeginDecisionRequest[] = [];
    const { transport, calls } = fakeFortd([approval()], {
      beginDecision: (req) => {
        begins.push(req);
        return begun(req, { verificationUri: URI, verificationUriComplete: `${URI}?user_code=WDJB-MJHT` });
      },
      getChallenge: () =>
        ++polls < 2
          ? { state: ChallengeState.WAITING, challengeId: "chl_1" }
          : { state: ChallengeState.COMPLETED, challengeId: "chl_1", approval: approval({ state: ApprovalState.APPROVED, decision: Decision.APPROVE, grantScope: GrantScope.ONCE, decidedVia: "oidc" }) },
    });
    renderPage("/approvals/apr_01JCK7Q3", transport);
    fireEvent.change(await screen.findByLabelText(/Comment/), { target: { value: "rollout checked" } });
    const dialog = await startDecision(/^Approve once$/);
    expect(await within(dialog).findByText("Decision recorded", {}, { timeout: 4000 })).toBeTruthy();
    expect(begins).toHaveLength(1);
    expect(begins[0]).toMatchObject({ approvalId: "apr_01JCK7Q3", decision: Decision.APPROVE, grantScope: GrantScope.ONCE, comment: "rollout checked" });
    expect(open).toHaveBeenCalledWith(`${URI}?user_code=WDJB-MJHT`, "_blank", "noopener,noreferrer");
    expect(new Set(calls)).toEqual(new Set(["WhoAmI", "ListProjects", "WatchApprovals", "GetApproval", "BeginDecision", "GetChallenge"]));
  });

  it("deny, then the step-up fails: the failure is shown and nothing else is called", async () => {
    const { transport, calls } = fakeFortd([approval()], {
      beginDecision: (req) => begun(req, { verificationUri: URI, verificationUriComplete: `${URI}?c=1` }),
      getChallenge: () => ({ state: ChallengeState.FAILED, failure: "access_denied", challengeId: "chl_1" }),
    });
    renderPage("/approvals/apr_01JCK7Q3", transport);
    const dialog = await startDecision(/^Deny$/);
    expect(await within(dialog).findByText(/reported that you declined/)).toBeTruthy();
    expect(within(dialog).getByText("access_denied")).toBeTruthy();
    expect(calls.filter((c) => c === "BeginDecision")).toHaveLength(1);
    expect(calls.every((c) => ALLOWED.has(c))).toBe(true);
  });

  it("cancel calls CancelChallenge, and a double click begins only once", async () => {
    let cancelled = false;
    const { transport, calls } = fakeFortd([approval()], {
      beginDecision: (req) => begun(req, { verificationUri: URI, verificationUriComplete: `${URI}?c=1` }),
      async getChallenge(_req, ctx) {
        await untilAborted(ctx.signal);
        return { state: ChallengeState.WAITING, challengeId: "chl_1" };
      },
      cancelChallenge: () => {
        cancelled = true;
        return { state: ChallengeState.CANCELLED };
      },
    });
    renderPage("/approvals/apr_01JCK7Q3", transport);
    const approve = await screen.findByRole("button", { name: /^Approve once$/ });
    fireEvent.click(approve);
    fireEvent.click(approve);
    const dialog = await screen.findByRole("dialog", { name: "Confirm it's you." });
    fireEvent.click(await within(dialog).findByRole("button", { name: "Cancel" }));
    expect(await within(dialog).findByText("Step-up cancelled")).toBeTruthy();
    expect(cancelled).toBe(true);
    expect(calls.filter((c) => c === "BeginDecision")).toHaveLength(1);
    expect(calls.every((c) => ALLOWED.has(c))).toBe(true);
  });

  it("the page's code reaches no demo code and no other service", () => {
    const dir = "src/pages/approvals"; // vitest runs in console/
    for (const file of readdirSync(dir).filter((f) => /\.tsx?$/.test(f))) {
      const src = readFileSync(join(dir, file), "utf8");
      for (const m of src.matchAll(/from\s+"([^"]+)"/g)) {
        const spec = m[1] ?? "";
        expect(spec, `${file} imports ${spec}`).not.toMatch(/demo/);
        // Approvals, plus the read-only identity and project services (names, WhoAmI).
        if (spec.includes("_service_pb")) expect(spec, `${file} imports ${spec}`).toMatch(/\/(approval|identity|project)_service_pb\.js$/);
      }
      expect(src, file).not.toMatch(/createClient|createRouterTransport|createGrpcWebTransport/);
    }
  });
});

describe("con_001_spa_no_completion_operation", () => {
  // The root-only local provisioning service has no browser client, and no part of the SPA can
  // take a password or name a completion call (M25d).
  const files = (dir: string): string[] =>
    readdirSync(dir, { withFileTypes: true }).flatMap((e) => (e.isDirectory() ? files(join(dir, e.name)) : [join(dir, e.name)]));

  it("names no local-admin symbol, no temporary password and no completion call anywhere in src", () => {
    for (const file of files("src").filter((f) => /\.(tsx?|css|html)$/.test(f))) {
      const src = readFileSync(file, "utf8");
      expect(src, file).not.toMatch(/LocalAdmin|local_admin|temporaryPassword|temporary_password/);
      expect(src, file).not.toMatch(/\b(completeChallenge|completeDecision|decideApproval|submitProof|completeStepUp)\b/);
    }
  });

  it("has no password field in the approvals pages: the password is typed only on fortd's own page", () => {
    for (const file of files("src/pages/approvals").filter((f) => /\.tsx$/.test(f))) {
      expect(readFileSync(file, "utf8"), file).not.toMatch(/type=["']password["']|autoComplete=["'](current|new)-password/);
    }
  });
});

describe("con_001_step_up_without_complete_uri", () => {
  it("opens verification_uri, shows the code to type, and completes", async () => {
    let polls = 0;
    const { transport } = fakeFortd([approval()], {
      beginDecision: (req) => begun(req, { verificationUri: URI }),
      getChallenge: () =>
        ++polls < 2
          ? { state: ChallengeState.WAITING, challengeId: "chl_1" }
          : { state: ChallengeState.COMPLETED, challengeId: "chl_1", approval: approval({ state: ApprovalState.APPROVED, decision: Decision.APPROVE, grantScope: GrantScope.ONCE }) },
    });
    renderPage("/approvals/apr_01JCK7Q3", transport);
    const dialog = await startDecision(/^Approve once$/);
    expect(open).toHaveBeenCalledWith(URI, "_blank", "noopener,noreferrer");
    expect(within(dialog).getByText(/Enter this code/)).toBeTruthy();
    expect(within(dialog).getByText("WDJB-MJHT")).toBeTruthy();
    expect(await within(dialog).findByText("Decision recorded", {}, { timeout: 4000 })).toBeTruthy();
  });

  it.each(["http://sso.acme.example/activate", "javascript:alert(1)", "sso.acme.example/activate"])(
    "never opens %s: it is shown as text",
    async (uri) => {
      const { transport } = fakeFortd([approval()], {
        beginDecision: (req) => begun(req, { verificationUri: uri, verificationUriComplete: uri }),
        async getChallenge(_req, ctx) {
          await untilAborted(ctx.signal);
          return { state: ChallengeState.WAITING, challengeId: "chl_1" };
        },
      });
      renderPage("/approvals/apr_01JCK7Q3", transport);
      const dialog = await startDecision(/^Approve once$/);
      expect(open).not.toHaveBeenCalled();
      expect(within(dialog).getByText(uri)).toBeTruthy();
      expect(within(dialog).getByText(/Fort won't open this link/)).toBeTruthy();
      expect(dialog.querySelector("a")).toBeNull();
      expect(within(dialog).queryByRole("button", { name: /Reopen window/ })).toBeNull();
    },
  );
});
