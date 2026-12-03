// Two-person approval progress (design/17 §3.4, design/03 §3.15). The page shows what fortd
// sends: the count is `approvals_counted`, the server enforces every rule.
import { create } from "@bufbuild/protobuf";
import { timestampFromMs } from "@bufbuild/protobuf/wkt";
import { fireEvent, screen, within } from "@testing-library/react";
import { describe, expect, it } from "vitest";

import {
  type Approval,
  ApprovalState,
  BeginDecisionResponseSchema,
  ChallengeState,
  Decision,
  GrantScope,
} from "../../src/gen/fort/v1/approval_service_pb.js";
import { PrincipalKind } from "../../src/gen/fort/v1/common_pb.js";
import { approval, decisionView, fakeFortd, liveFortd, renderPage, twoPerson } from "./support.js";

const me = (init = {}) => decisionView("Test", { principal: { id: "usr_test", kind: PrincipalKind.USER, display: "Test Person" }, ...init });
const detailOf = (id = "apr_01JCK7Q3") => screen.findByRole("region", { name: `Approval ${id}` });

describe("two-person approval progress", () => {
  // contract: APR-025
  it("apr_025_console_progress: 0, 1 and 2 of 2 in the queue and the detail", async () => {
    const zero = twoPerson(0, [], { id: "apr_0" });
    const one = twoPerson(1, [decisionView("Haruto")], { id: "apr_1", grantHashPrefix: "1111111111111111" });
    const { transport } = fakeFortd([zero, one]);
    renderPage("/approvals/apr_1", transport);
    const queue = await screen.findByRole("list", { name: "Pending approvals" });
    expect(within(queue).getByText("0 of 2")).toBeTruthy();
    expect(within(queue).getByText("1 of 2")).toBeTruthy();
    const detail = await detailOf("apr_1");
    expect(within(detail).getByText("1 of 2 approvals")).toBeTruthy();
    expect(within(detail).getByText("needs 1 more approver")).toBeTruthy();
    expect(within(detail).getByText(/Haruto/)).toBeTruthy();
    expect(within(detail).getByText(/by Haruto via Slack/)).toBeTruthy();
  });

  it("apr_025_console_progress: no approves yet needs 2 more; two of two needs none", async () => {
    const { transport } = fakeFortd([twoPerson(0, [], { id: "apr_0" })]);
    renderPage("/approvals/apr_0", transport);
    expect(await within(await detailOf("apr_0")).findByText("needs 2 more approvers")).toBeTruthy();
  });

  it("apr_025_console_progress: a decided approval shows its count in the queue and none is missing", async () => {
    const approved = twoPerson(2, [decisionView("Haruto"), decisionView("Aiko")], {
      id: "apr_A", state: ApprovalState.APPROVED, decision: Decision.APPROVE, grantScope: GrantScope.ONCE, decidedVia: "oidc", decidedBy: { display: "Aiko" },
    });
    const denied = twoPerson(1, [decisionView("Haruto"), decisionView("Aiko", { decision: Decision.DENY })], {
      id: "apr_D", state: ApprovalState.DENIED, decision: Decision.DENY, grantScope: GrantScope.ONCE, decidedVia: "oidc", decidedBy: { display: "Aiko" },
    });
    const expired = twoPerson(1, [decisionView("Haruto")], { id: "apr_E", state: ApprovalState.EXPIRED });
    const single = approval({ id: "apr_S", state: ApprovalState.EXPIRED });
    const { transport } = fakeFortd([approved, denied, expired, single]);
    renderPage("/approvals/apr_A", transport);
    fireEvent.click(await screen.findByRole("tab", { name: /Decided/ }));
    const list = await screen.findByRole("list", { name: "Decided approvals" });
    expect(within(within(list).getByRole("button", { name: /apr_A/ })).getByText("2 of 2")).toBeTruthy();
    expect(within(within(list).getByRole("button", { name: /apr_D/ })).getByText("1 of 2")).toBeTruthy();
    expect(within(within(list).getByRole("button", { name: /apr_E/ })).getByText("1 of 2")).toBeTruthy();
    expect(within(within(list).getByRole("button", { name: /apr_S/ })).queryByText(/ of /)).toBeNull();
    const detail = await detailOf("apr_A");
    expect(within(detail).getByText("2 of 2 approvals")).toBeTruthy();
    expect(within(detail).queryByText(/needs/)).toBeNull();
  });

  it("apr_025_console_progress: a voided approve reads 'no longer counts' with its reason and is not counted", async () => {
    const voided = decisionView("Haruto", { voided: true, voidReason: "no_permission" });
    const { transport } = fakeFortd([twoPerson(0, [voided])]);
    renderPage("/approvals/apr_01JCK7Q3", transport);
    const detail = await detailOf();
    expect(within(detail).getByText("0 of 2 approvals")).toBeTruthy();
    expect(within(detail).getByText("needs 2 more approvers")).toBeTruthy();
    expect(within(detail).getByText(/no longer counts/)).toBeTruthy();
    expect(within(detail).getByText(/no longer may approve in this project/)).toBeTruthy();
  });

  it("apr_025_console_progress: the count is approvals_counted, never the number of rows", async () => {
    const rows = [decisionView("Haruto", { voided: true, voidReason: "disabled" }), decisionView("Aiko")];
    const { transport } = fakeFortd([twoPerson(1, rows)]);
    renderPage("/approvals/apr_01JCK7Q3", transport);
    const detail = await detailOf();
    expect(within(detail).getByText("1 of 2 approvals")).toBeTruthy();
    expect(within(detail).getByText("needs 1 more approver")).toBeTruthy();
    expect(within(detail).getByText(/their account was disabled/)).toBeTruthy();
  });

  it("apr_025_console_progress: an unknown void reason is shown as sent", async () => {
    const { transport } = fakeFortd([twoPerson(0, [decisionView("Haruto", { voided: true, voidReason: "something_new" })])]);
    renderPage("/approvals/apr_01JCK7Q3", transport);
    expect(await within(await detailOf()).findByText(/something_new/)).toBeTruthy();
  });

  it("apr_025_console_progress: after one approve only that approve's scope is offered", async () => {
    const once = twoPerson(1, [decisionView("Haruto", { scope: GrantScope.ONCE })]);
    const { transport } = fakeFortd([once]);
    const view = renderPage("/approvals/apr_01JCK7Q3", transport);
    const detail = await detailOf();
    expect(within(detail).getByRole("radio", { name: /This call once/ })).toBeTruthy();
    expect(within(detail).queryByRole("radio", { name: /Rest of this run/ })).toBeNull();
    expect(within(detail).getByRole("button", { name: /^Approve once$/ })).toBeTruthy();
    view.unmount();

    const run = twoPerson(1, [decisionView("Haruto", { scope: GrantScope.RUN })]);
    const { transport: t2 } = fakeFortd([run]);
    renderPage("/approvals/apr_01JCK7Q3", t2);
    const d2 = await detailOf();
    expect(within(d2).queryByRole("radio", { name: /This call once/ })).toBeNull();
    expect(within(d2).getByRole("radio", { name: /Rest of this run/ })).toBeTruthy();
    expect(within(d2).getByRole("button", { name: /^Approve for this run$/ })).toBeTruthy();
  });

  it("apr_025_console_progress: a voided first approve still fixes the scope, as the server counts it", async () => {
    const voided = decisionView("Haruto", { scope: GrantScope.RUN, voided: true, voidReason: "disabled" });
    const { transport } = fakeFortd([twoPerson(0, [voided])]);
    renderPage("/approvals/apr_01JCK7Q3", transport);
    const detail = await detailOf();
    expect(within(detail).queryByRole("radio", { name: /This call once/ })).toBeNull();
    expect(within(detail).getByRole("radio", { name: /Rest of this run/ })).toBeTruthy();
  });

  it("apr_025_console_progress: with no approve recorded both scopes are offered", async () => {
    const { transport } = fakeFortd([twoPerson(0)]);
    renderPage("/approvals/apr_01JCK7Q3", transport);
    const detail = await detailOf();
    expect(within(detail).getByRole("radio", { name: /This call once/ })).toBeTruthy();
    expect(within(detail).getByRole("radio", { name: /Rest of this run/ })).toBeTruthy();
  });

  it("apr_025_console_progress: someone who already decided sees that, not the decision buttons", async () => {
    const { transport } = fakeFortd([twoPerson(1, [me()])]);
    renderPage("/approvals/apr_01JCK7Q3", transport);
    const detail = await detailOf();
    expect(within(detail).getByText("You already decided this approval.")).toBeTruthy();
    expect(within(detail).queryByRole("button", { name: /^Approve/ })).toBeNull();
    expect(within(detail).queryByRole("button", { name: /^Deny/ })).toBeNull();
    expect(within(detail).queryByRole("radio")).toBeNull();
  });

  it("apr_025_console_progress: a voided decider is refused by the server too, so the page says so", async () => {
    const { transport } = fakeFortd([twoPerson(0, [me({ voided: true, voidReason: "applied_bundle" })])]);
    renderPage("/approvals/apr_01JCK7Q3", transport);
    const detail = await detailOf();
    expect(within(detail).getByText("You already decided this approval.")).toBeTruthy();
    expect(within(detail).queryByRole("button", { name: /^Approve/ })).toBeNull();
  });

  it("apr_025_console_progress: another person still gets the buttons", async () => {
    const { transport } = fakeFortd([twoPerson(1, [decisionView("Haruto")])]);
    renderPage("/approvals/apr_01JCK7Q3", transport);
    const detail = await detailOf();
    expect(within(detail).queryByText("You already decided this approval.")).toBeNull();
    expect(within(detail).getByRole("button", { name: /^Approve once$/ })).toBeTruthy();
    expect(within(detail).getByRole("button", { name: /^Deny/ })).toBeTruthy();
  });

  it("apr_025_console_progress: a one-person approval shows no badge and no progress", async () => {
    const { transport } = fakeFortd([approval({ decisions: [] })]);
    renderPage("/approvals/apr_01JCK7Q3", transport);
    const detail = await detailOf();
    const queue = await screen.findByRole("list", { name: "Pending approvals" });
    expect(within(queue).queryByText(/ of /)).toBeNull();
    expect(within(detail).queryByText(/approvals$/)).toBeNull();
    expect(within(detail).queryByText(/more approver/)).toBeNull();
  });

  it("apr_025_console_progress: the detail follows a recorded approve that leaves the approval pending", async () => {
    let current: Approval = twoPerson(0);
    const { transport, push } = liveFortd([current], { getApproval: () => ({ approval: current }) });
    renderPage("/approvals/apr_01JCK7Q3", transport);
    const detail = await detailOf();
    expect(await within(detail).findByText("0 of 2 approvals")).toBeTruthy();
    current = twoPerson(1, [decisionView("Haruto")]);
    push(current);
    expect(await within(detail).findByText("1 of 2 approvals")).toBeTruthy();
    expect(within(detail).getByText(/Haruto/)).toBeTruthy();
  });

  it("apr_025_console_progress: the step-up dialog after a first approve says it is recorded, not decided", async () => {
    const first = twoPerson(0);
    const after = twoPerson(1, [me()]);
    const { transport } = fakeFortd([first], {
      beginDecision: () =>
        create(BeginDecisionResponseSchema, {
          challengeId: "chl_1",
          verificationUri: "https://sso.acme.example/a",
          userCode: "DEMO-7Q4K",
          expiresTime: timestampFromMs(Date.now() + 60_000),
          approval: first,
          bindingSummary: "APPROVE once",
        }),
      // The approval is still pending: decision and grant_scope describe only the ending decision.
      getChallenge: () => ({ state: ChallengeState.COMPLETED, approval: after }),
    });
    renderPage("/approvals/apr_01JCK7Q3", transport);
    fireEvent.click(await screen.findByRole("button", { name: /^Approve once$/ }));
    const dialog = await screen.findByRole("dialog", { name: "Confirm it's you." });
    expect(await within(dialog).findByText("Your approval is recorded (1 of 2). It needs 1 more approver.")).toBeTruthy();
    expect(within(dialog).queryByText(/Decided once|Approved once/)).toBeNull();
    expect(within(dialog).getByText("PENDING")).toBeTruthy();
  });

  it("apr_025_console_progress: the final approve still reads as approved", async () => {
    const first = twoPerson(1, [decisionView("Haruto")]);
    const done = twoPerson(2, [decisionView("Haruto"), me()], { state: ApprovalState.APPROVED, decision: Decision.APPROVE, grantScope: GrantScope.ONCE });
    const { transport } = fakeFortd([first], {
      beginDecision: () =>
        create(BeginDecisionResponseSchema, {
          challengeId: "chl_1",
          verificationUri: "https://sso.acme.example/a",
          userCode: "DEMO-7Q4K",
          expiresTime: timestampFromMs(Date.now() + 60_000),
          approval: first,
          bindingSummary: "APPROVE once",
        }),
      getChallenge: () => ({ state: ChallengeState.COMPLETED, approval: done }),
    });
    renderPage("/approvals/apr_01JCK7Q3", transport);
    fireEvent.click(await screen.findByRole("button", { name: /^Approve once$/ }));
    const dialog = await screen.findByRole("dialog", { name: "Confirm it's you." });
    expect(await within(dialog).findByText(/Approved once\. Fort applied it after your sign-in/)).toBeTruthy();
  });
});
