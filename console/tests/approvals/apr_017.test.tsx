// contract: APR-017
// contract: APR-008
// Every approval display shows the grant-hash prefix and the fixed arguments notice, the notice
// above the arguments wherever they appear (design/03 §3.12, CON-010).
import { create } from "@bufbuild/protobuf";
import { timestampFromMs } from "@bufbuild/protobuf/wkt";
import { fireEvent, screen, within } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import {
  ApprovalState,
  BeginDecisionResponseSchema,
  Decision,
  GrantScope,
} from "../../src/gen/fort/v1/approval_service_pb.js";
import { approval, fakeFortd, NOTICE, PREFIX, renderPage, untilAborted } from "./support.js";

const DECIDED_PREFIX = "a07be2c9d41f8e33";

beforeEach(() => {
  vi.spyOn(window, "open").mockReturnValue({} as Window);
});
afterEach(() => {
  vi.restoreAllMocks();
});

function fixture() {
  const decided = approval({
    id: "apr_01JCK1K1",
    state: ApprovalState.APPROVED,
    grantHashPrefix: DECIDED_PREFIX,
    grantHash: `${DECIDED_PREFIX}${"0".repeat(48)}`,
    decision: Decision.APPROVE,
    grantScope: GrantScope.ONCE,
    decidedVia: "slack",
    decidedBy: { display: "Lina Park" },
    decidedTime: timestampFromMs(Date.now() - 60_000),
  });
  return fakeFortd([approval(), decided], {
    beginDecision: () =>
      create(BeginDecisionResponseSchema, {
        challengeId: "chl_1",
        verificationUri: "https://sso.acme.example/activate",
        userCode: "WDJB-MJHT",
        expiresTime: timestampFromMs(Date.now() + 60_000),
        approval: approval(),
        bindingSummary: `APPROVE once: sre-agent → ops/restart_deployment, hash ${PREFIX}`,
      }),
    async getChallenge(_req, ctx) {
      await untilAborted(ctx.signal);
      return {};
    },
  });
}

function expectNoticeAndPrefix(root: HTMLElement, prefix: string) {
  expect(within(root).getAllByText(NOTICE).length).toBeGreaterThan(0);
  expect(root.textContent).toContain(prefix);
}

describe("apr_017_console_shows_hash_prefix_and_notice", () => {
  it("on the queue, the detail, the step-up dialog and the decided list", async () => {
    const { transport } = fixture();
    renderPage("/approvals/apr_01JCK7Q3", transport);

    const pending = await screen.findByRole("tabpanel", { name: "Pending" });
    await within(pending).findByRole("list", { name: "Pending approvals" });
    expectNoticeAndPrefix(pending, PREFIX);

    const detail = await screen.findByRole("region", { name: "Approval apr_01JCK7Q3" });
    expectNoticeAndPrefix(detail, PREFIX);
    const notice = within(detail).getByText(NOTICE);
    const code = within(detail).getByLabelText("Arguments");
    expect(notice.compareDocumentPosition(code) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();

    fireEvent.click(within(detail).getByRole("button", { name: /^Approve once$/ }));
    const dialog = await screen.findByRole("dialog", { name: "Confirm it's you." });
    expectNoticeAndPrefix(dialog, PREFIX);
    fireEvent.click(within(dialog).getByRole("button", { name: "Cancel" }));

    fireEvent.click(screen.getByRole("tab", { name: /Decided/ }));
    const decided = await screen.findByRole("tabpanel", { name: /Decided/ });
    await within(decided).findByRole("list", { name: "Decided approvals" });
    expectNoticeAndPrefix(decided, DECIDED_PREFIX);
  });
});
