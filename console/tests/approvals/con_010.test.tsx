// contract: CON-010
// Approval text from the API renders as text only: arguments, names, rule ids, comments, the
// binding summary and failure codes (design/17 §3.8, C-18).
import { create } from "@bufbuild/protobuf";
import { timestampFromMs } from "@bufbuild/protobuf/wkt";
import { Code, ConnectError } from "@connectrpc/connect";
import { act, cleanup, fireEvent, screen, within } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { BeginDecisionResponseSchema, ChallengeState, Decision, GrantScope } from "../../src/gen/fort/v1/approval_service_pb.js";
import { ErrorCode, ErrorDetailSchema } from "../../src/gen/fort/v1/common_pb.js";
import { expectLiteral, PAYLOADS } from "../support/payloads.js";
import { approval, fakeFortd, NOTICE, PREFIX, renderPage, scriptedFortd, watchEnd, watchRow } from "./support.js";

beforeEach(() => {
  vi.spyOn(window, "open").mockReturnValue({} as Window);
});

describe("con_010_watch_failure_text_only", () => {
  beforeEach(() => { vi.useFakeTimers(); vi.setSystemTime(Date.UTC(2026, 10, 12)); });
  afterEach(() => { cleanup(); vi.useRealTimers(); });

  it("shows safe ErrorDetail literally alongside the stale approval notice and hash", async () => {
    const a = approval();
    const fortd = scriptedFortd([a]);
    renderPage(`/approvals/${a.id}`, fortd.transport);
    const connection = await fortd.opened(0);
    await act(async () => { await connection.send(watchRow(a)); await connection.send(watchEnd()); });
    const message = '<img src=x onerror=alert(1)> <b>permission</b> https://untrusted.example/';
    const requestId = "<b>request</b>";
    await act(async () => {
      await connection.fail(new ConnectError("SECRET_TRANSPORT", Code.PermissionDenied, undefined, [{
        desc: ErrorDetailSchema,
        value: create(ErrorDetailSchema, { code: ErrorCode.PERMISSION_DENIED, message, requestId }),
      }]));
    });
    expectLiteral(screen.getByRole("alert"), message);
    expectLiteral(screen.getByRole("alert"), requestId);
    expect(screen.getByRole("alert").querySelector("a")).toBeNull();
    expect(document.body.textContent).not.toContain("SECRET_TRANSPORT");
    const detail = screen.getByRole("region", { name: `Approval ${a.id}` });
    expect(within(detail).getByText(NOTICE)).toBeTruthy();
    expect(detail.textContent).toContain(PREFIX);
  });

  it.each(["unknown", "transport"])("never exposes raw %s exception sentinels in UI or console", async (kind) => {
    const sentinels = ["TOKEN_SENTINEL", "KEY_SENTINEL", "ARGUMENT_SENTINEL"];
    const secret = sentinels.join(" ");
    const logs = [vi.spyOn(console, "log"), vi.spyOn(console, "warn"), vi.spyOn(console, "error")];
    const fortd = scriptedFortd();
    renderPage("/approvals", fortd.transport);
    const connection = await fortd.opened(0);
    await act(async () => {
      await connection.fail(kind === "unknown" ? new Error(secret) : new ConnectError(secret, Code.Unavailable));
    });
    expect(screen.getByRole("alert").textContent).toContain(kind === "unknown" ? "Something went wrong in Fort." : "Fort is unavailable. Try again.");
    for (const sentinel of sentinels) {
      expect(document.body.textContent).not.toContain(sentinel);
      for (const log of logs) {
        const output = JSON.stringify(log.mock.calls, (_key, value: unknown) => value instanceof Error ? value.message : value);
        expect(output).not.toContain(sentinel);
      }
    }
  });
});
afterEach(() => {
  vi.restoreAllMocks();
});

describe("con_010_approval_arguments_text_only", () => {
  for (const p of PAYLOADS) {
    it(`shows ${JSON.stringify(p)} literally in the queue, the detail and the step-up`, async () => {
      const hostile = approval({
        tool: p,
        toolServer: p,
        agentName: p,
        ruleIds: [p],
        reasonCode: p,
        argumentsJson: `{\n  "x": ${JSON.stringify(p)}\n}`,
        decisions: [{ principal: { display: p }, via: "slack", decision: Decision.DENY, scope: GrantScope.ONCE, comment: p, time: timestampFromMs(Date.now() - 60_000) }],
      });
      const { transport } = fakeFortd([hostile], {
        beginDecision: () =>
          create(BeginDecisionResponseSchema, {
            challengeId: "chl_1",
            verificationUri: "https://sso.acme.example/activate",
            userCode: "WDJB-MJHT",
            expiresTime: timestampFromMs(Date.now() + 60_000),
            approval: hostile,
            bindingSummary: p,
          }),
        getChallenge: () => ({ state: ChallengeState.FAILED, failure: p, challengeId: "chl_1" }),
      });
      renderPage("/approvals/apr_01JCK7Q3", transport);
      await screen.findByRole("region", { name: "Approval apr_01JCK7Q3" });
      expectLiteral(document.body, p);
      fireEvent.click(await screen.findByRole("button", { name: /^Deny$/ }));
      const dialog = await screen.findByRole("dialog", { name: "Confirm it's you." });
      await within(dialog).findByText(/didn't complete/);
      expectLiteral(dialog, p);
      expectLiteral(document.body, p);
    });
  }
});
