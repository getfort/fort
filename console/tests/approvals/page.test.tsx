// The page keeps a decision tied to the approval it began on (gate-3 review of PR #177): the
// detail never shows a previous selection's data, and the step-up dialog outlives the queue.
import { create } from "@bufbuild/protobuf";
import { timestampFromMs } from "@bufbuild/protobuf/wkt";
import { Code, ConnectError, createClient, createRouterTransport } from "@connectrpc/connect";
import { act, cleanup, fireEvent, screen, within } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import {
  type Approval,
  ApprovalService,
  ApprovalState,
  BeginDecisionResponseSchema,
  ChallengeState,
  Decision,
  GrantScope,
} from "../../src/gen/fort/v1/approval_service_pb.js";
import { IdentityService } from "../../src/gen/fort/v1/identity_service_pb.js";
import { ProjectService } from "../../src/gen/fort/v1/project_service_pb.js";
import { createFortTransport } from "../../src/api/transport.js";
import { grpcWebResponse } from "../support/grpcweb.js";
import { lifetime, session as fixtureSession } from "../support/session_fortd.js";
import { approval, deferred, fakeFortd, liveFortd, renderPage, scriptedFortd, untilAborted, watchBeat, watchEnd, watchRow, whoAmI } from "./support.js";

beforeEach(() => {
  vi.spyOn(window, "open").mockReturnValue({} as Window);
});

describe("page client and document lifetimes", () => {
  beforeEach(() => { vi.useFakeTimers(); vi.setSystemTime(Date.UTC(2026, 10, 12)); });
  afterEach(() => { cleanup(); vi.useRealTimers(); });

  it("remounts detail, project and permission caches when the provider client changes", async () => {
    const old = approval({ id: "same", tool: "old_tool" });
    const next = approval({ id: "same", tool: "new_tool" });
    const loaded = deferred();
    const fresh = deferred<{ approval: Approval }>();
    const previous = fakeFortd([old], {
      getApproval: () => { loaded.resolve(undefined); return { approval: old }; },
    }, whoAmI(), [{ id: old.projectId, name: "Old project" }]);
    const replacement = fakeFortd([], { getApproval: () => fresh.promise }, whoAmI("project:other"), [{ id: old.projectId, name: "New project" }]);
    const view = renderPage("/approvals/same", previous.transport);
    await act(async () => { await loaded.promise; });
    expect(screen.getByRole("region", { name: "Approval same" }).textContent).toContain("old_tool");
    expect(screen.getByRole("button", { name: /^Approve once$/ })).toBeTruthy();
    act(() => { view.replaceTransport(replacement.transport); });
    expect(document.body.textContent).not.toContain("old_tool");
    expect(document.body.textContent).not.toContain("Old project");
    await act(async () => { fresh.resolve({ approval: next }); await fresh.promise; });
    const detail = screen.getByRole("region", { name: "Approval same" });
    expect(detail.textContent).toContain("new_tool");
    expect(detail.textContent).toContain("New project");
    expect(detail.textContent).not.toContain("old_tool");
    expect(within(detail).queryByRole("button", { name: /^Approve once$/ })).toBeNull();
    expect(replacement.calls).toContain("GetApproval");
    expect(replacement.calls).toContain("WhoAmI");
    expect(replacement.calls).toContain("ListProjects");
  });

  it("ignores old watch/detail/name/permission answers released after client replacement", async () => {
    const oldDetail = deferred<{ approval: Approval }>();
    const oldIdentity = deferred<ReturnType<typeof whoAmI>>();
    const oldNames = deferred<{ projects: { id: string; name: string }[] }>();
    const old = scriptedFortd([], true);
    const previous = createRouterTransport((router) => {
      router.service(IdentityService, { whoAmI: () => oldIdentity.promise });
      router.service(ProjectService, { listProjects: () => oldNames.promise });
      router.service(ApprovalService, {
        watchApprovals: (req, ctx) => old.client.watchApprovals(req, { signal: ctx.signal }),
        getApproval: () => oldDetail.promise,
      });
    });
    const current = scriptedFortd();
    const view = renderPage("/approvals/same", previous);
    const oldStream = await old.opened(0);
    await act(async () => { await oldStream.send(watchEnd()); });
    act(() => { view.replaceTransport(current.transport); });
    const newStream = await current.opened(0);
    await act(async () => { await newStream.fail(new ConnectError("refused", Code.PermissionDenied)); });
    await act(async () => {
      oldDetail.resolve({ approval: approval({ id: "same", tool: "LATE_OLD_DETAIL" }) });
      oldIdentity.resolve(whoAmI());
      oldNames.resolve({ projects: [{ id: "prj_ops", name: "LATE_OLD_PROJECT" }] });
      // The real transport may discard this on abort; the hook tests also bypass it deliberately.
      void oldStream.send(watchBeat());
      await Promise.all([oldDetail.promise, oldIdentity.promise, oldNames.promise]);
    });
    expect(document.body.textContent).not.toContain("LATE_OLD_DETAIL");
    expect(document.body.textContent).not.toContain("LATE_OLD_PROJECT");
    expect(screen.getByRole("alert").textContent).toContain("You don't have permission");
    expect(screen.queryByRole("button", { name: /^Approve/ })).toBeNull();
  });

  it("preserves stream sign-out and explicitly tears down the document before a new page", async () => {
    const old = scriptedFortd([], true);
    const view = renderPage("/approvals", old.transport);
    const stream = await old.opened(0);
    await act(async () => { await stream.send(watchRow(approval({ id: "old" }))); await stream.send(watchEnd()); });
    const signedOut = vi.fn();
    const session = fixtureSession();
    const life = lifetime(session);
    const transport = createFortTransport({
      lifetime: life,
      getSession: () => session,
      reloadSession: () => Promise.resolve(null),
      invalidate: (cause) => { if (cause === "signed_out") signedOut(); life.invalidate(cause); },
      onActivity: () => undefined,
    }, () => Promise.resolve(grpcWebResponse(null, new ConnectError("ended", Code.Unauthenticated), session.sessionGeneration)));
    const read = async () => { for await (const event of createClient(ApprovalService, transport).watchApprovals({})) { expect(event).toBeUndefined(); } };
    // As in transport.test.ts: the sign-out trailer terminates the entry and cancels its reader.
    await expect(read()).rejects.toMatchObject({ code: Code.Canceled });
    expect(signedOut).toHaveBeenCalledTimes(1);
    expect(life.signal.aborted).toBe(true);
    view.unmount(); // location.assign leaves the document; a redirect spy alone doesn't unmount
    const next = scriptedFortd();
    renderPage("/approvals", next.transport);
    const current = await next.opened(0);
    await act(async () => {
      await current.send(watchEnd());
      // The cancelled transport can stop consuming entirely; only direct-hook tests await
      // consumption of deliberately late values. Document teardown must not wait on it.
      void stream.send(watchBeat());
    });
    expect(screen.queryByRole("region", { name: "Approval old" })).toBeNull();
    expect(screen.getByText("Nothing is waiting for a decision.")).toBeTruthy();
  });
});
afterEach(() => {
  vi.restoreAllMocks();
});

describe("page", () => {
  it("shows the newly selected approval while its GetApproval is still loading", async () => {
    const a = approval({ id: "apr_A", tool: "tool_a" });
    const b = approval({ id: "apr_B", tool: "tool_b", grantHashPrefix: "b0b0b0b0b0b0b0b0" });
    const { transport } = fakeFortd([a, b], {
      async getApproval(req, ctx) {
        if (req.approvalId === "apr_B") await untilAborted(ctx.signal);
        return { approval: a };
      },
    });
    renderPage("/approvals/apr_A", transport);
    await screen.findByRole("region", { name: "Approval apr_A" });
    fireEvent.click(within(await screen.findByRole("list", { name: "Pending approvals" })).getByRole("button", { name: /tool_b/ }));
    expect(await screen.findByRole("region", { name: "Approval apr_B" })).toBeTruthy();
    expect(screen.queryByRole("region", { name: "Approval apr_A" })).toBeNull();
  });

  it("at /approvals, a newer request arriving doesn't replace the one on screen", async () => {
    const first = approval({ id: "apr_first", tool: "first_tool", requestedTime: timestampFromMs(Date.now() - 60_000) });
    const { transport, push } = liveFortd([first]);
    renderPage("/approvals", transport);
    await screen.findByRole("region", { name: "Approval apr_first" });
    push(approval({ id: "apr_newer", tool: "newer_tool", requestedTime: timestampFromMs(Date.now()) }));
    const list = await screen.findByRole("list", { name: "Pending approvals" });
    await within(list).findByRole("button", { name: /newer_tool/ });
    expect(screen.getByRole("region", { name: "Approval apr_first" })).toBeTruthy();
    expect(screen.queryByRole("region", { name: "Approval apr_newer" })).toBeNull();
  });

  it("the pinned request stays on screen, as decided, when it's decided in Slack", async () => {
    const open = approval({ id: "apr_open" });
    const other = approval({ id: "apr_other", requestedTime: timestampFromMs(Date.now() - 120_000) });
    let reads = 0;
    const { transport, push } = liveFortd([open, other], {
      async getApproval(req, ctx) {
        // The first read answers; the re-read after the Slack decision never does.
        if (req.approvalId === "apr_open" && ++reads > 1) await untilAborted(ctx.signal);
        return { approval: req.approvalId === "apr_open" ? open : other };
      },
    });
    renderPage("/approvals", transport);
    const detail = await screen.findByRole("region", { name: "Approval apr_open" });
    await within(detail).findByRole("button", { name: /^Approve once$/ });
    push(approval({ id: "apr_open", state: ApprovalState.DENIED, decision: Decision.DENY, grantScope: GrantScope.ONCE, decidedVia: "slack", decidedBy: { display: "Lina Park" } }));
    expect(await within(detail).findByText(/Denied once by Lina Park via Slack/)).toBeTruthy();
    expect(within(detail).queryByRole("button", { name: /^Approve/ })).toBeNull();
    expect(screen.queryByRole("region", { name: "Approval apr_other" })).toBeNull();
  });

  it("names each request's project, so the same agent name in two projects can be told apart", async () => {
    const one = approval({ id: "apr_1", projectId: "prj_payments", agentName: "sre-agent" });
    const two = approval({ id: "apr_2", projectId: "prj_search", agentName: "sre-agent", grantHashPrefix: "2222222222222222" });
    const { transport } = fakeFortd([one, two]);
    renderPage("/approvals/apr_2", transport);
    const list = await screen.findByRole("list", { name: "Pending approvals" });
    expect(within(list).getByText(/prj_payments \/ sre-agent/)).toBeTruthy();
    expect(within(list).getByText(/prj_search \/ sre-agent/)).toBeTruthy();
    const detail = await screen.findByRole("region", { name: "Approval apr_2" });
    expect(within(detail).getByText("prj_search")).toBeTruthy();
  });

  it("shows project names from ListProjects, and the id for a project it doesn't know", async () => {
    const one = approval({ id: "apr_1", projectId: "prj_01JB8Z", agentName: "sre-agent" });
    const two = approval({ id: "apr_2", projectId: "prj_unknown", agentName: "sre-agent", grantHashPrefix: "2222222222222222" });
    const { transport } = fakeFortd([one, two], {}, whoAmI(), [{ id: "prj_01JB8Z", name: "platform-ops" }]);
    renderPage("/approvals/apr_1", transport);
    const list = await screen.findByRole("list", { name: "Pending approvals" });
    expect(await within(list).findByText(/platform-ops \/ sre-agent/)).toBeTruthy();
    expect(within(list).getByText(/prj_unknown \/ sre-agent/)).toBeTruthy();
    const detail = await screen.findByRole("region", { name: "Approval apr_1" });
    expect(within(detail).getByText("platform-ops")).toBeTruthy();
  });

  it("opens a decided approval from the Decided tab", async () => {
    const decided = approval({ id: "apr_D", state: ApprovalState.DENIED, decision: Decision.DENY, grantScope: GrantScope.ONCE, decidedVia: "slack", decidedBy: { display: "Lina Park" } });
    const { transport } = fakeFortd([approval(), decided]);
    renderPage("/approvals", transport);
    fireEvent.click(await screen.findByRole("tab", { name: /Decided/ }));
    const list = await screen.findByRole("list", { name: "Decided approvals" });
    fireEvent.click(within(list).getByRole("button", { name: /apr_D/ }));
    const detail = await screen.findByRole("region", { name: "Approval apr_D" });
    expect(within(detail).getByText(/Denied once by Lina Park via Slack/)).toBeTruthy();
    expect(within(detail).getByLabelText("Arguments")).toBeTruthy();
  });

  it("keeps the step-up dialog and its outcome after the last pending approval is decided", async () => {
    const listeners = new Set<(x: Approval) => void>();
    const pending = approval();
    const decided = approval({ state: ApprovalState.APPROVED, decision: Decision.APPROVE, grantScope: GrantScope.ONCE });
    const transport = createRouterTransport((router) => {
      router.service(IdentityService, { whoAmI: () => whoAmI() });
      router.service(ApprovalService, {
        async *watchApprovals(_req, ctx) {
          yield { event: { case: "upsert", value: pending } };
          yield { event: { case: "snapshotEnd", value: {} } };
          const queue: Approval[] = [];
          let wake: () => void = () => undefined;
          const l = (x: Approval) => { queue.push(x); wake(); };
          listeners.add(l);
          while (!ctx.signal.aborted) {
            const next = queue.shift();
            if (next) { yield { event: { case: "upsert", value: next } }; continue; }
            await new Promise<void>((r) => { wake = r; ctx.signal.addEventListener("abort", () => { r(); }, { once: true }); });
          }
        },
        getApproval: () => ({ approval: pending }),
        beginDecision: () =>
          create(BeginDecisionResponseSchema, { challengeId: "chl_1", verificationUri: "https://sso.acme.example/a", userCode: "DEMO-7Q4K", expiresTime: timestampFromMs(Date.now() + 60_000), approval: pending, bindingSummary: "APPROVE once" }),
        getChallenge: () => {
          for (const l of listeners) l(decided);
          return { state: ChallengeState.COMPLETED, approval: decided };
        },
      });
    });
    renderPage("/approvals", transport);
    fireEvent.click(await screen.findByRole("button", { name: /^Approve once$/ }));
    const dialog = await screen.findByRole("dialog", { name: "Confirm it's you." });
    expect(await within(dialog).findByText("Decision recorded")).toBeTruthy();
    expect(await screen.findByText("Nothing is waiting for a decision.")).toBeTruthy();
    expect(screen.getByRole("dialog", { name: "Confirm it's you." })).toBe(dialog);
    fireEvent.click(within(dialog).getByRole("button", { name: "Done" }));
    expect(screen.queryByRole("dialog")).toBeNull();
  });
});
