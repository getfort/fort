import { Code, ConnectError } from "@connectrpc/connect";
import { ErrorCode, ErrorDetailSchema } from "../src/gen/fort/v1/common_pb.js";
import { create } from "@bufbuild/protobuf";
import { act, fireEvent, render, renderHook, screen, within } from "@testing-library/react";
import { MemoryRouter, createMemoryRouter, RouterProvider } from "react-router";
import { afterEach, describe, expect, it, vi } from "vitest";

import { timestampFromMs } from "@bufbuild/protobuf/wkt";
import { fakeTransport } from "../src/api/fake.js";
import { ApprovalService, Decision, GrantScope } from "../src/gen/fort/v1/approval_service_pb.js";
import { PolicyService } from "../src/gen/fort/v1/policy_service_pb.js";
import { ToolService } from "../src/gen/fort/v1/tool_service_pb.js";
import { useStepUp } from "../src/pages/approvals/stepup.js";
import { usePolicyFlow } from "../src/pages/policy/flow.js";
import { Restart } from "../src/pages/tools/Restart.js";
import { TokenOnce } from "../src/pages/access/TokenOnce.js";
import { ClientsProvider } from "../src/api/clients.js";
import { PrincipalSchema, RoleSchema } from "../src/gen/fort/v1/identity_service_pb.js";
import { PrincipalKind } from "../src/gen/fort/v1/common_pb.js";
import { Confirm } from "../src/pages/access/controls.js";
import { BindForm } from "../src/pages/access/BindForm.js";
import { RoleEditor } from "../src/pages/access/RoleEditor.js";
import { IssueToken } from "../src/pages/access/IssueToken.js";
import { ServiceAccounts } from "../src/pages/access/ServiceAccounts.js";
import { RefreshProvider } from "../src/pages/access/useAction.js";
import Providers from "../src/pages/providers/index.js";
import { SessionController } from "../src/shell/sessionController.js";
import { accessFort } from "./support/access_fort.js";
import { fakeFortd as providersFort, toolServer } from "./projects/support.js";
import { deferred, fakeSessionFortd } from "./support/session_fortd.js";

const barrier = vi.hoisted(() => ({ action: undefined as (() => void) | undefined, client: undefined as (() => void) | undefined, method: "" }));
vi.mock("@connectrpc/connect", async (original) => {
  const actual = await original<typeof import("@connectrpc/connect")>();
  return { ...actual, createClient: (...args: Parameters<typeof actual.createClient>) => {
    const client = actual.createClient(...args);
    return new Proxy(client, { get(target, key, receiver) {
      const value: unknown = Reflect.get(target, key, receiver);
      if (typeof value !== "function" || key !== barrier.method) return value;
      return (...input: unknown[]) => {
        const p = Reflect.apply(value, target, input) as Promise<unknown>;
        void p.then(() => { barrier.client?.(); }, () => { barrier.client?.(); });
        return p;
      };
    } });
  } };
});
vi.mock("../src/pages/access/useAction.js", async (original) => {
  const actual = await original<typeof import("../src/pages/access/useAction.js")>();
  return { ...actual, useAction: (...args: Parameters<typeof actual.useAction>) => {
    const action = actual.useAction(...args);
    return { ...action, run: (...input: Parameters<typeof action.run>) => {
      const p = action.run(...input);
      void p.then(() => { barrier.action?.(); }, () => { barrier.action?.(); });
      return p;
    } };
  } };
});
afterEach(() => { barrier.action = undefined; barrier.client = undefined; barrier.method = ""; vi.restoreAllMocks(); });
const person = create(PrincipalSchema, { id: "usr_ada", kind: PrincipalKind.USER, display: "Ada" });
const account = create(PrincipalSchema, { id: "sa_deployer", kind: PrincipalKind.SERVICE_ACCOUNT, name: "deployer" });
async function active() {
  const fort = fakeSessionFortd();
  const c = new SessionController({ fetchFn: fort.fetchFn, now: Date.now, redirect: vi.fn() });
  await c.start();
  const state = c.getSnapshot();
  return { c, life: state.lifetime!, s: state.session! };
}
// contract: CON-008
describe("con_008_post_fulfillment_continuations", () => {
  it.each(["confirm", "create", "bind", "role", "issue"] as const)("%s cannot close or publish after actual useAction.run fulfilled", async (kind) => {
    const { c, life, s } = await active();
    const close = vi.fn();
    const transport = accessFort({ identity: {
      createServiceAccount: () => ({ principal: account }), bindRole: () => ({}), putRole: () => ({}),
      issueToken: () => ({ token: "never-publish-old-token" }),
    } });
    const content = kind === "confirm" ? <Confirm title="Confirm" eyebrow="test" icon="lock" confirm="Do it" action={() => Promise.resolve({})} onClose={close}>test</Confirm>
      : kind === "create" ? <ServiceAccounts canManage />
        : kind === "bind" ? <BindForm principals={[person]} projects={[]} projectsError={undefined} onClose={close} />
          : kind === "role" ? <RoleEditor role={create(RoleSchema, { name: "triage", permissions: ["agents:read"] })} taken={[]} onClose={close} />
            : <IssueToken account={account} onClose={close} />;
    render(<ClientsProvider transport={transport} session={s} lifetime={life}><MemoryRouter><RefreshProvider>{content}</RefreshProvider></MemoryRouter></ClientsProvider>);
    if (kind === "create") {
      fireEvent.click(await screen.findByRole("button", { name: "New service account…" }));
      fireEvent.change(screen.getByRole("textbox", { name: /^Name/ }), { target: { value: "new-robot" } });
    }
    if (kind === "bind") {
      await screen.findByRole("option", { name: "triage" });
      fireEvent.change(screen.getByLabelText("Role"), { target: { value: "triage" } });
      fireEvent.click(screen.getByRole("button", { name: "Everywhere" }));
      fireEvent.change(screen.getByLabelText("User"), { target: { value: "usr_ada" } });
    }
    const order: string[] = [];
    barrier.action = () => { order.push("fulfilled"); c.invalidate("replacement"); order.push("invalidated"); };
    const label = { confirm: "Do it", create: "Create", bind: "Grant role", role: "Save role", issue: "Issue token" }[kind];
    await act(async () => { fireEvent.click(screen.getByRole("button", { name: label })); await Promise.resolve(); });
    expect(order).toEqual(["fulfilled", "invalidated"]);
    expect(close).not.toHaveBeenCalled();
    expect(screen.queryByText("never-publish-old-token")).toBeNull();
    // This isolated fixture stays mounted deliberately: onClose would remove the private CreateAccount dialog.
    expect(screen.getByRole("dialog")).toBeDefined();
    c.dispose();
  });
  it("provider deletion cannot navigate through its real parent callbacks after client fulfillment", async () => {
    const { c, life, s } = await active();
    const { transport } = providersFort({ providerImpl: { deleteProvider: () => ({}) } });
    const path = "/providers?project=prj_ops&provider=prj_ops/anthropic#retained";
    const router = createMemoryRouter([{ path: "/providers", element: <Providers /> }], { initialEntries: [path] });
    const navigate = vi.spyOn(router, "navigate");
    render(<ClientsProvider transport={transport} session={s} lifetime={life}><RouterProvider router={router} /></ClientsProvider>);
    const detail = await screen.findByRole("region", { name: /Provider .*anthropic/ });
    fireEvent.click(within(detail).getByRole("button", { name: "Delete…" }));
    fireEvent.change(within(screen.getByRole("dialog")).getByRole("textbox"), { target: { value: "anthropic" } });
    barrier.method = "deleteProvider";
    barrier.client = () => { c.invalidate("replacement"); };
    await act(async () => { fireEvent.click(screen.getByRole("button", { name: "Delete provider" })); await Promise.resolve(); });
    expect(navigate).not.toHaveBeenCalled();
    const at = router.state.location;
    expect(at.pathname + at.search + at.hash).toBe(path);
    expect(screen.getByRole("dialog")).toBeDefined();
    c.dispose();
  });
});

// contract: CON-008
describe("con_008_action_success_error_and_external_tails_fenced", () => {
  it.each([false, true])("Restart cannot publish success/callback or late error (reject=%s)", async (reject) => {
    const { c, life, s } = await active();
    const close = vi.fn(); const done = vi.fn();
    const transport = fakeTransport((r) => r.service(ToolService, { restartTool: () => {
      if (reject) throw new Error("old-private-error");
      return { toolServer: toolServer("ops") };
    } }));
    render(<ClientsProvider transport={transport} session={s} lifetime={life}><Restart server={toolServer("ops")} label="ops/tool" onClose={close} onDone={done} /></ClientsProvider>);
    barrier.method = "restartTool";
    const reached = vi.fn(() => { c.invalidate("replacement"); });
    barrier.client = reached;
    await act(async () => { fireEvent.click(screen.getByRole("button", { name: "Restart" })); await Promise.resolve(); });
    expect(reached).toHaveBeenCalledTimes(1);
    expect(done).not.toHaveBeenCalled();
    expect(screen.queryByText(/Restart requested|old-private-error/)).toBeNull();
    // A retained close handler is terminal too, even while this isolated fixture stays mounted.
    fireEvent.click(screen.getByRole("button", { name: "Cancel" }));
    expect(close).not.toHaveBeenCalled();
    expect(screen.getByRole("button", { name: "Restart" }).hasAttribute("disabled")).toBe(true);
    c.dispose();
  });
  it("does not open a window or start polling after BeginDecision has fulfilled", async () => {
    const { c, life, s } = await active();
    const open = vi.spyOn(window, "open").mockReturnValue(null);
    const poll = vi.fn(() => ({}));
    const transport = fakeTransport((r) => r.service(ApprovalService, {
      beginDecision: () => ({ challengeId: "old-challenge", verificationUri: "https://idp.example/verify", expiresTime: timestampFromMs(Date.now() + 60_000) }),
      getChallenge: poll,
    }));
    const { result } = renderHook(useStepUp, { wrapper: ({ children }) => <ClientsProvider transport={transport} session={s} lifetime={life}>{children}</ClientsProvider> });
    barrier.method = "beginDecision";
    const reached = vi.fn(() => { c.invalidate("replacement"); });
    barrier.client = reached;
    await act(async () => { result.current.start({ approvalId: "old-approval", decision: Decision.APPROVE, scope: GrantScope.ONCE, comment: "" }); await Promise.resolve(); });
    expect(reached).toHaveBeenCalledTimes(1);
    expect(result.current.phase.kind).toBe("starting");
    act(() => { result.current.reopen(); result.current.cancel(); result.current.reset(); });
    expect(open).not.toHaveBeenCalled();
    expect(poll).not.toHaveBeenCalled();
    c.dispose();
  });
  it.each([false, true])("clipboard completion cannot publish or close after invalidation (reject=%s)", async (reject) => {
    const { c, life, s } = await active();
    const held = deferred<undefined>();
    const write = vi.fn(() => held.promise); const close = vi.fn();
    const previous = Object.getOwnPropertyDescriptor(navigator, "clipboard");
    Object.defineProperty(navigator, "clipboard", { configurable: true, value: { writeText: write } });
    try {
      render(<ClientsProvider transport={accessFort()} session={s} lifetime={life}><TokenOnce token="synthetic-old-token" prefix="synthetic" account="robot" onClose={close} /></ClientsProvider>);
      fireEvent.click(screen.getByRole("button", { name: "Copy" }));
      expect(write).toHaveBeenCalledTimes(1);
      c.invalidate("replacement");
      await act(async () => { if (reject) held.reject(new Error("clipboard refused")); else held.resolve(undefined); await Promise.resolve(); });
      expect(screen.queryByRole("button", { name: "Copied" })).toBeNull();
      expect(screen.queryByText(/browser refused/)).toBeNull();
      fireEvent.click(screen.getByRole("button", { name: "Copy" }));
      fireEvent.click(screen.getByRole("button", { name: "I've saved it" }));
      expect(write).toHaveBeenCalledTimes(1);
      expect(close).not.toHaveBeenCalled();
    } finally {
      c.dispose();
      if (previous) Object.defineProperty(navigator, "clipboard", previous);
      else Reflect.deleteProperty(navigator, "clipboard");
    }
  });
  it("a fulfilled nested activeBase cannot publish policy data or start follow-up sends", async () => {
    const { c, life, s } = await active();
    const calls: string[] = [];
    const transport = fakeTransport((r) => r.service(PolicyService, {
      validateBundle: () => { calls.push("validate"); return { ok: true }; },
      diffBundle: () => { calls.push("diff"); return { activeBundleHash: "old-hash" }; },
      getActiveBundle: () => { calls.push("base"); return { bundleHash: "different-old-hash" }; },
      applyBundle: () => { calls.push("apply"); return {}; },
    }));
    const { result } = renderHook(usePolicyFlow, { wrapper: ({ children }) => <ClientsProvider transport={transport} session={s} lifetime={life}>{children}</ClientsProvider> });
    const file = new File([], "candidate.tar");
    Object.defineProperty(file, "arrayBuffer", { value: () => Promise.resolve(new ArrayBuffer(0)) });
    await act(async () => { await result.current.pickTar(file); });
    expect(result.current.step.kind).toBe("packed");
    barrier.method = "getActiveBundle";
    const reached = vi.fn(() => { c.invalidate("replacement"); });
    barrier.client = reached;
    await act(async () => { await result.current.send(); });
    expect(reached).toHaveBeenCalledTimes(1);
    expect(calls).toEqual(["validate", "diff", "base"]);
    expect(result.current.step.kind).toBe("checking");
    expect(result.current.activeVersion).toBe(0);
    await act(async () => { await result.current.apply(); await result.current.send(); result.current.discard(); });
    expect(calls).toEqual(["validate", "diff", "base"]);
    c.dispose();
  });
});

// contract: CON-008
it("policy conflict's nested check cannot publish error or run finally after invalidation", async () => {
  const { c, life, s } = await active();
  let validates = 0;
  const transport = fakeTransport((r) => r.service(PolicyService, {
    validateBundle: () => { validates += 1; return { ok: true }; },
    diffBundle: () => ({ activeBundleHash: "old-hash" }),
    getActiveBundle: () => ({ bundleHash: "old-hash" }),
    applyBundle: () => { throw new ConnectError("conflict", Code.Aborted, undefined, [{ desc: ErrorDetailSchema, value: create(ErrorDetailSchema, { code: ErrorCode.BUNDLE_CONFLICT }) }]); },
  }));
  const { result } = renderHook(usePolicyFlow, { wrapper: ({ children }) => <ClientsProvider transport={transport} session={s} lifetime={life}>{children}</ClientsProvider> });
  const file = new File([], "candidate.tar");
  Object.defineProperty(file, "arrayBuffer", { value: () => Promise.resolve(new ArrayBuffer(0)) });
  await act(async () => { await result.current.pickTar(file); });
  await act(async () => { await result.current.send(); });
  expect(result.current.step.kind).toBe("checked");
  const before = result.current.activeVersion;
  barrier.method = "validateBundle";
  const reached = vi.fn(() => { c.invalidate("replacement"); });
  barrier.client = reached;
  await act(async () => { await result.current.apply(); });
  expect(reached).toHaveBeenCalledTimes(1);
  expect(validates).toBe(2);
  expect(result.current.step.kind).toBe("checking");
  expect(result.current.applyError).toBeUndefined();
  expect(result.current.applying).toBe(true); // old finally must not publish busy=false
  expect(result.current.activeVersion).toBe(before);
  c.dispose();
});
