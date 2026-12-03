import { Code, ConnectError } from "@connectrpc/connect";
import { timestampFromMs } from "@bufbuild/protobuf/wkt";
import { create, toBinary } from "@bufbuild/protobuf";
import { act, fireEvent, render, screen } from "@testing-library/react";
import { StrictMode } from "react";
import { createMemoryRouter } from "react-router";
import { afterEach, describe, expect, it, vi } from "vitest";

import { HealthResponseSchema, GetRuntimeInfoResponseSchema } from "../src/gen/fort/v1/system_service_pb.js";
import { WhoAmIResponseSchema } from "../src/gen/fort/v1/identity_service_pb.js";
import { BeginDecisionResponseSchema, GetApprovalResponseSchema, ListApprovalsResponseSchema, WatchApprovalsResponseSchema } from "../src/gen/fort/v1/approval_service_pb.js";
import { ListProjectsResponseSchema } from "../src/gen/fort/v1/project_service_pb.js";
import { SessionGate } from "../src/shell/SessionGate.js";
import { approval } from "./approvals/support.js";
import { A, B, body, session } from "./support/session_fortd.js";
import { grpcWebResponse } from "./support/grpcweb.js";

function server() {
  const state = { current: session(), accepted: 0, reads: 0, denyTarget: false };
  const item = approval({ tool: "private-old-tool" });
  const fetchFn: typeof fetch = (input, init) => {
    const path = new URL((input instanceof Request ? input.url : String(input)), location.origin).pathname;
    if (path === "/auth/session") {
      state.reads += 1;
      return Promise.resolve(new Response(JSON.stringify(body(state.current))));
    }
    if (new Headers(init?.headers).get("x-fort-csrf") !== state.current.csrfToken) return Promise.resolve(new Response("", { status: 403 }));
    state.accepted += 1;
    const reply = (data: Uint8Array) => Promise.resolve(grpcWebResponse(data, undefined, state.current.sessionGeneration));
    if (state.denyTarget && path.includes("ApprovalService/")) return Promise.resolve(grpcWebResponse(null, new ConnectError("denied", Code.PermissionDenied), state.current.sessionGeneration));
    switch (path.split("/").at(-1)) {
      case "Health": return reply(toBinary(HealthResponseSchema, create(HealthResponseSchema, { version: "test" })));
      case "GetRuntimeInfo": return reply(toBinary(GetRuntimeInfoResponseSchema, create(GetRuntimeInfoResponseSchema, {})));
      case "WhoAmI": return reply(toBinary(WhoAmIResponseSchema, create(WhoAmIResponseSchema, { principal: { id: "old-person", display: state.current.principalDisplay, oidcSubject: state.current.sessionGeneration === A ? "old-subject" : "new-subject" }, bindings: [{ id: "rb_synthetic", role: state.current.sessionGeneration === A ? "private-old-role" : "new-role", scope: "global" }], effectivePermissions: [{ permission: "approvals:read", scope: "global" }, { permission: "approvals:decide", scope: "global" }] })));
      case "ListProjects": return reply(toBinary(ListProjectsResponseSchema, create(ListProjectsResponseSchema, { projects: [{ id: item.projectId, name: "private-old-project" }] })));
      case "GetApproval": return reply(toBinary(GetApprovalResponseSchema, create(GetApprovalResponseSchema, { approval: item })));
      case "BeginDecision": return reply(toBinary(BeginDecisionResponseSchema, create(BeginDecisionResponseSchema, { challengeId: "old-challenge", verificationUri: "https://idp.example/verify", expiresTime: timestampFromMs(Date.now() + 60_000), approval: item })));
      case "GetChallenge": return new Promise<Response>((_resolve, reject) => {
        init?.signal?.addEventListener("abort", () => { reject(new DOMException("aborted", "AbortError")); }, { once: true });
      });
      case "ListApprovals": return reply(toBinary(ListApprovalsResponseSchema, create(ListApprovalsResponseSchema, { approvals: [item] })));
      case "WatchApprovals": {
        // One snapshot followed by a held stream; no page-watch recovery changes.
        const response = grpcWebResponse(toBinary(WatchApprovalsResponseSchema, create(WatchApprovalsResponseSchema, { resumeToken: "old-resume", event: { case: "upsert", value: item } })), undefined, state.current.sessionGeneration);
        const source = response.body!;
        const stream = new ReadableStream<Uint8Array>({ async start(ctl) {
          const reader = source.getReader();
          const first = await reader.read();
          if (first.value !== undefined) {
            const size = new DataView(first.value.buffer, first.value.byteOffset).getUint32(1);
            ctl.enqueue(first.value.slice(0, 5 + size)); // hold before trailers
          }
          init?.signal?.addEventListener("abort", () => { try { ctl.close(); } catch { /* already cancelled */ } }, { once: true });
        } });
        return Promise.resolve(new Response(stream, { headers: { "content-type": "application/grpc-web+proto", "x-fort-session-generation": state.current.sessionGeneration } }));
      }
      default: return Promise.resolve(grpcWebResponse(null, undefined, state.current.sessionGeneration));
    }
  };
  return { state, fetchFn };
}
afterEach(() => { vi.restoreAllMocks(); });
// contract: CON-008
describe("con_008_real_root_replacement", () => {
  it("clears the real approvals, identity, project and stop dialog before changed/reload, preserving the full URL", async () => {
    const fort = server();
    const open = vi.spyOn(window, "open").mockReturnValue(null);
    const path = "/approvals/apr_01JCK7Q3?project=prj_ops#retained";
    window.history.replaceState(null, "", path);
    const reload = vi.fn();
    const props = { fetchFn: fort.fetchFn, redirect: vi.fn(), reloadDocument: reload, routerFactory: (routes: Parameters<typeof createMemoryRouter>[0]) => createMemoryRouter(routes, { initialEntries: [path] }) };
    const mounted = render(<StrictMode><SessionGate {...props} /></StrictMode>);
    await screen.findByText("old-subject");
    expect((await screen.findAllByText("private-old-tool")).length).toBeGreaterThan(0);
    await screen.findAllByText("private-old-project");
    await screen.findByText("private-old-role");
    fireEvent.click(screen.getByRole("button", { name: "Approve once" }));
    await screen.findByRole("dialog", { name: "Confirm it's you." });
    await vi.waitFor(() => { expect(open).toHaveBeenCalledTimes(1); });
    fireEvent.click(screen.getByRole("button", { name: "Stop…" }));
    expect(await screen.findByRole("dialog", { name: "Stop all agents" })).toBeDefined();
    const before = location.pathname + location.search + location.hash;
    fort.state.current = session(B);
    await act(async () => { window.dispatchEvent(new Event("focus")); await Promise.resolve(); });
    await screen.findByText("Your session changed; reload.");
    for (const text of ["old-subject", "private-old-role", "private-old-tool", "private-old-project"]) expect(screen.queryByText(text)).toBeNull();
    expect(screen.queryByRole("dialog")).toBeNull();
    expect(open).toHaveBeenCalledTimes(1);
    expect(screen.queryByRole("navigation", { name: "Console" })).toBeNull();
    expect(location.pathname + location.search + location.hash).toBe(before);
    const reads = fort.state.reads;
    await act(async () => { window.dispatchEvent(new Event("focus")); await Promise.resolve(); });
    expect(fort.state.reads).toBe(reads);
    fireEvent.click(screen.getByRole("button", { name: "Reload" }));
    expect(reload).toHaveBeenCalledTimes(1);
    expect(reload).toHaveBeenCalledWith();
    expect(location.pathname + location.search + location.hash).toBe(before);
    mounted.unmount();
    // A fresh document can browse the retained URL; no old action or dialog is restored.
    fort.state.current = { ...session(B), principalDisplay: "New document" };
    fort.state.denyTarget = true;
    render(<SessionGate {...props} />);
    expect(await screen.findByText("New document")).toBeDefined();
    await screen.findAllByText(/You don.t have permission/);
    expect(screen.queryByText("private-old-tool")).toBeNull();
    expect(screen.queryByRole("dialog")).toBeNull();
    window.history.replaceState(null, "", "/");
  });
  it("both independent tabs discover equal-name replacement without using the name as identity", async () => {
    const { SessionController } = await import("../src/shell/sessionController.js");
    const fort = server();
    const one = new SessionController({ fetchFn: fort.fetchFn, now: Date.now, redirect: vi.fn() });
    const two = new SessionController({ fetchFn: fort.fetchFn, now: Date.now, redirect: vi.fn() });
    await Promise.all([one.start(), two.start()]);
    expect(one.getSnapshot().session?.sessionGeneration).toBe(A);
    fort.state.current = session(B);
    await Promise.all([one.recheck(), two.recheck()]);
    expect(one.getSnapshot().session).toBeNull();
    expect(two.getSnapshot().session).toBeNull();
    one.dispose(); two.dispose();
  });
});
