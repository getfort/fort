import { create, type MessageInitShape } from "@bufbuild/protobuf";
import { timestampFromMs } from "@bufbuild/protobuf/wkt";
import { Code, ConnectError, type Transport } from "@connectrpc/connect";
import { act, render, screen, within } from "@testing-library/react";
import { describe, expect, it } from "vitest";

import { ClientsProvider } from "../src/api/clients.js";
import { ErrorCode, ErrorDetailSchema } from "../src/gen/fort/v1/common_pb.js";
import type { GetActiveBundleResponseSchema } from "../src/gen/fort/v1/policy_service_pb.js";
import { StatusStrip } from "../src/pages/overview/StatusStrip.js";
import { fakeFort } from "./support/stop_fixtures.js";
import { lifetime, session as fixtureSession } from "./support/session_fortd.js";

type Reply = MessageInitShape<typeof GetActiveBundleResponseSchema>;
const NOW = Date.UTC(2026, 10, 12, 12);
const HASH_A = "ab".repeat(32);
const HASH_B = "cd".repeat(32);
const UNAVAILABLE = "Active bundle status unavailable";
const INTERNAL = "Something went wrong in Fort.";
const SESSION = { ...fixtureSession(), principalDisplay: "Same Person", expiresAtMs: NOW + 60_000, idleExpiresAtMs: NOW + 30_000, csrfToken: "test", environmentName: "test" };

function deferred<T>() {
  let resolve!: (value: T) => void;
  let reject!: (error: unknown) => void;
  const promise = new Promise<T>((yes, no) => { resolve = yes; reject = no; });
  return { promise, resolve, reject };
}

function read() {
  return { reply: deferred<Reply>(), started: deferred<AbortSignal>() };
}

function scripted(...reads: ReturnType<typeof read>[]) {
  const requests: boolean[] = [];
  const transport = fakeFort({ policyService: { getActiveBundle: (req, ctx) => {
    const next = reads[requests.length];
    requests.push(req.includeSource);
    if (!next) throw new Error("Unexpected bundle request");
    next.started.resolve(ctx.signal);
    return next.reply.promise;
  } } });
  return { transport, requests };
}

function mount(transport: Transport) {
  const life = lifetime(SESSION);
  const tree = (next: Transport, refresh: string, session = SESSION) => (
    <ClientsProvider transport={next} session={session} lifetime={life}><StatusStrip now={NOW} refresh={refresh} /></ClientsProvider>
  );
  const view = render(tree(transport, "0"));
  return { ...view, change: (next: Transport, refresh: string, session = SESSION) => { view.rerender(tree(next, refresh, session)); } };
}

function typedError(code: Code, application: ErrorCode, message = "Safe server detail.") {
  return new ConnectError("RAW_TRANSPORT_SECRET stack trace", code, undefined, [
    { desc: ErrorDetailSchema, value: create(ErrorDetailSchema, { code: application, message, reason: "BUNDLE_SOURCE_MARKER" }) },
  ]);
}

async function answer(pending: ReturnType<typeof read>, reply: Reply) {
  await act(async () => { pending.reply.resolve(reply); await pending.reply.promise; });
}

async function fail(pending: ReturnType<typeof read>, error: unknown) {
  await act(async () => { pending.reply.reject(error); await pending.reply.promise.catch(() => undefined); });
}

function warning(title = UNAVAILABLE) {
  const cell = screen.getByText(title).closest<HTMLElement>(".fort-strip__cell")!;
  expect(cell.querySelector(".fort-strip__icon--warn")).not.toBeNull();
  expect(screen.queryByText(HASH_A)).toBeNull();
  expect(screen.queryByText(HASH_B)).toBeNull();
  return within(cell);
}

describe("overview bundle", () => {
  it.each([
    new ConnectError("not found", Code.NotFound),
    typedError(Code.NotFound, ErrorCode.NOT_FOUND),
  ])("bundle_not_found_is_absent: %#", async (error) => {
    const pending = read();
    mount(scripted(pending).transport);
    await pending.started.promise;
    await fail(pending, error);
    warning("No active bundle");
    expect(screen.queryByText(UNAVAILABLE)).toBeNull();
  });

  it.each([
    ["forbidden", new ConnectError("raw", Code.PermissionDenied), "You don't have permission to do this."],
    ["unavailable", new ConnectError("raw", Code.Unavailable), "Fort is unavailable. Try again."],
    ["internal", new ConnectError("raw", Code.Internal), INTERNAL],
    ["unsupported", new ConnectError("raw", Code.Unimplemented), "This isn't available yet."],
    ["malformed protocol", new ConnectError("raw", Code.DataLoss), INTERNAL],
    ["ordinary error", new Error("raw"), INTERNAL],
    ["NotFound/INTERNAL", typedError(Code.NotFound, ErrorCode.INTERNAL), "Safe server detail."],
    ["PermissionDenied/NOT_FOUND", typedError(Code.PermissionDenied, ErrorCode.NOT_FOUND), "Safe server detail."],
  ] as const)("bundle_read_failure_is_unavailable: %s", async (_name, error, message) => {
    const pending = read();
    mount(scripted(pending).transport);
    await pending.started.promise;
    await fail(pending, error);
    expect(warning().getByText(message)).toBeDefined();
    expect(screen.queryByText("No active bundle")).toBeNull();
  });

  it.each(["", " \t "])("bundle_malformed_success_is_unavailable: %j", async (bundleHash) => {
    const pending = read();
    mount(scripted(pending).transport);
    await pending.started.promise;
    await answer(pending, bundleHash === "" ? {} : { bundleHash });
    expect(warning().getByText(INTERNAL)).toBeDefined();
    expect(screen.queryByText("No active bundle")).toBeNull();
  });

  it("bundle_refresh_recovers", async () => {
    const first = read(), retry = read();
    const server = scripted(first, retry);
    const view = mount(server.transport);
    const loading = warning("Active bundle…");
    expect(loading.queryByText("No active bundle")).toBeNull();
    await first.started.promise;
    await fail(first, new ConnectError("raw", Code.Unavailable));
    warning();
    view.change(server.transport, "1");
    await retry.started.promise;
    warning();
    await answer(retry, { bundleHash: HASH_B, appliedBy: { display: "Ari" }, appliedTime: timestampFromMs(NOW - 60_000), engineId: "cedar@4.14.0" });
    expect(screen.getByText(HASH_B)).toBeDefined();
    expect(screen.getByText("Applied by Ari · 1 min ago · cedar@4.14.0")).toBeDefined();
    expect(screen.queryByText(UNAVAILABLE)).toBeNull();
    expect(server.requests).toEqual([false, false]);
  });

  it("bundle_refresh_preserves_valid_content", async () => {
    const first = read(), refresh = read(), recovery = read();
    const server = scripted(first, refresh, recovery);
    const view = mount(server.transport);
    await first.started.promise;
    await answer(first, { bundleHash: HASH_A, appliedBy: { display: "Ari" } });
    view.change(server.transport, "1");
    await refresh.started.promise;
    expect(screen.getByText(HASH_A)).toBeDefined();
    expect(screen.getByText("Applied by Ari")).toBeDefined();
    await fail(refresh, new ConnectError("raw", Code.Unavailable));
    warning();
    view.change(server.transport, "2");
    await recovery.started.promise;
    await answer(recovery, { bundleHash: HASH_B });
    expect(screen.getByText(HASH_B)).toBeDefined();
    expect(screen.queryByText(HASH_A)).toBeNull();
    expect(screen.queryByText(UNAVAILABLE)).toBeNull();
  });

  it.each(["resolve", "reject"])("bundle_superseded_request_cannot_overwrite: %s", async (outcome) => {
    const first = read(), replacement = read(), last = read();
    const server = scripted(first, replacement, last);
    const view = mount(server.transport);
    const oldSignal = await first.started.promise;
    view.change(server.transport, "1");
    await replacement.started.promise;
    expect(oldSignal.aborted).toBe(true);
    await answer(replacement, { bundleHash: HASH_B });
    if (outcome === "resolve") await answer(first, { bundleHash: HASH_A });
    else await fail(first, new ConnectError("late failure", Code.Unavailable));
    expect(screen.getByText(HASH_B)).toBeDefined();
    expect(screen.queryByText(HASH_A)).toBeNull();
    expect(screen.queryByText(UNAVAILABLE)).toBeNull();
    view.change(server.transport, "2");
    const lastSignal = await last.started.promise;
    view.unmount();
    expect(lastSignal.aborted).toBe(true);
    await fail(last, new ConnectError("after unmount", Code.Unavailable));
    expect(server.requests).toEqual([false, false, false]);
    expect(screen.queryByRole("region", { name: "Status" })).toBeNull();
  });

  it.each(["bundle", "error"])("bundle_client_replacement_discards_previous_result: %s", async (previous) => {
    const first = read(), oldRefresh = read(), next = read();
    const oldServer = scripted(first, oldRefresh), newServer = scripted(next);
    const view = mount(oldServer.transport);
    await first.started.promise;
    if (previous === "bundle") await answer(first, { bundleHash: HASH_A });
    else await fail(first, typedError(Code.Unavailable, ErrorCode.RUNTIME_UNAVAILABLE, "Old reader refused."));
    view.change(oldServer.transport, "1");
    const oldSignal = await oldRefresh.started.promise;
    await act(async () => { view.change(newServer.transport, "1"); await Promise.resolve(); });
    warning("Active bundle…");
    expect(screen.queryByText("Old reader refused.")).toBeNull();
    expect(newServer.requests).toEqual([false]);
    await next.started.promise;
    expect(oldSignal.aborted).toBe(true);
    await fail(next, new ConnectError("raw", Code.PermissionDenied));
    await answer(oldRefresh, { bundleHash: HASH_A });
    expect(warning().getByText("You don't have permission to do this.")).toBeDefined();
    await act(async () => {
      view.change(newServer.transport, "1", { ...SESSION, expiresAtMs: NOW + 120_000, csrfToken: "refreshed" });
      await Promise.resolve();
    });
    expect(newServer.requests).toEqual([false]);
    warning();
  });

  // Client consumption, not proof of server sanitization.
  // contract: API-005
  it.each([
    [typedError(Code.PermissionDenied, ErrorCode.PERMISSION_DENIED, "Policy read requires permission."), "Policy read requires permission."],
    [new ConnectError("RAW_TRANSPORT_SECRET stack trace BUNDLE_SOURCE_MARKER", Code.Internal), INTERNAL],
    [new Error("RAW_TRANSPORT_SECRET stack trace BUNDLE_SOURCE_MARKER"), INTERNAL],
  ] as const)("api_005_bundle_diagnostic_is_safe: %#", async (error, message) => {
    const pending = read();
    mount(scripted(pending).transport);
    await pending.started.promise;
    await fail(pending, error);
    expect(warning().getByText(message)).toBeDefined();
    expect(document.body.textContent).not.toMatch(/RAW_TRANSPORT_SECRET|stack trace|BUNDLE_SOURCE_MARKER/);
    expect(screen.queryByText("No active bundle")).toBeNull();
  });

  // contract: CON-010
  it("con_010_bundle_diagnostic_is_text", async () => {
    const message = '<b>Policy read</b> <img src=x> https://example.invalid/diagnostic';
    const pending = read();
    mount(scripted(pending).transport);
    await pending.started.promise;
    await fail(pending, typedError(Code.PermissionDenied, ErrorCode.PERMISSION_DENIED, message));
    const diagnostic = warning().getByText(message);
    expect(diagnostic.textContent).toBe(message);
    expect(diagnostic.querySelector("b, img, a")).toBeNull();
  });
});
