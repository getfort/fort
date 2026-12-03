import { create } from "@bufbuild/protobuf";
import { Code, ConnectError } from "@connectrpc/connect";
import { act, fireEvent, render, screen, within } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";

import { GetToolLogsResponseSchema } from "../../src/gen/fort/v1/tool_service_pb.js";
import { Detail } from "../../src/pages/tools/Detail.js";
import { Logs } from "../../src/pages/tools/Logs.js";
import ToolsPage from "../../src/pages/tools/index.js";
import { fakeFortd, renderAt, toolServer, whoAmI } from "../projects/support.js";
import { line, provided, scriptedLogs } from "./logFixture.js";

function mode(value: "live" | "startup") {
  fireEvent.change(screen.getByRole("combobox", { name: "Log source" }), { target: { value } });
}
const flush = async (action: () => void) => { await act(async () => { action(); await Promise.resolve(); }); };

describe("startup_logs_old_lifetimes_cannot_publish", () => {
  it.each(["row", "error", "end"] as const)("fences an old startup %s across a server change", async (event) => {
    const f = scriptedLogs();
    const view = render(provided(f.transport, <Logs serverId="old" name="old" />));
    await vi.waitFor(() => { expect(f.connections).toHaveLength(1); });
    const live = f.connections[0];
    if (live === undefined) throw new Error("no live request");
    await flush(() => { live.send(line("old live")); });
    await screen.findByText("old live");
    mode("startup");
    expect(screen.queryByText("old live")).toBeNull();
    await vi.waitFor(() => { expect(f.connections).toHaveLength(2); });
    const old = f.connections[1];
    if (old === undefined) throw new Error("no old request");
    await flush(() => { old.send(line("pending old startup", true)); });
    expect(screen.queryByText("pending old startup")).toBeNull();
    view.rerender(provided(f.transport, <Logs serverId="new" name="new" />));
    expect(screen.queryByText("old live")).toBeNull();
    await vi.waitFor(() => { expect(f.connections).toHaveLength(3); });
    expect(old.signal.aborted).toBe(true);
    const fresh = f.connections[2];
    if (fresh === undefined) throw new Error("no fresh request");
    expect(fresh.request.toolServerId).toBe("new");
    await flush(() => { fresh.send(line("fresh startup", true)); fresh.end(); });
    await screen.findByText("fresh startup");
    await flush(() => {
      if (event === "row") old.send(line("late old", true));
      if (event === "error") old.fail(new ConnectError("late failure", Code.Unavailable));
      old.end(); live.end();
    });
    expect(screen.getByText("fresh startup")).toBeTruthy();
    expect(screen.getByText("Captured output complete")).toBeTruthy();
    expect(screen.queryByText(/late old|late failure|pending old/)).toBeNull();
  });

  it("resets immediately on client replacement and ignores the old client's failure", async () => {
    const a = scriptedLogs(); const b = scriptedLogs();
    const view = render(provided(a.transport, <Logs serverId="same" name="same" />));
    await vi.waitFor(() => { expect(a.connections).toHaveLength(1); });
    const old = a.connections[0];
    if (old === undefined) throw new Error("no old client");
    await flush(() => { old.send(line("old client's private tail")); });
    await screen.findByText("old client's private tail");
    view.rerender(provided(b.transport, <Logs serverId="same" name="same" />));
    expect(screen.queryByText("old client's private tail")).toBeNull();
    await vi.waitFor(() => { expect(b.connections).toHaveLength(1); });
    expect(old.signal.aborted).toBe(true);
    await flush(() => { old.fail(new ConnectError("late error", Code.Unavailable)); });
    const fresh = b.connections[0];
    if (fresh === undefined) throw new Error("no fresh client");
    await flush(() => { fresh.send(line("new client's tail")); fresh.end(); });
    await screen.findByText("new client's tail");
    expect(screen.queryByText("Fort is unavailable. Try again.")).toBeNull();
  });

  it("separates modes even when the old generator ignores cancellation", async () => {
    const f = scriptedLogs(); render(provided(f.transport, <Logs serverId="ops" name="ops" />));
    await vi.waitFor(() => { expect(f.connections).toHaveLength(1); });
    mode("startup");
    await vi.waitFor(() => { expect(f.connections).toHaveLength(2); });
    const startup = f.connections[1];
    if (startup === undefined) throw new Error("no startup");
    await flush(() => { startup.send(line("old confirmed startup", true)); });
    mode("live");
    await vi.waitFor(() => { expect(f.connections).toHaveLength(3); });
    const live = f.connections[2];
    if (live === undefined) throw new Error("no new live");
    await flush(() => { live.send(line("new live tail")); startup.end(); f.connections[0]?.end(); });
    await screen.findByText("new live tail");
    expect(screen.queryByText("old confirmed startup")).toBeNull();
    expect(startup.signal.aborted).toBe(true);
    await flush(() => { live.end(); });
  });
});

it("startup_logs_close_cancel_and_retry_own_their_attempt", async () => {
  const f = scriptedLogs(); const view = render(provided(f.transport, <Logs serverId="ops" name="ops" />));
  await vi.waitFor(() => { expect(f.connections).toHaveLength(1); });
  mode("startup");
  await vi.waitFor(() => { expect(f.connections).toHaveLength(2); });
  const old = f.connections[1];
  if (old === undefined) throw new Error("no startup");
  fireEvent.click(screen.getByRole("button", { name: "Cancel" }));
  expect(old.signal.aborted).toBe(true);
  fireEvent.click(screen.getByRole("button", { name: "Read again" }));
  await vi.waitFor(() => { expect(f.connections).toHaveLength(3); });
  const fresh = f.connections[2];
  if (fresh === undefined) throw new Error("no retry");
  await flush(() => { old.end(); fresh.send(line("retry capture", true)); fresh.end(); f.connections[0]?.end(); });
  await screen.findByText("retry capture");
  expect(fresh.signal.aborted).toBe(false);
  fireEvent.click(screen.getByRole("button", { name: "Read again" }));
  await vi.waitFor(() => { expect(f.connections).toHaveLength(4); });
  const pending = f.connections[3];
  if (pending === undefined) throw new Error("no pending retry");
  view.unmount(); expect(pending.signal.aborted).toBe(true);
  await flush(() => { pending.end(); });
});

it("con_009_startup_logs_need_tools_manage", async () => {
  // contract: CON-009
  const forbidden = fakeFortd({ me: whoAmI("project:elsewhere") });
  const page = renderAt("/tools", "/tools?server=ts_ops", ToolsPage, forbidden.transport);
  const detail = await screen.findByRole("region", { name: /Tool server .*ops/ });
  expect(within(detail).queryByRole("button", { name: "Show logs" })).toBeNull();
  expect(forbidden.calls).not.toContain("GetToolLogs"); page.unmount();
  const f = scriptedLogs();
  const props = { server: toolServer("ops"), project: "ops", now: 0, onChanged: () => undefined };
  const view = render(provided(f.transport, <Detail {...props} canManage />));
  fireEvent.click(screen.getByRole("button", { name: "Show logs" }));
  await vi.waitFor(() => { expect(f.connections).toHaveLength(1); });
  expect(screen.getByRole("combobox", { name: "Log source" })).toBeTruthy();
  const connection = f.connections[0];
  if (connection === undefined) throw new Error("no authorized request");
  await flush(() => { connection.send(line("authorized tail")); });
  await screen.findByText("authorized tail");
  view.rerender(provided(f.transport, <Detail {...props} canManage={false} />));
  expect(screen.queryByRole("log")).toBeNull();
  expect(connection.signal.aborted).toBe(true);
  await flush(() => { connection.end(); });
});

it("ordinary_logs_keep_follow_pause_resume_and_scroll", async () => {
  const f = scriptedLogs(); render(provided(f.transport, <Logs serverId="ops" name="ops" />));
  await vi.waitFor(() => { expect(f.connections).toHaveLength(1); });
  const old = f.connections[0];
  if (old === undefined) throw new Error("no initial live request");
  await flush(() => { old.send(line("kept while paused")); });
  await screen.findByText("kept while paused");
  fireEvent.click(screen.getByRole("button", { name: "Stop" }));
  expect(old.signal.aborted).toBe(true);
  expect(screen.getByText("kept while paused")).toBeTruthy();
  fireEvent.click(screen.getByRole("button", { name: "Resume" }));
  await vi.waitFor(() => { expect(f.connections).toHaveLength(2); });
  const fresh = f.connections[1];
  if (fresh === undefined) throw new Error("no resumed request");
  expect(fresh.request.follow).toBe(true); expect(fresh.request.failedStartup).toBe(false);
  await flush(() => { fresh.send(line("fresh tail")); old.send(line("late old live")); old.end(); fresh.end(); });
  await screen.findByText("fresh tail");
  expect(screen.queryByText("late old live")).toBeNull();
});

// Connect's promise client omits iterator.return: refusing local data must abort explicitly.
it.each(["false", "mixed", "unset"] as const)("startup_logs_refusal_aborts_an_open_%s_producer", async (shape) => {
  const f = scriptedLogs(); render(provided(f.transport, <Logs serverId="ops" name="ops" />));
  await vi.waitFor(() => { expect(f.connections).toHaveLength(1); });
  mode("startup");
  await vi.waitFor(() => { expect(f.connections).toHaveLength(2); });
  const connection = f.connections[1];
  if (connection === undefined) throw new Error("no startup producer");
  await flush(() => {
    if (shape === "mixed") connection.send(line("pending selected output", true));
    connection.send(shape === "unset" ? create(GetToolLogsResponseSchema, { failedStartup: true }) : line("unconfirmed output", false));
  });
  await screen.findByText(/Startup output unavailable/);
  // The producer has not ended: only consumer cancellation can set this signal.
  expect(connection.signal.aborted).toBe(true);
  expect(screen.queryByText("pending selected output")).toBeNull();
  await flush(() => { for (const c of f.connections) c.end(); });
});
