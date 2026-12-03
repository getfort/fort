import { Code, ConnectError } from "@connectrpc/connect";
import { act, cleanup, fireEvent, screen, within } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { ApprovalState } from "../../src/gen/fort/v1/approval_service_pb.js";
import { approval, renderPage, scriptedFortd, watchBeat, watchEnd, watchRow } from "./support.js";

type Connection = Awaited<ReturnType<ReturnType<typeof scriptedFortd>["opened"]>>;
const send = (connection: Connection, event: Parameters<Connection["send"]>[0]) => act(async () => { await connection.send(event); });
const drop = (connection: Connection, code = Code.Unavailable) => act(async () => { await connection.fail(new ConnectError("raw private failure", code)); });
const retry = () => act(async () => { await vi.advanceTimersByTimeAsync(1_000); });
const selectTab = (name: "Pending" | "Decided") => {
  fireEvent.click(screen.getByRole("tab", { name: new RegExp(name) }));
  return screen.getByRole("tabpanel", { name });
};
const noEmptyClaim = () => {
  expect(screen.queryByText("Nothing is waiting for a decision.")).toBeNull();
  expect(screen.queryByText("No decisions yet since this page opened.")).toBeNull();
};

beforeEach(() => { vi.useFakeTimers(); vi.setSystemTime(Date.UTC(2026, 10, 12)); });
afterEach(() => { cleanup(); vi.useRealTimers(); });

describe("approval queue failures", () => {
  it.each([
    [Code.PermissionDenied, "You don't have permission to do this."],
    [Code.Unavailable, "Fort is unavailable. Try again."],
    [Code.Unimplemented, "This isn't available yet."],
  ] as const)("shows initial loading, then a safe diagnostic for %s in both tabs", async (code, text) => {
    const fortd = scriptedFortd();
    renderPage("/approvals", fortd.transport);
    const connection = await fortd.opened(0);
    for (const tab of ["Pending", "Decided"] as const) {
      expect(within(selectTab(tab)).getByText("Loading…")).toBeTruthy();
      noEmptyClaim();
    }
    await drop(connection, code);
    for (const tab of ["Pending", "Decided"] as const) {
      expect(within(selectTab(tab)).getByText("Approvals could not be loaded.")).toBeTruthy();
      expect(screen.getByRole("alert").textContent).toContain(text);
      noEmptyClaim();
    }
    await retry();
    const partial = await fortd.opened(1);
    await send(partial, watchBeat());
    expect(screen.getByRole("alert").textContent).toContain(text);
    noEmptyClaim();
  });

  it("distinguishes verified empty, stale empty, and zero-delta resume recovery in both tabs", async () => {
    const fortd = scriptedFortd();
    renderPage("/approvals", fortd.transport);
    const first = await fortd.opened(0);
    await send(first, watchEnd());
    expect(within(selectTab("Pending")).getByText("Nothing is waiting for a decision.")).toBeTruthy();
    expect(within(selectTab("Decided")).getByText("No decisions yet since this page opened.")).toBeTruthy();
    await drop(first);
    for (const tab of ["Pending", "Decided"] as const) {
      expect(within(selectTab(tab)).getByText("Current approval data is unavailable.")).toBeTruthy();
      noEmptyClaim();
    }
    await retry();
    const resumed = await fortd.opened(1);
    expect(resumed.token).toBe("boot.1~scope");
    noEmptyClaim();
    await send(resumed, watchBeat());
    expect(screen.queryByRole("alert")).toBeNull();
    expect(within(selectTab("Pending")).getByText("Nothing is waiting for a decision.")).toBeTruthy();
    expect(within(selectTab("Decided")).getByText("No decisions yet since this page opened.")).toBeTruthy();
  });

  it("retains rows, selected detail and tab through replay, then clears stale only at heartbeat", async () => {
    const pending = approval({ id: "pending", tool: "pending_tool" });
    const decided = approval({ id: "decided", tool: "decided_tool", state: ApprovalState.DENIED });
    const fortd = scriptedFortd([pending, decided]);
    renderPage("/approvals/decided", fortd.transport);
    const first = await fortd.opened(0);
    await send(first, watchRow(pending));
    await send(first, watchRow(decided));
    await send(first, watchEnd());
    selectTab("Decided");
    const detail = screen.getByRole("region", { name: "Approval decided" });
    const selected = within(screen.getByRole("list", { name: "Decided approvals" })).getByRole("button");
    expect(selected.getAttribute("aria-current")).toBe("true");
    await drop(first);
    expect(screen.getByRole("region", { name: "Approval decided" })).toBe(detail);
    expect(screen.getByRole("tab", { name: "Decided" }).getAttribute("aria-selected")).toBe("true");
    expect(screen.getByText(/Previously received approval data may be out of date/)).toBeTruthy();
    await retry();
    const resumed = await fortd.opened(1);
    await send(resumed, watchRow({ ...pending, tool: "updated_pending_tool" }, "boot.2~scope"));
    expect(screen.getByRole("alert")).toBeTruthy();
    expect(screen.getByRole("region", { name: "Approval decided" })).toBe(detail);
    await send(resumed, watchBeat());
    expect(screen.queryByRole("alert")).toBeNull();
    expect(screen.queryByText(/Previously received approval data may be out of date/)).toBeNull();
    expect(screen.getByRole("region", { name: "Approval decided" })).toBe(detail);
    expect(screen.getByRole("tab", { name: "Decided" }).getAttribute("aria-selected")).toBe("true");
    expect(screen.getByRole("list", { name: "Decided approvals" })).toBeTruthy();
    expect(within(selectTab("Pending")).getByText("updated_pending_tool")).toBeTruthy();
  });

  it("keeps fallback/partial heartbeats stale and replaces the cache only at snapshot-end", async () => {
    const a = approval({ id: "omitted", tool: "omitted_tool" });
    const fortd = scriptedFortd([a]);
    renderPage("/approvals", fortd.transport);
    const first = await fortd.opened(0);
    await send(first, watchRow(a));
    await send(first, watchEnd());
    await drop(first);
    await retry();
    const fallback = await fortd.opened(1);
    await send(fallback, watchRow(approval({ id: "new", tool: "new_tool" })));
    await send(fallback, watchBeat());
    expect(screen.getByRole("alert")).toBeTruthy();
    expect(within(screen.getByRole("list", { name: "Pending approvals" })).getByText("omitted_tool")).toBeTruthy();
    await send(fallback, watchEnd("newboot.1~scope"));
    expect(screen.queryByRole("alert")).toBeNull();
    expect(within(screen.getByRole("list", { name: "Pending approvals" })).queryByText("omitted_tool")).toBeNull();
    expect(within(screen.getByRole("list", { name: "Pending approvals" })).getByText("new_tool")).toBeTruthy();
  });
});
