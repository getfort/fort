// API-008 consumer regressions: replay/catch-up recovery, not a concurrent-revision fence.
import { Code, ConnectError } from "@connectrpc/connect";
import { act, cleanup, renderHook } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { useApprovalWatch } from "../../src/pages/approvals/watch.js";
import { approval, scriptedFortd, watchBeat, watchEnd, watchRow } from "./support.js";

const T0 = Date.UTC(2026, 10, 12);
const failed = () => new ConnectError("private transport details", Code.Unavailable);
const tick = (ms = 1_000) => act(async () => { await vi.advanceTimersByTimeAsync(ms); });
type Connection = Awaited<ReturnType<ReturnType<typeof scriptedFortd>["opened"]>>;
const send = (connection: Connection, event: Parameters<Connection["send"]>[0]) =>
  act(async () => { await connection.send(event); });
const fail = (connection: Connection) => act(async () => { await connection.fail(failed()); });

beforeEach(() => { vi.useFakeTimers(); vi.setSystemTime(T0); });
afterEach(() => { cleanup(); vi.useRealTimers(); });

describe("approval watch lifetime", () => {
  it("recovers a valid replay only at heartbeat, preserving unchanged rows and tokens", async () => {
    const fortd = scriptedFortd();
    const { result } = renderHook(() => useApprovalWatch(fortd.client));
    const first = await fortd.opened(0);
    await send(first, watchRow(approval({ id: "unchanged" })));
    await send(first, watchRow(approval({ id: "changed", tool: "before" })));
    await send(first, watchEnd("boot.2~scope"));
    await fail(first);
    expect(result.current.fresh).toBe(false);
    expect(result.current.error?.grpcCode).toBe(Code.Unavailable);
    await tick();
    const resumed = await fortd.opened(1);
    expect(resumed.token).toBe("boot.2~scope");
    expect(result.current.error).toBeDefined(); // opening is not recovery
    await send(resumed, watchRow(approval({ id: "changed", tool: "after" }), "boot.3~scope"));
    expect(result.current.fresh).toBe(false);
    expect(result.current.error).toBeDefined();
    await send(resumed, watchBeat());
    expect(result.current.fresh).toBe(true);
    expect(result.current.error).toBeUndefined();
    expect(result.current.snapshot).toBeNull();
    expect([...result.current.approvals.keys()]).toEqual(["unchanged", "changed"]);
    expect(result.current.approvals.get("changed")?.tool).toBe("after");
    expect(result.current.resumeToken).toBe("boot.3~scope");
  });

  it.each([false, true])("recovers a zero-delta resume without emptying its cached baseline (rows=%s)", async (populated) => {
    const fortd = scriptedFortd();
    const { result } = renderHook(() => useApprovalWatch(fortd.client));
    const first = await fortd.opened(0);
    if (populated) await send(first, watchRow(approval()));
    await send(first, watchEnd());
    await fail(first);
    await tick();
    await send(await fortd.opened(1), watchBeat());
    expect(result.current.fresh).toBe(true);
    expect(result.current.error).toBeUndefined();
    expect(result.current.approvals.size).toBe(populated ? 1 : 0);
    expect(result.current.resumeToken).toBe("boot.1~scope");
  });

  it.each(["", "partial.token"])("never recovers an unfinished initial snapshot from heartbeat (token=%s)", async (token) => {
    const fortd = scriptedFortd();
    const { result } = renderHook(() => useApprovalWatch(fortd.client));
    const first = await fortd.opened(0);
    await send(first, watchBeat());
    expect(result.current.synced).toBe(false);
    expect(result.current.fresh).toBe(false);
    await send(first, watchRow(approval(), token));
    await fail(first);
    await tick();
    const second = await fortd.opened(1);
    expect(second.token).toBe(token);
    await send(second, watchBeat());
    expect(result.current.synced).toBe(false);
    expect(result.current.fresh).toBe(false);
    expect(result.current.error).toBeDefined();
    await send(second, watchEnd());
    expect(result.current.fresh).toBe(true);
  });

  it("requires snapshot-end after fallback rows and an interrupted catch-up", async () => {
    const fortd = scriptedFortd();
    const { result } = renderHook(() => useApprovalWatch(fortd.client));
    const first = await fortd.opened(0);
    await send(first, watchRow(approval({ id: "removed" })));
    await send(first, watchRow(approval({ id: "kept" })));
    await send(first, watchEnd());
    await fail(first);
    await tick();
    const fallback = await fortd.opened(1);
    await send(fallback, watchRow(approval({ id: "kept" }))); // empty token reveals a fallback
    await send(fallback, watchBeat()); // defensive: an unfinished fallback is not recoverable
    expect(result.current.fresh).toBe(false);
    expect(result.current.error).toBeDefined();
    await fail(fallback);
    await tick();
    const interrupted = await fortd.opened(2);
    await send(interrupted, watchRow(approval({ id: "kept" }), "boot.2~catching-up"));
    expect(result.current.error).toBeDefined();
    await fail(interrupted); // no forwarded heartbeat when catch-up fails
    await tick();
    const replacement = await fortd.opened(3);
    expect(replacement.token).toBe("boot.2~catching-up");
    await send(replacement, watchRow(approval({ id: "kept" })));
    await send(replacement, watchEnd("boot.3~scope"));
    expect([...result.current.approvals.keys()]).toEqual(["kept"]);
    expect(result.current.fresh).toBe(true);
    expect(result.current.error).toBeUndefined();
  });

  it("caps backoff, resets on heartbeat/upsert, resumes EOF and aborts its timer", async () => {
    const fortd = scriptedFortd();
    const { result, unmount } = renderHook(() => useApprovalWatch(fortd.client));
    for (const [index, delay] of [1_000, 2_000, 4_000, 8_000, 16_000, 30_000, 30_000].entries()) {
      const connection = await fortd.opened(index);
      await fail(connection);
      await tick(delay - 1);
      expect(fortd.connections).toHaveLength(index + 1);
      await tick(1);
      expect((await fortd.opened(index + 1)).at - connection.at).toBe(delay);
    }
    const reset = await fortd.opened(7);
    await send(reset, watchBeat());
    await fail(reset);
    await tick();
    const eof = await fortd.opened(8);
    await send(eof, watchRow(approval(), "new.token"));
    await act(async () => { await eof.end(); });
    expect(result.current.reconnecting).toBe(true);
    await tick();
    const last = await fortd.opened(9);
    expect(last.token).toBe("new.token");
    await fail(last);
    unmount();
    expect(last.signal.aborted).toBe(true);
    expect(vi.getTimerCount()).toBe(0);
    await tick(60_000);
    expect(fortd.connections).toHaveLength(10);
  });

  it.each(["row", "error", "heartbeat"])("ignores a late %s from the cancelled client generation", async (late) => {
    const old = scriptedFortd([], true);
    const next = scriptedFortd();
    const { result, rerender, unmount } = renderHook(({ client }) => useApprovalWatch(client), { initialProps: { client: old.client } });
    const oldStream = await old.opened(0);
    await send(oldStream, watchEnd());
    rerender({ client: next.client });
    const current = await next.opened(0);
    expect(oldStream.signal.aborted).toBe(true);
    await fail(current);
    const error = result.current.error;
    if (late === "error") await act(async () => { await oldStream.fail(failed()); });
    else await send(oldStream, late === "row" ? watchRow(approval({ id: "old" })) : watchBeat());
    expect(result.current.error).toBe(error);
    expect(result.current.fresh).toBe(false);
    expect(result.current.approvals.has("old")).toBe(false);
    unmount();
    await tick(60_000);
    expect(next.connections).toHaveLength(1);
  });
});
