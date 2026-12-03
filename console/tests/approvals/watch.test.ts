// The live queue's reducer (design/17 §3.4 step 6; design/06 API-008: snapshot, snapshot_end,
// changes, heartbeats).
import { create } from "@bufbuild/protobuf";
import { timestampFromMs } from "@bufbuild/protobuf/wkt";
import { describe, expect, it } from "vitest";

import { toFortError } from "../../src/api/errors.js";
import { ApprovalState, WatchApprovalsResponseSchema } from "../../src/gen/fort/v1/approval_service_pb.js";
import { applyWatchEvent, beginStream, EMPTY_WATCH, splitQueue } from "../../src/pages/approvals/watch.js";
import { approval, watchBeat, watchEnd, watchRow } from "./support.js";

const upsert = (a: ReturnType<typeof approval>, token = "b.1") =>
  create(WatchApprovalsResponseSchema, { resumeToken: token, event: { case: "upsert", value: a } });

describe("watch", () => {
  it("only recovers a heartbeat with resume eligibility, retaining the cache and nonempty token", () => {
    let state = applyWatchEvent(beginStream(EMPTY_WATCH), watchRow(approval({ id: "kept" })));
    state = applyWatchEvent(state, watchEnd());
    const error = toFortError(new Error("raw details must not be shown"));
    state = beginStream({ ...state, error });
    state = applyWatchEvent(state, watchRow(approval({ id: "changed" }), "boot.2~scope"));
    const unfinished = applyWatchEvent(state, watchBeat());
    expect(unfinished.fresh).toBe(false);
    expect(unfinished.error).toBe(error);
    const recovered = applyWatchEvent(unfinished, watchBeat(), true);
    expect(recovered.fresh).toBe(true);
    expect(recovered.error).toBeUndefined();
    expect(recovered.snapshot).toBeNull();
    expect([...recovered.approvals.keys()]).toEqual(["kept", "changed"]);
    expect(recovered.resumeToken).toBe("boot.2~scope");
    expect(applyWatchEvent(beginStream(recovered), watchEnd()).approvals.size).toBe(0);
  });

  it("applies a snapshot, then changes, and keeps the newest token", () => {
    let s = applyWatchEvent(EMPTY_WATCH, upsert(approval({ id: "a" })));
    s = applyWatchEvent(s, create(WatchApprovalsResponseSchema, { resumeToken: "b.2", event: { case: "snapshotEnd", value: {} } }));
    expect(s.synced).toBe(true);
    s = applyWatchEvent(s, create(WatchApprovalsResponseSchema, { event: { case: "heartbeat", value: {} } }));
    expect(s.resumeToken).toBe("b.2");
    s = applyWatchEvent(s, upsert(approval({ id: "a", state: ApprovalState.DENIED }), "b.3"));
    expect(s.approvals.get("a")?.state).toBe(ApprovalState.DENIED);
    expect(s.resumeToken).toBe("b.3");
  });

  it("a fresh snapshot replaces the cached rows, an empty one clears them", () => {
    const end = create(WatchApprovalsResponseSchema, { resumeToken: "c.1", event: { case: "snapshotEnd", value: {} } });
    let s = applyWatchEvent(applyWatchEvent(beginStream(EMPTY_WATCH), upsert(approval({ id: "a" }))), upsert(approval({ id: "b" })));
    s = applyWatchEvent(s, end);
    expect([...s.approvals.keys()]).toEqual(["a", "b"]);
    // Reconnected with a token fortd no longer honours: the new snapshot has only "b".
    s = applyWatchEvent(applyWatchEvent(beginStream(s), upsert(approval({ id: "b" }))), end);
    expect([...s.approvals.keys()]).toEqual(["b"]);
    s = applyWatchEvent(beginStream(s), end);
    expect(s.approvals.size).toBe(0);
  });

  it("changes after snapshot_end merge into the cache", () => {
    let s = applyWatchEvent(applyWatchEvent(beginStream(EMPTY_WATCH), upsert(approval({ id: "a" }))), create(WatchApprovalsResponseSchema, { event: { case: "snapshotEnd", value: {} } }));
    s = applyWatchEvent(s, upsert(approval({ id: "c" })));
    expect([...s.approvals.keys()]).toEqual(["a", "c"]);
  });

  it("splits pending (newest request first) from decided (newest decision first)", () => {
    const t = Date.now();
    const map = new Map(
      [
        approval({ id: "old", requestedTime: timestampFromMs(t - 10_000) }),
        approval({ id: "new", requestedTime: timestampFromMs(t) }),
        approval({ id: "d1", state: ApprovalState.APPROVED, decidedTime: timestampFromMs(t - 5_000) }),
        approval({ id: "d2", state: ApprovalState.EXPIRED, expiresTime: timestampFromMs(t - 1_000) }),
      ].map((a) => [a.id, a]),
    );
    const { pending, decided } = splitQueue(map);
    expect(pending.map((a) => a.id)).toEqual(["new", "old"]);
    expect(decided.map((a) => a.id)).toEqual(["d2", "d1"]);
  });
});
