//! The 24-hour window itself (docs/plans/FU-SPA-351/impl-plan.md): bucket math, the future
//! bound, and the rebuild after a clock step back, over the ledger fake.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::sync::Arc;
use std::sync::atomic::Ordering;

use fort_core::TimestampMs;
use fort_testkit::repos::FakeStore;

use super::system_window::{Tally, Window};
use super::system_window_fixture_tests::{
    AGENT_A, AGENT_B, Gated, HOUR, MIN, append, approval_decided, approval_expired, call, decided,
    notification, other,
};

/// A multiple of five minutes, so the bucket edges are exact.
const T: i64 = 1_700_000_100_000;
const DAY: i64 = 24 * HOUR;

fn at(ms: i64) -> TimestampMs {
    TimestampMs::from_millis(ms)
}

fn decided_count(w: &Window, now: i64) -> Option<u64> {
    w.sum(at(now)).map(|t| t.approvals_decided)
}

fn store() -> (Arc<FakeStore>, Arc<Gated>) {
    let store = Arc::new(FakeStore::new());
    (store.clone(), Arc::new(Gated::new(store)))
}

// `Tally::of`: one count per call item by verdict and reason class, a `fail` code is a deny that
// counts as `fail`, other items and kinds count nothing.
#[test]
fn window_tally_of_each_kind() {
    let items = [
        call("allow", None),
        call("ask", None),
        call("deny", Some("arc_deny_rule")),
        call("deny", Some("arc_stop_signal_x")),
        call("deny", None),
        call("deny", Some("arc_fail_policy_x")),
        notification(),
    ];
    let t = Tally::of(&decided(AGENT_A, 1, T, &items).core.body);
    assert_eq!((t.allow, t.ask, t.deny, t.fail), (1, 1, 3, 1));
    assert_eq!((t.approvals_decided, t.approvals_expired), (0, 0));
    let d = Tally::of(&approval_decided(AGENT_A, 1, T).core.body);
    assert_eq!((d.approvals_decided, d.approvals_expired), (1, 0));
    let e = Tally::of(&approval_expired(AGENT_A, 1, T).core.body);
    assert_eq!((e.approvals_decided, e.approvals_expired), (0, 1));
    assert_eq!(Tally::of(&other(AGENT_A, 1, T).core.body), Tally::default());
}

// A bucket leaves the sum exactly when its end passes `now - 24 h`; two entries in one bucket
// share it; an entry before the window is dropped; an entry stamped in the past with a later
// seq (a clock jump) is counted once.
#[tokio::test]
async fn window_bucket_edges() {
    let (store, _) = store();
    // Bucket [T - 1 h, T - 1 h + 5 min) holds both.
    append(
        &store,
        vec![
            approval_decided(AGENT_A, 1, T - HOUR),
            approval_decided(AGENT_B, 1, T - HOUR + 4 * MIN),
            approval_decided(AGENT_A, 2, T - 2 * DAY),
        ],
    )
    .await;
    let mut w = Window::default();
    w.refresh(&*store, at(T)).await;
    assert_eq!(decided_count(&w, T), Some(2));
    // The bucket ends at T - 1 h + 5 min: it counts until `now - 24 h` reaches that.
    let end = T - HOUR + 5 * MIN;
    assert_eq!(decided_count(&w, end + DAY - 1), Some(2));
    assert_eq!(decided_count(&w, end + DAY), Some(0));
    // A clock jump: an entry stamped two minutes earlier than the others but appended last.
    append(&store, vec![approval_decided(AGENT_A, 3, T - 2 * MIN)]).await;
    w.refresh(&*store, at(T)).await;
    assert_eq!(decided_count(&w, T), Some(3));
    w.refresh(&*store, at(T)).await;
    assert_eq!(decided_count(&w, T), Some(3), "nothing counted twice");
}

// Entries stamped later than now are kept but not summed until now reaches their bucket; they
// leave 24 h after it, like any other.
#[tokio::test]
async fn window_future_buckets() {
    let (store, _) = store();
    let ts = T + 10 * MIN;
    append(&store, vec![approval_decided(AGENT_A, 1, ts)]).await;
    let mut w = Window::default();
    w.refresh(&*store, at(T)).await;
    assert_eq!(decided_count(&w, T), Some(0));
    assert_eq!(decided_count(&w, ts - 1), Some(0));
    assert_eq!(decided_count(&w, ts), Some(1));
    let end = ts + 5 * MIN;
    assert_eq!(decided_count(&w, end + DAY - 1), Some(1));
    assert_eq!(decided_count(&w, end + DAY), Some(0));
}

// The clock steps forward past an entry's 24 hours and then back: the bucket was dropped and the
// cursors moved on, so the window rescans and the entry comes back, exactly once. A step back
// of under a bucket does not rescan; a rescan that fails leaves the counters unavailable.
#[tokio::test]
async fn stats_24h_window_rebuilds_after_a_clock_step_back() {
    let (store, gated) = store();
    append(&store, vec![approval_decided(AGENT_A, 1, T - 2 * HOUR)]).await;
    let mut w = Window::default();
    w.refresh(&*gated, at(T)).await;
    assert_eq!(decided_count(&w, T), Some(1));
    w.refresh(&*gated, at(T + 30 * HOUR)).await;
    assert_eq!(
        decided_count(&w, T + 30 * HOUR),
        Some(0),
        "expired and dropped"
    );
    w.refresh(&*gated, at(T)).await;
    assert_eq!(decided_count(&w, T), Some(1), "back, exactly once");

    let before = gated.queries();
    w.refresh(&*gated, at(T - 3 * MIN)).await;
    assert_eq!(gated.queries(), before, "under a bucket: no rescan");
    assert_eq!(decided_count(&w, T - 3 * MIN), Some(1));

    w.refresh(&*gated, at(T + 30 * HOUR)).await;
    gated.fail_all.store(true, Ordering::SeqCst);
    w.refresh(&*gated, at(T)).await;
    assert_eq!(
        decided_count(&w, T),
        None,
        "unavailable, never the old zero"
    );
}

// Gate 2 round 3, P2: several small backward steps add up. An entry just outside the first scan
// comes back once the clock is more than a bucket below the high-water time, however the steps
// are cut.
#[tokio::test]
async fn stats_24h_window_rebuilds_after_consecutive_small_steps_back() {
    let (store, gated) = store();
    append(
        &store,
        vec![approval_decided(AGENT_A, 1, T - DAY - 6 * MIN)],
    )
    .await;
    let mut w = Window::default();
    w.refresh(&*gated, at(T)).await;
    assert_eq!(decided_count(&w, T), Some(0), "outside the first scan");
    w.refresh(&*gated, at(T - 4 * MIN)).await;
    assert_eq!(decided_count(&w, T - 4 * MIN), Some(0));
    w.refresh(&*gated, at(T - 8 * MIN)).await;
    assert_eq!(
        decided_count(&w, T - 8 * MIN),
        Some(1),
        "rescanned at the second step"
    );
    w.refresh(&*gated, at(T - 12 * MIN)).await;
    assert_eq!(decided_count(&w, T - 12 * MIN), Some(1), "once");
    w.refresh(&*gated, at(T - 16 * MIN)).await;
    assert_eq!(
        decided_count(&w, T - 16 * MIN),
        Some(1),
        "rescanned again, still once"
    );
    let before = gated.queries();
    w.refresh(&*gated, at(T - 19 * MIN)).await;
    assert_eq!(
        gated.queries(),
        before,
        "3 minutes below the high-water: no rescan"
    );
}

// Gate 3 round 1, P2: a refresh dropped between two pages (a request deadline) leaves the cursor
// and the tallies together, so the next refresh counts nothing twice: on the incremental path
// (the first page's entries must not stay in the buckets) and on the full scan.
#[tokio::test]
async fn window_dropped_between_pages_counts_nothing_twice() {
    let deadline = std::time::Duration::from_millis(100);
    // 1,001 entries make two pages.
    let many = |from: u64| -> Vec<_> {
        (from..from + 1001)
            .map(|n| approval_decided(AGENT_A, n, T - HOUR))
            .collect()
    };
    // Incremental: ready with one entry, then 1,001 more arrive and the second page hangs.
    let (fake, gated) = store();
    append(&fake, vec![approval_decided(AGENT_A, 1, T - HOUR)]).await;
    let mut w = Window::default();
    w.refresh(&*gated, at(T)).await;
    append(&fake, many(2)).await;
    // The first query of the refresh is the first page of A, the second is the one that hangs.
    gated.hang_query(1);
    let dropped = tokio::time::timeout(deadline, w.refresh(&*gated, at(T))).await;
    assert!(dropped.is_err(), "the refresh was dropped mid-way");
    w.refresh(&*gated, at(T)).await;
    assert_eq!(decided_count(&w, T), Some(1002), "each entry once");

    // Full scan: the second page hangs; nothing is kept, and the next refresh is exact.
    let (fake, gated) = store();
    append(&fake, many(1)).await;
    gated.hang_query(1);
    let mut w = Window::default();
    let dropped = tokio::time::timeout(deadline, w.refresh(&*gated, at(T))).await;
    assert!(dropped.is_err());
    assert_eq!(decided_count(&w, T), None, "not ready after a dropped scan");
    w.refresh(&*gated, at(T)).await;
    assert_eq!(decided_count(&w, T), Some(1001));
}
