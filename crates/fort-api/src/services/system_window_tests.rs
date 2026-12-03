//! FU-SPA-351 tests (docs/plans/FU-SPA-351/impl-plan.md): `GetStats`' global-stop status and its
//! 24-hour counters, through `router()`.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::sync::Arc;
use std::sync::atomic::Ordering;

use fort_core::approval::{StopError, StopSwitch as _, StopTarget, StopVia};
use fort_core::identity::{Permission, Scope};
use fort_core::{ActorRef, AgentId, Clock as _, StopId, SystemClock};
use fort_proto::v1::{GetStatsRequest, GetStatsResponse};
use fort_store::repos::StopRepo as _;
use fort_testkit::repos::FakeStore;

use super::system_stats::baseline;
use super::system_window_fixture_tests::{
    AGENT_A, AGENT_B, GATEWAY, Gated, HOUR, append, approval_decided, approval_expired, call,
    decided, loss, notification, other,
};
use super::test_world::{World, world, world_tweaked};

const STATS: &str = "/fort.v1.SystemService/GetStats";

fn now_ms() -> i64 {
    SystemClock.now().as_millis()
}

fn reader(w: World) -> World {
    w.authz.grant(1, Permission::SystemRead, Scope::Global);
    w
}

/// A world whose ledger is `Gated` over the store.
fn gated_world() -> (World, Arc<Gated>, Arc<FakeStore>) {
    let store = Arc::new(FakeStore::new());
    let gated = Arc::new(Gated::new(store.clone()));
    let g = gated.clone();
    let w = world_tweaked(store.clone(), move |d| d.ledger = g);
    (reader(w), gated, store)
}

async fn stats(w: &World) -> GetStatsResponse {
    w.unary(STATS, &GetStatsRequest {}).await.unwrap()
}

async fn boot(w: &World) {
    baseline(&w.deps.services_handle().unwrap().0).await;
}

/// (approvals decided, approvals expired, allow, ask, deny, fail), or `None` unless the three
/// 24-hour fields are all present.
fn counts(g: &GetStatsResponse) -> Option<[u64; 6]> {
    let d = g.decisions_24h.as_ref()?;
    Some([
        g.approvals_decided_24h?,
        g.approvals_expired_24h?,
        d.allow,
        d.ask,
        d.deny,
        d.fail,
    ])
}

fn assert_absent(g: &GetStatsResponse) {
    assert_eq!(g.approvals_decided_24h, None, "unknown, never zero");
    assert_eq!(g.approvals_expired_24h, None, "unknown, never zero");
    assert_eq!(g.decisions_24h, None, "unknown, never zero");
    assert_eq!(g.loss_records_24h, None, "unknown, never zero");
}

// The effective global stop: false with none, true once engaged, false for an agent-only stop,
// false again after the release.
#[tokio::test]
async fn stats_global_stop_active() {
    let w = reader(world());
    assert!(!stats(&w).await.global_stop_active);
    *w.stops.all.lock().unwrap() = true;
    assert!(stats(&w).await.global_stop_active);
    *w.stops.all.lock().unwrap() = false;
    w.stops
        .agents
        .lock()
        .unwrap()
        .insert(AgentId::from_ulid(ulid::Ulid::generate()));
    assert!(
        !stats(&w).await.global_stop_active,
        "an agent's own stop is not the global stop"
    );
    w.stops.agents.lock().unwrap().clear();
    assert!(!stats(&w).await.global_stop_active);
}

// contract: STP-007
// A stop that took effect in memory but was never persisted is still reported: the store holds
// no stop row and the gate enforces it.
#[tokio::test]
async fn stats_global_stop_active_when_never_persisted() {
    let w = reader(world());
    let stop_id = StopId::from_ulid(ulid::Ulid::generate());
    *w.stops.fail_next.lock().unwrap() = Some(StopError::NotPersisted { stop_id });
    let err = w
        .stops
        .stop(StopTarget::All, &ActorRef::system(), StopVia::Api, None)
        .await
        .unwrap_err();
    assert!(matches!(err, StopError::NotPersisted { .. }));
    assert!(w.stops.calls.lock().unwrap().contains(&StopTarget::All));
    assert!(w.store.load_active().await.unwrap().is_empty());
    assert!(stats(&w).await.global_stop_active);
}

// Entries an hour old count, by kind and by call item; entries 25 hours old and kinds outside
// the watched ones add nothing.
#[tokio::test]
async fn stats_24h_counters() {
    let w = reader(world());
    let t = now_ms() - HOUR;
    let items = [
        call("allow", None),
        call("ask", Some("arc_ask_01jb2k70000000000000000002")),
        call("deny", Some("arc_deny_rule")),
        call("deny", Some("arc_fail_policy_unavailable")),
        notification(),
    ];
    append(
        &w.store,
        vec![
            approval_decided(AGENT_A, 1, t),
            approval_expired(AGENT_A, 2, t),
            decided(AGENT_A, 3, t, &items),
            other(AGENT_A, 4, t),
            approval_decided(AGENT_B, 1, now_ms() - 25 * HOUR),
        ],
    )
    .await;
    assert_eq!(counts(&stats(&w).await), Some([1, 1, 1, 1, 1, 1]));
}

// Entries from before boot inside the window are counted at the baseline; a second call counts
// nothing twice; an entry appended after boot is counted once.
#[tokio::test]
async fn stats_24h_counters_survive_restart() {
    let w = reader(world());
    let t = now_ms() - HOUR;
    append(&w.store, vec![approval_decided(AGENT_A, 1, t)]).await;
    boot(&w).await;
    assert_eq!(counts(&stats(&w).await), Some([1, 0, 0, 0, 0, 0]));
    assert_eq!(counts(&stats(&w).await), Some([1, 0, 0, 0, 0, 0]));
    append(&w.store, vec![approval_decided(AGENT_A, 2, now_ms())]).await;
    assert_eq!(counts(&stats(&w).await), Some([2, 0, 0, 0, 0, 0]));
}

// The start-up scan succeeds; entries are then appended on two streams and the incremental scan
// fails partway (the first stream read, the second not): all three fields are absent, never a
// partial total; the next call does a full scan and the totals are exact.
#[tokio::test]
async fn stats_24h_counters_unavailable_when_an_incremental_scan_fails() {
    let (w, gated, _) = gated_world();
    let t = now_ms() - HOUR;
    append(
        &w.store,
        vec![
            approval_decided(AGENT_A, 1, t),
            approval_decided(AGENT_B, 1, t),
        ],
    )
    .await;
    boot(&w).await;
    assert_eq!(counts(&stats(&w).await), Some([2, 0, 0, 0, 0, 0]));
    append(
        &w.store,
        vec![
            approval_decided(AGENT_A, 2, t),
            approval_decided(AGENT_B, 2, t),
        ],
    )
    .await;
    // The since-boot counter reads each stream first (queries 0 and 1), then the window reads
    // stream A (2) and stream B (3).
    gated.fail_query(3);
    assert_absent(&stats(&w).await);
    assert_eq!(counts(&stats(&w).await), Some([4, 0, 0, 0, 0, 0]));
}

// A ledger that cannot be queried at the start-up scan: every other field is still answered and
// the three 24-hour fields are absent; a failure partway through the scan (the second page) is
// absent too, never a partial total; once the ledger answers the counts are right.
#[tokio::test]
async fn stats_24h_counters_unavailable_when_the_scan_fails() {
    let (w, gated, _) = gated_world();
    let t = now_ms() - HOUR;
    gated.fail_all.store(true, Ordering::SeqCst);
    boot(&w).await;
    let got = stats(&w).await;
    assert_absent(&got);
    assert_eq!(got.boot_time.unwrap().seconds, 1_700_000_000);
    gated.fail_all.store(false, Ordering::SeqCst);
    assert_eq!(counts(&stats(&w).await), Some([0; 6]));

    // 1,001 entries: the scan takes two pages.
    let many: Vec<_> = (1..=1001)
        .map(|n| approval_decided(AGENT_A, n, t))
        .collect();
    let (w, gated, _) = gated_world();
    append(&w.store, many).await;
    gated.fail_query(1);
    assert_absent(&stats(&w).await);
    assert_eq!(counts(&stats(&w).await), Some([1001, 0, 0, 0, 0, 0]));
}

// Gate 2 round 3, P1: the start-up scan succeeds and the baseline is taken, a decision is
// appended, and every `query` fails from then on. `GetStats` still answers: the store counts
// as they are, since-boot as counted so far, the 24-hour fields absent, twice; once the ledger
// answers the decision is counted exactly once in both.
#[tokio::test]
async fn stats_get_stats_answers_when_every_ledger_query_fails() {
    let (w, gated, store) = gated_world();
    boot(&w).await;
    assert_eq!(counts(&stats(&w).await), Some([0; 6]));
    append(
        &w.store,
        vec![decided(AGENT_A, 1, now_ms(), &[call("allow", None)])],
    )
    .await;
    gated.fail_all.store(true, Ordering::SeqCst);
    for _ in 0..2 {
        let got = stats(&w).await;
        assert_eq!(got.gate_decisions_since_boot, 0, "counted so far");
        assert_eq!((got.ledger_entries, got.ledger_streams), (1, 1));
        assert_eq!(got.projects, 0);
        assert_absent(&got);
    }
    gated.fail_all.store(false, Ordering::SeqCst);
    let got = stats(&w).await;
    assert_eq!(got.gate_decisions_since_boot, 1);
    assert_eq!(counts(&got), Some([0, 0, 1, 0, 0, 0]));
    assert_eq!(stats(&w).await.gate_decisions_since_boot, 1);
    drop(store);
}

// After a clock step back, entries stamped later than now are not counted: not those in the
// ledger before the start-up scan, not one appended afterwards.
#[tokio::test]
async fn stats_24h_window_excludes_the_future() {
    let w = reader(world());
    let now = now_ms();
    append(
        &w.store,
        vec![
            approval_decided(AGENT_A, 1, now - HOUR),
            approval_decided(AGENT_A, 2, now + 10 * 60_000),
            approval_decided(AGENT_A, 3, now + HOUR),
        ],
    )
    .await;
    boot(&w).await;
    assert_eq!(counts(&stats(&w).await), Some([1, 0, 0, 0, 0, 0]));
    append(&w.store, vec![approval_decided(AGENT_A, 4, now + 2 * HOUR)]).await;
    assert_eq!(counts(&stats(&w).await), Some([1, 0, 0, 0, 0, 0]));
}

// FU-SPA-461: `loss` entries inside the window count one each (not the records each one dropped),
// on agent and gateway streams; one older than 24 h does not; one appended after boot is counted
// by the incremental scan.
#[tokio::test]
async fn stats_loss_records_24h_counts_loss_entries_in_the_window() {
    let w = reader(world());
    let t = now_ms() - HOUR;
    append(
        &w.store,
        vec![
            loss(AGENT_A, 1, t),
            other(AGENT_A, 2, t),
            loss(GATEWAY, 1, t),
            loss(AGENT_B, 1, now_ms() - 25 * HOUR),
        ],
    )
    .await;
    boot(&w).await;
    assert_eq!(stats(&w).await.loss_records_24h, Some(2));
    append(&w.store, vec![loss(AGENT_A, 3, now_ms())]).await;
    assert_eq!(stats(&w).await.loss_records_24h, Some(3));
    assert_eq!(
        stats(&w).await.loss_records_24h,
        Some(3),
        "nothing counted twice"
    );
}

// FU-SPA-461: a ledger that cannot be scanned leaves the loss count absent like the other 24-hour
// fields, never zero; once it answers the count is right.
#[tokio::test]
async fn stats_loss_records_24h_absent_when_the_ledger_cannot_be_scanned() {
    let (w, gated, _) = gated_world();
    append(&w.store, vec![loss(AGENT_A, 1, now_ms() - HOUR)]).await;
    gated.fail_all.store(true, Ordering::SeqCst);
    boot(&w).await;
    assert_absent(&stats(&w).await);
    gated.fail_all.store(false, Ordering::SeqCst);
    assert_eq!(stats(&w).await.loss_records_24h, Some(1));
}
