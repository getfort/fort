//! FU-SPA-461 tests (docs/plans/FU-SPA-461/impl-plan.md): `GetStats.ledger_writer` through
//! `router()`, over a fake writer-health source, and its mapping.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::sync::Arc;
use std::sync::atomic::Ordering;

use fort_core::identity::{Permission, Scope};
use fort_core::ledger::{WriterHealth, WriterState};
use fort_core::{Clock as _, SystemClock, TimestampMs};
use fort_proto::v1::{GetStatsRequest, GetStatsResponse, LedgerWriterHealth, LedgerWriterState};
use fort_testkit::repos::FakeStore;

use super::system_health::writer;
use super::system_window_fixture_tests::{AGENT_A, Gated, HOUR, append, loss};
use super::test_faults::FakeWriterHealth;
use super::test_world::{World, world_tweaked};

const STATS: &str = "/fort.v1.SystemService/GetStats";

const STATES: [(WriterState, LedgerWriterState); 5] = [
    (WriterState::Down, LedgerWriterState::Down),
    (WriterState::DiskCritical, LedgerWriterState::DiskCritical),
    (WriterState::Degraded, LedgerWriterState::Degraded),
    (WriterState::DiskLow, LedgerWriterState::DiskLow),
    (WriterState::Ok, LedgerWriterState::Ok),
];

/// A reader's world whose writer health is the returned fake and whose ledger is `Gated`.
fn health_world() -> (World, Arc<FakeWriterHealth>, Arc<Gated>) {
    let store = Arc::new(FakeStore::new());
    let gated = Arc::new(Gated::new(store.clone()));
    let fake = Arc::new(FakeWriterHealth::default());
    let (g, f) = (gated.clone(), fake.clone());
    let w = world_tweaked(store, move |d| {
        d.ledger = g;
        d.ledger_health = f;
    });
    w.authz.grant(1, Permission::SystemRead, Scope::Global);
    (w, fake, gated)
}

fn reading(state: WriterState, depth: u32, oldest: Option<TimestampMs>) -> WriterHealth {
    WriterHealth {
        state,
        decision_queue_depth: depth,
        decision_queue_capacity: 8192,
        oldest_uncovered: oldest,
    }
}

fn set(fake: &FakeWriterHealth, h: Option<WriterHealth>) {
    *fake.0.lock().unwrap() = h;
}

async fn stats(w: &World) -> GetStatsResponse {
    w.unary(STATS, &GetStatsRequest {}).await.unwrap()
}

async fn ledger_writer(w: &World) -> LedgerWriterHealth {
    stats(w).await.ledger_writer.expect("ledger_writer present")
}

fn ms_from_now(delta: i64) -> TimestampMs {
    TimestampMs::from_millis(SystemClock.now().as_millis().saturating_add(delta))
}

// Each writer state maps to its own enum value; depth and capacity are copied.
#[tokio::test]
async fn stats_ledger_writer_reports_each_state() {
    let (w, fake, _) = health_world();
    for (depth, (state, want)) in (0u32..).zip(STATES) {
        set(&fake, Some(reading(state, depth, None)));
        let got = ledger_writer(&w).await;
        assert_eq!(got.state(), want, "{state:?}");
        assert_eq!(
            (got.decision_queue_depth, got.decision_queue_capacity),
            (depth, 8192)
        );
        assert_eq!(got.oldest_uncovered_age_ms, None);
    }
}

// A writer whose health cannot be read leaves `ledger_writer` absent: unknown, never OK. The rest
// of `GetStats` still answers.
#[tokio::test]
async fn stats_ledger_writer_absent_when_unreadable() {
    let (w, fake, _) = health_world();
    set(&fake, None);
    let got = stats(&w).await;
    assert_eq!(got.ledger_writer, None, "unknown, never OK");
    assert_eq!(got.boot_time.unwrap().seconds, 1_700_000_000);
    assert!(got.decisions_24h.is_some());
    assert_eq!(got.loss_records_24h, Some(0));
}

// The age is `now - oldest` on the API's clock; no uncovered entry leaves it absent.
#[tokio::test]
async fn stats_oldest_uncovered_age_from_the_clock() {
    let (w, fake, _) = health_world();
    set(
        &fake,
        Some(reading(WriterState::Ok, 0, Some(ms_from_now(-90_000)))),
    );
    let age = ledger_writer(&w).await.oldest_uncovered_age_ms.unwrap();
    assert!((90_000..95_000).contains(&age), "{age}");
    set(&fake, Some(reading(WriterState::Ok, 0, None)));
    assert_eq!(ledger_writer(&w).await.oldest_uncovered_age_ms, None);
}

// The clock stepped back past the oldest uncovered entry: the age reads 0, never a wrapped value,
// and nothing overflows at the ends of the range.
#[tokio::test]
async fn stats_oldest_uncovered_age_never_underflows_on_clock_regression() {
    let (w, fake, _) = health_world();
    for oldest in [ms_from_now(HOUR), TimestampMs::from_millis(i64::MAX)] {
        set(&fake, Some(reading(WriterState::Ok, 0, Some(oldest))));
        let got = ledger_writer(&w).await;
        assert_eq!(got.oldest_uncovered_age_ms, Some(0), "{oldest:?}");
    }
    let ends = [(0, i64::MAX), (0, 1), (i64::MIN, i64::MAX)];
    for (now, oldest) in ends {
        let h = reading(WriterState::Ok, 0, Some(TimestampMs::from_millis(oldest)));
        let got = writer(Some(h), TimestampMs::from_millis(now)).unwrap();
        assert_eq!(
            got.oldest_uncovered_age_ms,
            Some(0),
            "now {now}, oldest {oldest}"
        );
    }
}

// `writer()` never produces `UNSPECIFIED`: every state maps to a non-zero value, `Down` to `DOWN`
// (never `OK`), and no reading produces no message.
#[test]
fn stats_ledger_writer_never_sends_unspecified() {
    let now = TimestampMs::from_millis(1_700_000_000_000);
    for (state, want) in STATES {
        let got = writer(Some(reading(state, 1, None)), now).unwrap();
        assert_ne!(got.state, i32::from(LedgerWriterState::Unspecified));
        assert_eq!(got.state(), want);
    }
    let down = writer(Some(reading(WriterState::Down, 0, None)), now).unwrap();
    assert_eq!(down.state(), LedgerWriterState::Down);
    assert_eq!(writer(None, now), None, "no default message");
}

// The loss count and the writer's health are read apart: an unreadable writer keeps the loss
// count, and an unscannable ledger keeps the writer's health.
#[tokio::test]
async fn stats_loss_and_writer_health_are_independent() {
    let (w, fake, gated) = health_world();
    append(
        &w.store,
        vec![loss(AGENT_A, 1, ms_from_now(-HOUR).as_millis())],
    )
    .await;
    set(&fake, None);
    let got = stats(&w).await;
    assert_eq!((got.loss_records_24h, got.ledger_writer), (Some(1), None));
    set(&fake, Some(reading(WriterState::Ok, 0, None)));
    // A new entry makes the next scan query the ledger, which now fails.
    append(&w.store, vec![loss(AGENT_A, 2, ms_from_now(0).as_millis())]).await;
    gated.fail_all.store(true, Ordering::SeqCst);
    let got = stats(&w).await;
    assert_eq!(got.loss_records_24h, None);
    assert_eq!(got.ledger_writer.unwrap().state(), LedgerWriterState::Ok);
}

// A ledger whose heads cannot be read still answers `GetStats` with the writer's health: the entry
// and stream counts are the last ones read (a lower bound), and the next good read catches up.
#[tokio::test]
async fn stats_writer_health_survives_failed_ledger_heads() {
    let (w, fake, gated) = health_world();
    append(
        &w.store,
        vec![loss(AGENT_A, 1, ms_from_now(-HOUR).as_millis())],
    )
    .await;
    let got = stats(&w).await;
    assert_eq!((got.ledger_entries, got.ledger_streams), (1, 1));
    set(&fake, Some(reading(WriterState::Degraded, 3, None)));
    append(&w.store, vec![loss(AGENT_A, 2, ms_from_now(0).as_millis())]).await;
    gated.fail_heads.store(true, Ordering::SeqCst);
    let got = stats(&w).await;
    let writer = got.ledger_writer.expect("writer health kept");
    assert_eq!(writer.state(), LedgerWriterState::Degraded);
    assert_eq!(writer.decision_queue_depth, 3);
    assert_eq!(
        (got.ledger_entries, got.ledger_streams),
        (1, 1),
        "last read"
    );
    gated.fail_heads.store(false, Ordering::SeqCst);
    let got = stats(&w).await;
    assert_eq!((got.ledger_entries, got.ledger_streams), (2, 1));
}
