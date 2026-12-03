//! The denial-summary timer on a test clock (ICP-008; design/07 §4).

use fort_core::control_plane::{
    ControlPlaneGuard, ControlPlaneOp, ForbiddenMethod, RuntimePrincipal,
};
use fort_core::ledger_payload::EntryBody;
use fort_store::types::TimestampMs;
use fort_testkit::{FakeLedger, FakeStore, TestClock};

use super::*;

fn summaries(ledger: &FakeLedger) -> Vec<u32> {
    ledger
        .records()
        .iter()
        .filter_map(|r| match r.body() {
            EntryBody::RuntimeValidateDenied(d) => d.window_ms,
            _ => None,
        })
        .collect()
}

#[tokio::test(start_paused = true)]
async fn interceptor_wiring_flushes() {
    let clock = TestClock::new(TimestampMs::from_millis(1_700_000_000_000));
    let ledger = FakeLedger::new();
    let store = Arc::new(FakeStore::new());
    let intents = Arc::new(WriteIntents::new(
        WriteIntents::DEFAULT_TTL,
        WriteIntents::DEFAULT_CAPACITY,
        Arc::new(clock.clone()),
    ));
    let guard = ControlPlaneGuardImpl::new(GuardDeps {
        pinned: BTreeSet::new(),
        intents,
        middleware_name: "fort-mcp".into(),
        ledger: Arc::new(ledger.clone()),
        sandboxes: store.clone(),
        ops: store,
        clock: Arc::new(clock.clone()),
        limits: GuardLimits::default(),
    })
    .unwrap();
    let guard = Arc::new(guard);
    let shutdown = CancellationToken::new();
    let every = Duration::from_secs(10);
    let task = tokio::spawn(flush_every(guard.clone(), every, shutdown.clone()));
    // 11 denials in one second: 10 individual entries, 1 left for the summary.
    let op = ControlPlaneOp::Forbidden {
        method: ForbiddenMethod::ExposeService,
    };
    for _ in 0..11 {
        let _ = guard.check(op.clone(), RuntimePrincipal::Anonymous).await;
    }
    assert_eq!(ledger.records().len(), 10);
    assert!(summaries(&ledger).is_empty());
    clock.advance(every);
    tokio::time::sleep(every).await;
    tokio::task::yield_now().await;
    assert_eq!(
        summaries(&ledger).len(),
        1,
        "one summary after the interval"
    );
    shutdown.cancel();
    task.await.unwrap();
    assert_eq!(summaries(&ledger).len(), 1);
}

// Round 17: a rate-limited denial handled after the timer's final flush (the servers still
// drain for up to a second) stays pending; the flush shutdown runs once the servers have
// drained writes it. Without that flush the summary is never written.
#[tokio::test(start_paused = true)]
async fn late_denial_flushed_after_drain() {
    let clock = TestClock::new(TimestampMs::from_millis(1_700_000_000_000));
    let ledger = FakeLedger::new();
    let store = Arc::new(FakeStore::new());
    let intents = Arc::new(WriteIntents::new(
        WriteIntents::DEFAULT_TTL,
        WriteIntents::DEFAULT_CAPACITY,
        Arc::new(clock.clone()),
    ));
    let guard = Arc::new(
        ControlPlaneGuardImpl::new(GuardDeps {
            pinned: BTreeSet::new(),
            intents,
            middleware_name: "fort-mcp".into(),
            ledger: Arc::new(ledger.clone()),
            sandboxes: store.clone(),
            ops: store,
            clock: Arc::new(clock.clone()),
            limits: GuardLimits::default(),
        })
        .unwrap(),
    );
    let shutdown = CancellationToken::new();
    let task = tokio::spawn(flush_every(
        guard.clone(),
        Duration::from_secs(10),
        shutdown.clone(),
    ));
    shutdown.cancel();
    task.await.unwrap();
    // After the timer's final flush, the draining servers handle 11 denials in one second.
    let op = ControlPlaneOp::Forbidden {
        method: ForbiddenMethod::ExposeService,
    };
    for _ in 0..11 {
        let _ = guard.check(op.clone(), RuntimePrincipal::Anonymous).await;
    }
    assert!(summaries(&ledger).is_empty(), "the 11th is still pending");
    flush_after_drain(&guard);
    assert_eq!(summaries(&ledger).len(), 1, "written by the last flush");
}
