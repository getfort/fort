//! The correction a `drift_action = stop` hold's Stop owes (A3, RTM-010, RTM-011): written once,
//! durable before the Stop ends, retried with a bounded wait, and waived only when the drift it
//! held for can never be decided and the held sandbox went through the journal since the Stop
//! (`drift/hold_tests.rs`).

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::too_many_lines,
    reason = "tests: a failed setup or assertion should panic"
)]

use std::sync::Arc;
use std::time::Duration;

use fort_core::ledger::payload::{DriftAction, EntryBody};
use fort_reconciler::QueueKey;
use fort_reconciler::config::DriftAction as Configured;
use fort_store::types::OpState;
use fort_testkit::{LedgerReader, RuntimeMethod as M};

mod support;

use support::exec::{ExecWorld, FIVE_S, within};
use support::faults::{ids, sref, state, unavailable};
use support::ledger_fault::LedgerFault;

const MINUTE: Duration = Duration::from_mins(1);

struct Held {
    x: ExecWorld,
    ledger: Arc<LedgerFault>,
    reader: Arc<LedgerReader>,
    h: fort_reconciler::Handle,
    agent: fort_core::AgentId,
}

/// A running agent under `drift_action = stop`, its ledger faulting `drift_corrected` appends
/// and its ledger read-back controllable.
async fn held() -> Held {
    let mut x = ExecWorld::new();
    x.w.deps.config.drift_action = Configured::Stop;
    let ledger = Arc::new(LedgerFault::new(x.ledger.clone(), "drift_corrected"));
    let reader = Arc::new(LedgerReader::new(x.ledger.clone()));
    x.w.deps.ledger = ledger.clone();
    x.w.deps.ledger_read = reader.clone();
    let (agents, h) = x.running(&["worker"]).await;
    Held {
        x,
        ledger,
        reader,
        h,
        agent: agents[0].id,
    }
}

async fn drift(w: &Held) {
    let s = sref(&w.x.live(w.agent).await);
    w.x.runtime
        .inner
        .oob_update_policy(&s, "sha256:oob")
        .unwrap();
}

fn stop_corrections(x: &ExecWorld) -> usize {
    x.ledger
        .records()
        .iter()
        .filter(
            |r| matches!(r.body(), EntryBody::DriftCorrected(c) if c.action == DriftAction::Stop),
        )
        .count()
}

fn abandoned(x: &ExecWorld) -> bool {
    let metrics = x.w.deps.status.render_metrics();
    metrics.contains("fort_drift_correction_abandoned_total 1")
}

// contract: RTM-011 (a hold's correction that cannot be appended is asked for again after a wait
// that doubles from a second: a ledger that stays down is not hammered, the Stop is never
// re-sent, and the record lands once when the ledger returns)
#[tokio::test(start_paused = true)]
async fn rtm_011_hold_stop_backoff_is_bounded() {
    let w = held().await;
    w.ledger.fail(true);
    drift(&w).await;
    within(FIVE_S, "the first append is tried", async || {
        w.h.enqueue(QueueKey::Agent(w.agent));
        !w.ledger.attempts().is_empty()
    })
    .await;
    tokio::time::sleep(MINUTE).await;
    // Each call makes three attempts: six calls fit in a minute of 1, 2, 4, 8, 16 s waits.
    let tried = w.ledger.attempts().len() / 3;
    assert!((2..=8).contains(&tried), "{tried} calls in a minute");
    assert_eq!(ids(&w.x, M::Stop).len(), 1, "the Stop is not re-sent");
    w.ledger.fail(false);
    within(Duration::from_mins(3), "the record lands", async || {
        stop_corrections(&w.x) == 1
    })
    .await;
}

// contract: RTM-010 (the hold's `drift_corrected {stop}` is written once, across a restart too)
#[tokio::test(start_paused = true)]
async fn rtm_011_hold_stop_never_appends_twice() {
    let mut w = held().await;
    drift(&w).await;
    within(FIVE_S, "the correction lands", async || {
        w.h.enqueue(QueueKey::Agent(w.agent));
        stop_corrections(&w.x) == 1
    })
    .await;
    let h = w.x.restart(w.h).await;
    for _ in 0..5 {
        h.enqueue(QueueKey::Agent(w.agent));
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    assert_eq!(stop_corrections(&w.x), 1);
    assert!(!abandoned(&w.x), "nothing was waived");
}

/// A hold whose Stop's answer is lost while its drift cannot be read back: the Stop is observed
/// (`gone`: after the sandbox is removed out of band), stays open for a minute, and once the
/// ledger reads again its correction lands once and nothing is waived.
async fn lost_answer_waits_for_a_readable_lookup(gone: bool) {
    let w = held().await;
    w.reader.set_down(true);
    w.x.runtime
        .inner
        .fail_after_apply(M::Stop, unavailable(), 1);
    drift(&w).await;
    let sandbox = sref(&w.x.live(w.agent).await);
    within(FIVE_S, "the Stop is sent", async || {
        w.h.enqueue(QueueKey::Agent(w.agent));
        !ids(&w.x, M::Stop).is_empty()
    })
    .await;
    if gone {
        w.x.runtime.inner.oob_delete(&sandbox).unwrap();
    }
    for _ in 0..6 {
        w.h.enqueue(QueueKey::Agent(w.agent));
        tokio::time::sleep(Duration::from_secs(10)).await;
    }
    // The lost answer is on record as returned failed; the observation that would settle it as
    // succeeded waits for its correction.
    let op = ids(&w.x, M::Stop)[0];
    assert_ne!(
        state(&w.x, op).await,
        OpState::Succeeded,
        "not settled while its record is owed"
    );
    assert!(!abandoned(&w.x), "a ledger outage never waives the record");
    w.reader.set_down(false);
    within(
        Duration::from_mins(3),
        "the record lands, the Stop ends",
        async || {
            w.h.enqueue(QueueKey::Agent(w.agent));
            state(&w.x, op).await == OpState::Succeeded
        },
    )
    .await;
    assert_eq!(stop_corrections(&w.x), 1);
    assert!(!abandoned(&w.x));
}

// contract: RTM-011
// contract: ENF-011 (an observation that the held sandbox is down is no waiver: a lost answer and
// a ledger outage keep the Stop open until its correction can be read back, impl-plan §9.7)
#[tokio::test(start_paused = true)]
async fn rtm_011_hold_stop_observed_stopped_waits_for_a_readable_lookup() {
    lost_answer_waits_for_a_readable_lookup(false).await;
}

// contract: RTM-011
// contract: ENF-011 (the same when the held sandbox was removed meanwhile and is observed gone)
#[tokio::test(start_paused = true)]
async fn rtm_011_hold_stop_observed_gone_waits_for_a_readable_lookup() {
    lost_answer_waits_for_a_readable_lookup(true).await;
}

// contract: RTM-011 (without an observation of the sandbox, an unreadable drift keeps the Stop
// open: the waiver is never granted on the answer alone, and nothing is counted; the card's
// `rtm_011_hold_stop_receipt_survives_failed_scan`)
#[tokio::test(start_paused = true)]
async fn rtm_011_hold_stop_stays_open_when_the_lookup_is_unreadable() {
    let w = held().await;
    w.reader.set_down(true);
    drift(&w).await;
    within(FIVE_S, "the Stop is sent", async || {
        w.h.enqueue(QueueKey::Agent(w.agent));
        !ids(&w.x, M::Stop).is_empty()
    })
    .await;
    tokio::time::sleep(MINUTE).await;
    let op = ids(&w.x, M::Stop)[0];
    assert_eq!(state(&w.x, op).await, OpState::Issued, "open");
    assert_eq!(stop_corrections(&w.x), 0);
    assert!(!abandoned(&w.x));
    w.reader.set_down(false);
    within(Duration::from_mins(3), "the record lands", async || {
        stop_corrections(&w.x) == 1
    })
    .await;
    assert!(
        !abandoned(&w.x),
        "a readable drift is corrected, not waived"
    );
}

// contract: RTM-010 (a hold whose Stop's answer is lost, with the drift readable, is settled by
// observation and its correction is still appended: only an unreadable drift is waived)
#[tokio::test(start_paused = true)]
async fn rtm_011_hold_stop_answer_lost_still_corrected() {
    let w = held().await;
    w.x.runtime
        .inner
        .fail_after_apply(M::Stop, unavailable(), 1);
    drift(&w).await;
    within(Duration::from_mins(2), "the correction lands", async || {
        w.h.enqueue(QueueKey::Agent(w.agent));
        stop_corrections(&w.x) == 1
    })
    .await;
    assert!(!abandoned(&w.x), "readable, so not waived");
}

// contract: RTM-010 (a sandbox started out of band while the hold's correction is still owed is
// stopped again once the record is durable: the hold is never lost, and the Stop is not sent
// before its predecessor has ended)
#[tokio::test(start_paused = true)]
async fn rtm_010_failed_append_still_restops_hold() {
    let w = held().await;
    w.ledger.fail(true);
    drift(&w).await;
    within(FIVE_S, "stopped by the hold", async || {
        w.h.enqueue(QueueKey::Agent(w.agent));
        !ids(&w.x, M::Stop).is_empty()
    })
    .await;
    let sandbox = sref(&w.x.live(w.agent).await);
    w.x.runtime.inner.oob_start(&sandbox).unwrap();
    w.ledger.fail(false);
    within(Duration::from_mins(12), "stopped again", async || {
        w.h.enqueue(QueueKey::Agent(w.agent));
        ids(&w.x, M::Stop).len() >= 2
    })
    .await;
    within(Duration::from_mins(12), "the record lands", async || {
        w.h.enqueue(QueueKey::Agent(w.agent));
        stop_corrections(&w.x) >= 1
    })
    .await;
}

// contract: RTM-011
// contract: ENF-011 (impl-plan §9.7, live: a hold's Stop that returned while its correction
// lookup can never be decided stays open while the held sandbox is still there, and is settled,
// its correction waived and counted, once the sandbox is removed through the journal: it
// re-observes its own target, keeping the returned answer, rather than waiting for a restart)
#[tokio::test(start_paused = true)]
async fn rtm_011_hold_stop_with_an_undecidable_lookup_settles_after_removal() {
    use fort_core::ledger::{Actor, DurableSink as _, LedgerRecord, StreamRef};
    let w = held().await;
    // More detections of another sandbox than the lookup reads: its window overflows.
    let filler = fort_core::ledger::payload::DriftDetected {
        generation: fort_core::Generation::FIRST,
        bundle_hash: fort_core::BundleHash::from_bytes([1; 32]),
        intent_hash: fort_core::ledger::Hash32::from_bytes([2; 32]),
        sandbox_id: fort_core::SandboxId::new("sbx-elsewhere").unwrap(),
        drift: fort_core::ledger::payload::DriftKind::ImageChanged,
        expected: "a".into(),
        observed: "b".into(),
    };
    for _ in 0..20_001 {
        let body = EntryBody::DriftDetected(filler.clone());
        let at = support::at(0);
        let rec = LedgerRecord::new(
            StreamRef::Agent(w.agent),
            at,
            Actor::System {},
            None,
            body,
            None,
        )
        .unwrap();
        w.x.ledger.record_durable(rec, FIVE_S).await.unwrap();
    }
    drift(&w).await;
    within(FIVE_S, "the hold's Stop returns", async || {
        w.h.enqueue(QueueKey::Agent(w.agent));
        !ids(&w.x, M::Stop).is_empty()
    })
    .await;
    let op = ids(&w.x, M::Stop)[0];
    tokio::time::sleep(MINUTE).await;
    assert_ne!(
        state(&w.x, op).await,
        OpState::Succeeded,
        "still there: owed"
    );
    assert!(!abandoned(&w.x));
    // The held sandbox is removed: the next pass sees it gone and ends its row.
    let sandbox = sref(&w.x.live(w.agent).await);
    w.x.runtime.inner.oob_delete(&sandbox).unwrap();
    within(Duration::from_mins(15), "the Stop settles", async || {
        w.h.enqueue(QueueKey::Agent(w.agent));
        state(&w.x, op).await == OpState::Succeeded
    })
    .await;
    assert_eq!(stop_corrections(&w.x), 0, "waived");
    assert!(abandoned(&w.x), "counted once");
}
