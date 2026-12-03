//! A correction's record is durable before the op that made it ends, and is bound to its
//! generation, sandbox and op (RTM-010, RTM-011).

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    reason = "tests: a failed setup or assertion should panic"
)]

use std::sync::Arc;

use fort_core::ledger::payload::{DriftAction, DriftKind, EntryBody};
use fort_reconciler::QueueKey;
use fort_store::types::OpState;
use fort_testkit::RuntimeMethod as M;

mod support;

use support::exec::{ExecWorld, FIVE_S, within};
use support::faults::{ids, sref, state};
use support::ledger_fault::LedgerFault;

fn corrections(x: &ExecWorld) -> Vec<fort_core::ledger::payload::DriftCorrected> {
    x.ledger
        .records()
        .iter()
        .filter_map(|r| match r.body() {
            EntryBody::DriftCorrected(c) => Some(c.clone()),
            _ => None,
        })
        .collect()
}

// contract: RTM-011 (a failed `drift_corrected` append keeps the update op open: it ends only
// once its record is durable, and the record then names this op and this sandbox)
#[tokio::test]
async fn rtm_011_record_append_failure_keeps_the_op_open() {
    let mut x = ExecWorld::new();
    let ledger = Arc::new(LedgerFault::new(x.ledger.clone(), "drift_corrected"));
    x.w.deps.ledger = ledger.clone();
    ledger.fail(true);
    let (agents, h) = x.running(&["worker"]).await;
    let a = agents[0].id;
    let sbx = x.live(a).await;
    let s = sref(&sbx);
    x.runtime.inner.oob_update_policy(&s, "sha256:oob").unwrap();
    within(FIVE_S, "the correction's append is tried", async || {
        x.runtime.inner.tick();
        h.enqueue(QueueKey::Agent(a));
        !ledger.attempts().is_empty()
    })
    .await;
    let update = *ids(&x, M::UpdatePolicy).last().unwrap();
    assert_eq!(
        state(&x, update).await,
        OpState::Issued,
        "open while its record is owed"
    );
    assert!(corrections(&x).is_empty());
    ledger.fail(false);
    within(
        FIVE_S,
        "the record is durable and the op ends",
        async || {
            h.enqueue(QueueKey::Agent(a));
            state(&x, update).await == OpState::Succeeded
        },
    )
    .await;
    // Bound to the op, the sandbox and the generation it corrected, and written once.
    let done = corrections(&x);
    assert_eq!(done.len(), 1, "{done:?}");
    assert_eq!(done[0].op_id, update);
    assert_eq!(done[0].sandbox_id, sbx.sandbox_id);
    assert_eq!(done[0].generation, sbx.generation);
    assert_eq!(done[0].action, DriftAction::UpdatePolicy);
    assert!(matches!(
        done[0].drift,
        DriftKind::PolicyChanged | DriftKind::PolicyUnattributed
    ));
}

// contract: RTM-010 (an ordinary update, with no drift before it, writes no `drift_corrected`)
#[tokio::test]
async fn rtm_010_an_ordinary_update_is_not_a_correction() {
    let x = ExecWorld::new();
    let (agents, h) = x.running(&["worker"]).await;
    let a = agents[0].id;
    x.apply_many(2, vec![support::exec::network_change("worker")])
        .await;
    within(FIVE_S, "the planned update ends", async || {
        h.enqueue(QueueKey::Agent(a));
        x.runtime.inner.tick();
        !ids(&x, M::UpdatePolicy).is_empty()
            && x.open_ops()
                .await
                .iter()
                .all(|o| o.kind != fort_store::types::OpKind::UpdatePolicy)
    })
    .await;
    assert!(corrections(&x).is_empty(), "{:?}", corrections(&x));
}

// contract: RTM-010 (an update that corrected drift and loaded keeps its completion when its
// `drift_corrected` append fails and a newer revision then replaces its own: the record is
// still written once, for this op, and the op succeeds; it is never abandoned as lost)
#[tokio::test]
async fn rtm_010_completed_correction_retained_across_new_revision() {
    let mut x = ExecWorld::new();
    let ledger = Arc::new(LedgerFault::new(x.ledger.clone(), "drift_corrected"));
    x.w.deps.ledger = ledger.clone();
    ledger.fail(true);
    let (agents, h) = x.running(&["worker"]).await;
    let a = agents[0].id;
    let sbx = x.live(a).await;
    let s = sref(&sbx);
    x.runtime.inner.oob_update_policy(&s, "sha256:oob").unwrap();
    within(FIVE_S, "the correction's append is tried", async || {
        x.runtime.inner.tick();
        h.enqueue(QueueKey::Agent(a));
        !ledger.attempts().is_empty()
    })
    .await;
    let update = *ids(&x, M::UpdatePolicy).last().unwrap();
    assert_eq!(state(&x, update).await, OpState::Issued);
    // Another revision takes the latest place before the append is retried.
    x.runtime
        .inner
        .oob_update_policy(&s, "sha256:later")
        .unwrap();
    x.runtime.inner.tick();
    ledger.fail(false);
    within(FIVE_S, "the completed update ends", async || {
        h.enqueue(QueueKey::Agent(a));
        state(&x, update).await != OpState::Issued
    })
    .await;
    assert_eq!(
        state(&x, update).await,
        OpState::Succeeded,
        "never abandoned as lost"
    );
    let done: Vec<_> = corrections(&x)
        .into_iter()
        .filter(|c| c.op_id == update)
        .collect();
    assert_eq!(done.len(), 1, "{done:?}");
    assert_eq!(done[0].sandbox_id, sbx.sandbox_id);
}

/// The detections waiting in the store's outbox.
async fn kept(x: &ExecWorld) -> Vec<fort_core::ledger::payload::DriftDetected> {
    use fort_store::repos::LedgerOutboxRepo as _;
    let rows = x.w.store.pending(500).await.unwrap();
    rows.into_iter()
        .filter_map(|r| match r.draft.body() {
            EntryBody::DriftDetected(d) => Some(d.clone()),
            _ => None,
        })
        .collect()
}

/// The drainer (the ledger writer's, in fortd): every outbox row onto the ledger, then deleted.
async fn drain(x: &ExecWorld) {
    use fort_core::ledger::DurableSink as _;
    use fort_store::repos::LedgerOutboxRepo as _;
    let rows = x.w.store.pending(500).await.unwrap();
    for r in &rows {
        let rec = r.draft.clone().into_record(None);
        x.ledger.record_durable(rec, FIVE_S).await.unwrap();
    }
    let ids: Vec<_> = rows.iter().map(|r| r.id).collect();
    x.w.store.delete(&ids).await.unwrap();
}

// contract: RTM-010
// contract: LED-017 (a detection is kept in the `state.db` outbox before anything that can be
// cancelled: nothing corrects it while its delivery is in progress, and a restart during that
// delivery, with the drift since changed, still lands it exactly once)
#[tokio::test]
async fn rtm_010_detection_kept_across_a_restart_during_delivery() {
    let mut x = ExecWorld::new();
    // No drainer runs yet, and a direct append would hang: the delivery stays in progress.
    let ledger = Arc::new(LedgerFault::new(x.ledger.clone(), "drift_detected"));
    ledger.hold(true);
    x.w.deps.ledger = ledger.clone();
    x.w.deps.outbox = x.w.store.clone();
    let (agents, h) = x.running(&["worker"]).await;
    let a = agents[0].id;
    let sandbox = sref(&x.live(a).await);
    x.runtime
        .inner
        .oob_update_policy(&sandbox, "sha256:oob")
        .unwrap();
    within(FIVE_S, "the detection is kept", async || {
        x.runtime.inner.tick();
        h.enqueue(QueueKey::Agent(a));
        !kept(&x).await.is_empty()
    })
    .await;
    let first = kept(&x).await.remove(0);
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    assert!(
        ids(&x, M::UpdatePolicy).is_empty(),
        "no correction while it waits"
    );
    x.prepare_restart(h).await;
    // Meanwhile the drift changes: the first observation can never be made again.
    x.runtime
        .inner
        .oob_update_policy(&sandbox, "sha256:later")
        .unwrap();
    x.runtime.inner.tick();
    let h = x.spawn();
    within(FIVE_S, "the correction runs once it landed", async || {
        drain(&x).await;
        h.enqueue(QueueKey::Agent(a));
        x.runtime.inner.tick();
        !ids(&x, M::UpdatePolicy).is_empty()
    })
    .await;
    let landed = x
        .ledger
        .records()
        .iter()
        .filter(|r| matches!(r.body(), EntryBody::DriftDetected(seen) if *seen == first))
        .count();
    assert_eq!(landed, 1, "the kept record lands exactly once");
}

// contract: RTM-010
// contract: LED-017 (a ledger whose append commits but answers after its timeout never makes a
// second copy: the reconciler never appends a detection itself, the drainer does, once)
#[tokio::test]
async fn rtm_010_a_late_ledger_ack_leaves_one_detection() {
    let mut x = ExecWorld::new();
    let ledger = Arc::new(LedgerFault::new(x.ledger.clone(), "drift_detected"));
    ledger.commit_then_timeout(true);
    x.w.deps.ledger = ledger.clone();
    let (agents, h) = x.running(&["worker"]).await;
    let a = agents[0].id;
    let sandbox = sref(&x.live(a).await);
    x.runtime
        .inner
        .oob_update_policy(&sandbox, "sha256:oob")
        .unwrap();
    within(FIVE_S, "the correction runs", async || {
        x.runtime.inner.tick();
        h.enqueue(QueueKey::Agent(a));
        !ids(&x, M::UpdatePolicy).is_empty()
    })
    .await;
    let copies = x
        .ledger
        .records()
        .iter()
        .filter(|r| matches!(r.body(), EntryBody::DriftDetected(_)))
        .count();
    assert_eq!(copies, 1, "one detection, one record");
}

// contract: RTM-010 (a correction retried after a new apply carries the identity its update
// completed under, its op, generation and bundle, never the later bundle's; the card's
// `rtm_010_correction_bound_to_generation_and_op`)
#[tokio::test]
async fn rtm_010_correction_keeps_the_bundle_its_update_completed_under() {
    let mut x = ExecWorld::new();
    let ledger = Arc::new(LedgerFault::new(x.ledger.clone(), "drift_corrected"));
    x.w.deps.ledger = ledger.clone();
    ledger.fail(true);
    let (agents, h) = x.running(&["worker"]).await;
    let a = agents[0].id;
    let sandbox = sref(&x.live(a).await);
    let before = x.row(a).await.bundle_hash;
    let generation = x.live(a).await.generation;
    x.runtime
        .inner
        .oob_update_policy(&sandbox, "sha256:oob")
        .unwrap();
    within(FIVE_S, "the correction's append is tried", async || {
        x.runtime.inner.tick();
        h.enqueue(QueueKey::Agent(a));
        !ledger.attempts().is_empty()
    })
    .await;
    let update = *ids(&x, M::UpdatePolicy).last().unwrap();
    // A new bundle is applied before the append is retried.
    x.apply_many(2, vec![support::exec::network_change("worker")])
        .await;
    assert_ne!(x.row(a).await.bundle_hash, before);
    ledger.fail(false);
    within(FIVE_S, "the correction lands", async || {
        h.enqueue(QueueKey::Agent(a));
        x.runtime.inner.tick();
        corrections(&x).iter().any(|c| c.op_id == update)
    })
    .await;
    let done: Vec<_> = corrections(&x)
        .into_iter()
        .filter(|c| c.op_id == update)
        .collect();
    assert_eq!(done.len(), 1, "{done:?}");
    assert_eq!(done[0].bundle_hash, before, "the bundle it completed under");
    assert_eq!(
        done[0].generation, generation,
        "the generation it completed under"
    );
}

// contract: RTM-010
// contract: LED-017 (the same with the drift unchanged after the restart: the episode waiting in
// the outbox is restored first, so it is never recorded a second time)
#[tokio::test]
async fn rtm_010_unchanged_drift_after_restart_is_recorded_once() {
    let mut x = ExecWorld::new();
    let ledger = Arc::new(LedgerFault::new(x.ledger.clone(), "drift_detected"));
    x.w.deps.ledger = ledger.clone();
    x.w.deps.outbox = x.w.store.clone();
    let (agents, h) = x.running(&["worker"]).await;
    let a = agents[0].id;
    let sandbox = sref(&x.live(a).await);
    ledger.fail(true);
    x.runtime
        .inner
        .oob_update_policy(&sandbox, "sha256:oob")
        .unwrap();
    within(FIVE_S, "the refused detection is kept", async || {
        x.runtime.inner.tick();
        h.enqueue(QueueKey::Agent(a));
        !kept(&x).await.is_empty()
    })
    .await;
    let first = kept(&x).await.remove(0);
    x.prepare_restart(h).await;
    ledger.fail(false);
    let h = x.spawn();
    // Passes over the unchanged drift run before the drainer does.
    for _ in 0..5 {
        h.enqueue(QueueKey::Agent(a));
        x.runtime.inner.tick();
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    drain(&x).await;
    within(FIVE_S, "the correction runs once it landed", async || {
        h.enqueue(QueueKey::Agent(a));
        x.runtime.inner.tick();
        !ids(&x, M::UpdatePolicy).is_empty()
    })
    .await;
    let landed = x
        .ledger
        .records()
        .iter()
        .filter(|r| {
            matches!(r.body(), EntryBody::DriftDetected(seen)
                if seen.drift == first.drift && seen.observed == first.observed)
        })
        .count();
    assert_eq!(landed, 1, "one episode, one record");
}

// contract: RTM-010
// contract: LED-017 (rule (c): the same when the drainer has already landed the kept record
// before the first pass after the restart, as fortd's ledger writer starts first: the episode
// is restored from the ledger, so the unchanged drift is still recorded once)
#[tokio::test]
async fn rtm_010_unchanged_drift_drained_before_the_restart_pass_is_recorded_once() {
    let mut x = ExecWorld::new();
    let ledger = Arc::new(LedgerFault::new(x.ledger.clone(), "drift_detected"));
    x.w.deps.ledger = ledger.clone();
    x.w.deps.outbox = x.w.store.clone();
    let (agents, h) = x.running(&["worker"]).await;
    let a = agents[0].id;
    let sandbox = sref(&x.live(a).await);
    ledger.fail(true);
    x.runtime
        .inner
        .oob_update_policy(&sandbox, "sha256:oob")
        .unwrap();
    within(FIVE_S, "the refused detection is kept", async || {
        x.runtime.inner.tick();
        h.enqueue(QueueKey::Agent(a));
        !kept(&x).await.is_empty()
    })
    .await;
    let first = kept(&x).await.remove(0);
    x.prepare_restart(h).await;
    ledger.fail(false);
    drain(&x).await;
    let h = x.spawn();
    within(FIVE_S, "the correction runs", async || {
        h.enqueue(QueueKey::Agent(a));
        x.runtime.inner.tick();
        !ids(&x, M::UpdatePolicy).is_empty()
    })
    .await;
    let landed = x
        .ledger
        .records()
        .iter()
        .filter(|r| {
            matches!(r.body(), EntryBody::DriftDetected(seen)
                if seen.drift == first.drift && seen.observed == first.observed)
        })
        .count();
    assert_eq!(landed, 1, "one episode, one record");
}
