//! Sweep 3 of M08e2c: the Delete's `attempt` journal write is awaited between the identity check
//! and the name-only runtime call, so a stall there leaves a window in which the sandbox can be
//! replaced or relabelled. The identity is read again after the attempt write, right before the
//! call, and a mismatch or an unreadable answer sends nothing.

// Test helpers panic on failure; the no-panic rule covers production paths (engineering-standards §5).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::too_many_lines,
    clippy::indexing_slicing
)]

mod support;

use std::sync::Arc;
use std::time::Duration;

use fort_core::runtime::RuntimeError;
use fort_reconciler::Handle;
use fort_store::types::OpKind;
use fort_testkit::RuntimeMethod as M;
use support::exec::{ExecWorld, FIVE_S};
use support::faults::Step;
use support::ledger_fault::LedgerFault;
use support::probe_cleanup::rows_remain;
use support::probe_replace::{Swap, replace};
use support::probe_world::ProbeWorld;

async fn deployed() -> (ProbeWorld, Handle) {
    let w = ProbeWorld::new(ExecWorld::flaky(), 1, &["probe-a"]).await;
    let h = w.start().await;
    w.deploy(&h).await.unwrap();
    (w, h)
}

fn deletes(w: &ProbeWorld) -> usize {
    w.x.log
        .write_methods()
        .iter()
        .filter(|m| **m == M::Delete)
        .count()
}

async fn open_deletes(w: &ProbeWorld) -> usize {
    w.x.open_ops()
        .await
        .iter()
        .filter(|o| o.kind == OpKind::DeleteSandbox)
        .count()
}

/// Runs `remove_probe` with the Delete's attempt write held; `during` runs while it is held (the
/// sandbox changing under the name), then the write is released. Returns the removal's result.
async fn removal_held(
    w: &ProbeWorld,
    h: &Handle,
    during: impl AsyncFnOnce(),
) -> Result<(), fort_reconciler::ReconcileError> {
    let (entered, release) = w.x.faults().pause_journal(Step::Attempt);
    let (result, ()) = tokio::join!(h.remove_probe(&w.ids), async {
        // Resolves once the delete's attempt write has arrived at the barrier.
        tokio::time::timeout(FIVE_S, entered)
            .await
            .expect("the delete's attempt write is held")
            .unwrap();
        during().await;
        release.send(()).unwrap();
    });
    result
}

#[tokio::test]
async fn rtm_011_probe_replacement_during_the_attempt_write_is_never_deleted() {
    // contract: RTM-011
    // The identity checks before the op and after its intent both saw the original; another
    // sandbox takes the name while the attempt write is held.
    let (w, h) = deployed().await;
    let original = w.live("probe-a").await.unwrap();
    let mut replacement = None;
    let r = removal_held(&w, &h, async || {
        replacement = Some(replace(&w, "probe-a", Swap::OtherId).await);
    })
    .await;
    assert!(r.is_err(), "the removal is refused");
    assert_eq!(deletes(&w), 0, "no Delete reached the replacement");
    let kept = replacement.unwrap().sandbox.id;
    assert!(
        w.x.runtime
            .inner
            .sandboxes()
            .iter()
            .any(|o| o.sandbox.id == kept),
        "the replacement is kept"
    );
    assert!(w.live("probe-a").await.is_none(), "the old mapping ended");
    assert_eq!(open_deletes(&w).await, 0, "the delete op is settled");
    assert_eq!(rows_remain(&w).await, 1, "the rows stay");
    assert_ne!(original.sandbox_id.as_str(), "replacement-sbx");
}

#[tokio::test]
async fn rtm_011_probe_relabel_during_the_attempt_write_is_never_deleted() {
    // contract: RTM-011
    // The mapped sandbox itself stops carrying this run's label while the write is held.
    let (w, h) = deployed().await;
    let r = removal_held(&w, &h, async || {
        *w.label.lock().unwrap() = Some("not-a-run".to_owned());
    })
    .await;
    assert!(r.is_err(), "the removal is refused");
    assert_eq!(deletes(&w), 0, "no Delete was sent");
    assert!(w.live("probe-a").await.is_some(), "the mapping is kept");
    assert_eq!(open_deletes(&w).await, 0, "the unsent attempt is closed");
    assert_eq!(w.x.runtime.inner.sandboxes().len(), 1, "the sandbox stays");
    assert_eq!(rows_remain(&w).await, 1, "the rows stay");
}

#[tokio::test]
async fn rtm_011_probe_unreadable_recheck_never_deletes() {
    // contract: RTM-011
    // The read right before the call fails: the outcome is unknown, so nothing is sent. Every
    // read fails from here on (the enforcer reads the same sandbox in the background, and a
    // single scripted failure could be taken by it instead), so the run is not cleaned up here.
    let (w, h) = deployed().await;
    let r = removal_held(&w, &h, async || {
        let unavailable = RuntimeError::Unavailable {
            retry_after: Duration::ZERO,
        };
        w.x.runtime
            .inner
            .fail_next(M::GetAgent, unavailable, 10_000);
    })
    .await;
    assert!(r.is_err(), "an unknown identity refuses the removal");
    assert_eq!(deletes(&w), 0, "no Delete was sent");
    assert!(w.live("probe-a").await.is_some(), "the mapping is kept");
    assert_eq!(open_deletes(&w).await, 0, "the unsent attempt is closed");
    assert_eq!(w.x.runtime.inner.sandboxes().len(), 1, "the sandbox stays");
    assert_eq!(rows_remain(&w).await, 1, "the rows stay");
}

#[tokio::test]
async fn rtm_011_a_closed_unsent_delete_does_not_repeat_the_create_result() {
    // contract: RTM-011 (the create's `deploy_failed {removed_before_ready}` is written once per
    // create op, also when round 1 wrote it and ended with no Delete open: the abandoned unsent
    // op is closed, so only the stream itself says the result is there)
    let mut x = ExecWorld::flaky();
    let ledger = Arc::new(LedgerFault::new(x.ledger.clone(), "deployed"));
    x.w.deps.ledger = ledger.clone();
    let w = ProbeWorld::new(x, 1, &["probe-a"]).await;
    let h = w.start().await;
    // The deploy links the sandbox but never records its policy.
    ledger.fail(true);
    assert!(w.deploy(&h).await.is_err());
    ledger.fail(false);
    // Round 1: the sandbox stops carrying the run's label while the attempt write is held, so
    // the Delete is never sent and its op is abandoned, after the create's result was written.
    let r = removal_held(&w, &h, async || {
        *w.label.lock().unwrap() = Some("not-a-run".to_owned());
    })
    .await;
    assert!(r.is_err(), "the removal is refused");
    assert_eq!(open_deletes(&w).await, 0, "no Delete is left open");
    let failed = || {
        w.x.kinds(w.agent("probe-a").id)
            .iter()
            .filter(|k| *k == "deploy_failed")
            .count()
    };
    assert_eq!(failed(), 1, "round 1 wrote the result");
    // Round 2, label back: the removal goes through and does not write it again.
    *w.label.lock().unwrap() = None;
    h.remove_probe(&w.ids).await.unwrap();
    assert_eq!(failed(), 1, "the create's result is on the stream once");
    assert!(w.x.runtime.inner.sandboxes().is_empty());
}
