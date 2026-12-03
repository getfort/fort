//! A probe sandbox whose Delete outlasts one wait (M18d run 10): the gateway refuses a second
//! Delete of a name whose first is still running (`FAILED_PRECONDITION`), which is a deletion in
//! progress and not a failed removal; and a sandbox still there after one wait is tried again
//! within the same removal.

// Test helpers panic on failure; the no-panic rule covers production paths (engineering-standards §5).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod support;

use std::sync::Arc;
use std::time::Duration;

use fort_config::ConfigDuration;
use fort_core::ledger::StreamRef;
use fort_core::ledger::payload::{EntryBody, SandboxDeleteOutcome};
use fort_core::runtime::{RejectReason, RuntimeError};
use fort_testkit::{LedgerReader, RuntimeMethod as M};
use support::exec::ExecWorld;
use support::faults::sref;
use support::ledger_fault::LedgerFault;
use support::probe_world::ProbeWorld;

/// A world whose delete observation gives up after 400 ms.
fn quick(mut x: ExecWorld) -> ExecWorld {
    x.w.deps.config.delete_wait_timeout = ConfigDuration::from_millis(400);
    x
}

fn refused_precondition() -> RuntimeError {
    RuntimeError::Rejected {
        reason: RejectReason {
            code: "FAILED_PRECONDITION".to_owned(),
            message: "already being deleted".to_owned(),
        },
    }
}

async fn deployed(n: u8, names: &[&str]) -> (ProbeWorld, fort_reconciler::Handle) {
    let w = ProbeWorld::new(quick(ExecWorld::new()), n, names).await;
    let h = w.start().await;
    w.deploy(&h).await.unwrap();
    (w, h)
}

fn deleted_outcome(w: &ProbeWorld, name: &str) -> SandboxDeleteOutcome {
    w.x.bodies(StreamRef::Agent(w.agent(name).id))
        .into_iter()
        .find_map(|b| match b {
            EntryBody::SandboxDeleted(d) => Some(d.outcome),
            _ => None,
        })
        .expect("sandbox_deleted")
}

#[tokio::test]
async fn rtm_011_a_refused_probe_delete_is_a_deletion_in_progress() {
    // contract: RTM-011 (a Delete the gateway refuses because the earlier one is still running is
    // observed until the sandbox is gone; it never fails the removal by itself)
    let (w, h) = deployed(1, &["probe-a"]).await;
    let sbx = w.live("probe-a").await.unwrap();
    w.x.runtime
        .inner
        .fail_next(M::Delete, refused_precondition(), 1);
    // The earlier Delete finishes while the removal waits.
    let finish = async {
        tokio::time::sleep(Duration::from_millis(150)).await;
        w.x.runtime.inner.oob_delete(&sref(&sbx)).unwrap();
    };
    let (removed, ()) = tokio::join!(h.remove_probe(&w.ids), finish);
    removed.unwrap();
    assert!(w.live("probe-a").await.is_none());
    assert!(w.x.open_ops().await.is_empty(), "no delete op is left open");
    assert_eq!(
        deleted_outcome(&w, "probe-a"),
        SandboxDeleteOutcome::AcceptedGone
    );
    assert_eq!(w.host.removed.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn rtm_011_a_refused_probe_delete_of_a_sandbox_that_stays_ends_at_the_deadline() {
    // contract: RTM-011 (the refusal is not taken as success: a sandbox that never goes keeps
    // the run's rows and the removal fails closed, as for an accepted delete)
    let (w, h) = deployed(1, &["probe-a"]).await;
    w.x.runtime
        .inner
        .fail_next(M::Delete, refused_precondition(), 10_000);
    let err = h.remove_probe(&w.ids).await.unwrap_err();
    assert!(
        !matches!(err, fort_reconciler::ReconcileError::Runtime(_)),
        "the refusal itself is not the failure: {err}"
    );
    assert!(w.live("probe-a").await.is_some(), "the mapping is kept");
    assert_eq!(w.host.removed.lock().unwrap().len(), 0);
}

#[tokio::test]
async fn rtm_011_probe_removal_tries_again_when_a_delete_outlasts_one_wait() {
    // contract: RTM-011 (a delete that finishes after the first 400 ms wait is picked up by the
    // next round of the same removal, not left to the next start)
    let (w, h) = deployed(1, &["probe-a"]).await;
    let key = w.x.sandbox_key(w.agent("probe-a").id).await;
    w.x.runtime.accept_deletes(&key);
    let finish = async {
        tokio::time::sleep(Duration::from_millis(550)).await;
        w.x.runtime.finish_deletes();
    };
    let (removed, ()) = tokio::join!(h.remove_probe(&w.ids), finish);
    removed.unwrap();
    assert!(w.live("probe-a").await.is_none());
    assert!(
        w.x.open_ops().await.is_empty(),
        "every round's op ended with the sandbox"
    );
    assert_eq!(w.host.removed.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn rtm_011_each_probe_agent_has_its_own_delete_wait() {
    // contract: RTM-011 (a slow first sandbox leaves the second its whole wait: the 400 ms is
    // per agent, not shared by the run)
    let (w, h) = deployed(1, &["probe-a", "probe-b"]).await;
    for name in ["probe-a", "probe-b"] {
        let key = w.x.sandbox_key(w.agent(name).id).await;
        w.x.runtime.accept_deletes(&key);
    }
    // `probe-a` goes at 300 ms and `probe-b` only 300 ms after that, past the 400 ms a shared
    // deadline would allow from the start.
    let finish = async {
        tokio::time::sleep(Duration::from_millis(300)).await;
        let a = w.x.sandbox_key(w.agent("probe-a").id).await;
        w.x.runtime.finish_delete_of(&a);
        tokio::time::sleep(Duration::from_millis(300)).await;
        w.x.runtime.finish_deletes();
    };
    let (removed, ()) = tokio::join!(h.remove_probe(&w.ids), finish);
    removed.unwrap();
    assert!(w.x.runtime.inner.sandboxes().is_empty());
}

#[tokio::test]
async fn rtm_011_a_never_finalized_probe_records_its_create_result_once_over_two_rounds() {
    // contract: RTM-011 (the create's `deploy_failed {removed_before_ready}` is written once per
    // create op, not again by the second round of the same removal)
    let mut x = quick(ExecWorld::new());
    let ledger = Arc::new(LedgerFault::new(x.ledger.clone(), "deployed"));
    x.w.deps.ledger = ledger.clone();
    let w = ProbeWorld::new(x, 1, &["probe-a"]).await;
    let h = w.start().await;
    // The deploy links the sandbox but never records its policy.
    ledger.fail(true);
    assert!(w.deploy(&h).await.is_err());
    ledger.fail(false);
    let key = w.x.sandbox_key(w.agent("probe-a").id).await;
    w.x.runtime.accept_deletes(&key);
    // The sandbox goes only after the first 400 ms round: a second round is needed.
    let finish = async {
        tokio::time::sleep(Duration::from_millis(550)).await;
        w.x.runtime.finish_deletes();
    };
    let (removed, ()) = tokio::join!(h.remove_probe(&w.ids), finish);
    removed.unwrap();
    let kinds = w.x.kinds(w.agent("probe-a").id);
    let failed = kinds.iter().filter(|k| *k == "deploy_failed").count();
    assert_eq!(failed, 1, "{kinds:?}");
}

#[tokio::test]
async fn rtm_011_an_unreadable_ledger_sends_no_delete() {
    // contract: RTM-011 (fail closed: the removal of a never-finalized probe must know whether the
    // create's result is on the stream; a ledger read that fails sends no Delete and writes no
    // result, and a later removal goes through)
    let mut x = quick(ExecWorld::new());
    let ledger = Arc::new(LedgerFault::new(x.ledger.clone(), "deployed"));
    x.w.deps.ledger = ledger.clone();
    let reader = Arc::new(LedgerReader::new(x.ledger.clone()));
    x.w.deps.ledger_read = reader.clone();
    let w = ProbeWorld::new(x, 1, &["probe-a"]).await;
    let h = w.start().await;
    ledger.fail(true);
    assert!(w.deploy(&h).await.is_err());
    ledger.fail(false);
    reader.set_down(true);
    assert!(h.remove_probe(&w.ids).await.is_err());
    let writes = w.x.log.write_methods();
    assert!(
        !writes.contains(&M::Delete),
        "no Delete was sent: {writes:?}"
    );
    let kinds = w.x.kinds(w.agent("probe-a").id);
    assert!(!kinds.iter().any(|k| k == "deploy_failed"), "{kinds:?}");
    assert!(w.live("probe-a").await.is_some(), "the mapping is kept");
    reader.set_down(false);
    h.remove_probe(&w.ids).await.unwrap();
    assert!(w.x.runtime.inner.sandboxes().is_empty());
}

#[tokio::test]
async fn spa_620_an_uncertain_probe_delete_is_a_deletion_in_progress() {
    // contract: RTM-011 (an uncertain answer, `Timeout`, is read as the refusal above is: the
    // Delete was admitted, so it is observed until the sandbox is gone)
    let (w, h) = deployed(1, &["probe-a"]).await;
    let sbx = w.live("probe-a").await.unwrap();
    w.x.runtime
        .inner
        .fail_next(M::Delete, RuntimeError::Timeout, 1);
    let finish = async {
        tokio::time::sleep(Duration::from_millis(150)).await;
        w.x.runtime.inner.oob_delete(&sref(&sbx)).unwrap();
    };
    let (removed, ()) = tokio::join!(h.remove_probe(&w.ids), finish);
    removed.unwrap();
    assert!(w.live("probe-a").await.is_none());
    assert!(w.x.open_ops().await.is_empty(), "no delete op is left open");
    assert_eq!(
        deleted_outcome(&w, "probe-a"),
        SandboxDeleteOutcome::AcceptedGone
    );
}
