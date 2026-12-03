//! The start-up probe cleanup after failures and crashes (M08e2c; R97, R101, RTM-011, SPA-457):
//! a failing attempt is recorded and retried in the background, a delete result that could not
//! be written is written before anything else goes, and a create or delete cut short by a crash
//! is settled by the next cleanup.

// Test helpers panic on failure; the no-panic rule covers production paths (engineering-standards §5).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::too_many_lines,
    clippy::indexing_slicing,
    clippy::many_single_char_names
)]

mod support;

use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use fort_core::ledger::StreamRef;
use fort_core::ledger::payload::{EntryBody, SandboxDeleteOutcome};
use fort_testkit::RuntimeMethod as M;
use support::exec::{ExecWorld, FIVE_S, within};
use support::faults::Step;
use support::ledger_fault::LedgerFault;
use support::probe_cleanup::{failures, leftover, rows_remain, startup};
use support::probe_world::ProbeWorld;

fn position(kinds: &[String], kind: &str) -> usize {
    kinds
        .iter()
        .position(|k| k == kind)
        .unwrap_or_else(|| panic!("{kind} not in {kinds:?}"))
}

#[tokio::test(start_paused = true)]
async fn probe_cleanup_failure_retries() {
    // contract: R97
    // contract: R101
    let (w, _) = leftover(ExecWorld::new(), &[(1, &["probe-a"])]).await;
    w.host.refuse_removal.store(true, Ordering::SeqCst);
    // The first attempt fails after the sandbox is gone: it is recorded, start-up goes on.
    assert_eq!(startup(&w).await, 0);
    let first = failures(&w);
    assert_eq!(first.len(), 1, "{first:?}");
    assert_eq!(
        (first[0].0, first[0].2.clone()),
        (1, vec![w.probe_id.to_string()])
    );
    assert_eq!(rows_remain(&w).await, 1, "the rows stay while it fails");
    let h = w.x.spawn();
    // A background retry follows, and records each failure.
    tokio::time::sleep(Duration::from_secs(31)).await;
    within(
        FIVE_S,
        "the second failed attempt is recorded",
        async || failures(&w).len() == 2,
    )
    .await;
    assert_eq!(failures(&w)[1].0, 2);
    // Once the container can go, a later retry cleans the run and stops retrying.
    w.host.refuse_removal.store(false, Ordering::SeqCst);
    tokio::time::sleep(Duration::from_secs(61)).await;
    within(FIVE_S, "the retry cleans the run", async || {
        rows_remain(&w).await == 0
    })
    .await;
    assert_eq!(failures(&w).len(), 2, "a success records nothing");
    assert_eq!(w.host.removed.lock().unwrap().len(), 1);
    drop(h);
}

#[tokio::test]
async fn rtm_011_probe_delete_result_retried_before_replacement() {
    // contract: RTM-011
    // SPA-457: a sandbox_deleted result that could not be written is written, durably, before the
    // op closes, the container goes or the rows are removed, across a restart, and the sandbox is
    // not deleted a second time.
    let mut x = ExecWorld::new();
    let ledger = Arc::new(LedgerFault::new(x.ledger.clone(), "sandbox_deleted"));
    x.w.deps.ledger = ledger.clone();
    let (mut w, _) = leftover(x, &[(1, &["probe-a"])]).await;
    let agent = w.agent("probe-a");
    ledger.fail(true);
    assert_eq!(startup(&w).await, 0);
    assert!(w.live("probe-a").await.is_none(), "the sandbox is gone");
    assert_eq!(w.x.runtime.entered(M::Delete).len(), 1);
    assert_eq!(w.x.open_ops().await.len(), 1, "the delete op stays open");
    assert!(w.host.removed.lock().unwrap().is_empty());
    assert_eq!(rows_remain(&w).await, 1);
    // A restart; the ledger is back.
    let h = w.x.spawn();
    w.crash(h).await;
    w.control_ready().await;
    ledger.fail(false);
    assert_eq!(startup(&w).await, 1);
    let results: Vec<_> =
        w.x.bodies(StreamRef::Agent(agent.id))
            .into_iter()
            .filter_map(|b| match b {
                EntryBody::SandboxDeleted(d) => Some(d.outcome),
                _ => None,
            })
            .collect();
    assert_eq!(results, vec![SandboxDeleteOutcome::AlreadyAbsent]);
    assert_eq!(
        w.x.runtime.entered(M::Delete).len(),
        1,
        "never deleted twice"
    );
    assert!(w.x.open_ops().await.is_empty());
    assert_eq!(*w.host.rows_at_removal.lock().unwrap(), vec![true]);
    assert_eq!(rows_remain(&w).await, 0);
}

#[tokio::test]
async fn rtm_011_probe_create_cancelled_settles() {
    // contract: RTM-011
    // (a) The sandbox came up but its link was never written: the cleanup finds it by name,
    // links and deletes it.
    let w = ProbeWorld::new(ExecWorld::flaky(), 1, &["probe-a"]).await;
    let h = w.start().await;
    w.x.faults().fail_at(Step::Link, 1);
    assert!(w.deploy(&h).await.is_err());
    assert_eq!(w.x.runtime.inner.sandboxes().len(), 1);
    let mut w = w;
    w.crash(h).await;
    w.control_ready().await;
    assert_eq!(startup(&w).await, 1);
    assert!(w.x.runtime.inner.sandboxes().is_empty());
    assert!(w.x.open_ops().await.is_empty());
    assert_eq!(rows_remain(&w).await, 0);

    // (b) The create never reached the runtime: it ends failed once its window has passed.
    let w = ProbeWorld::new(ExecWorld::new(), 1, &["probe-a"]).await;
    let h = w.start().await;
    w.x.runtime.block(M::CreateAgent, None);
    let task = {
        let (h2, dep) = (h.clone(), w.deployment());
        tokio::spawn(async move { h2.deploy_probe(dep, Instant::now() + FIVE_S).await })
    };
    w.x.held(M::CreateAgent, 1).await;
    task.abort();
    let mut w = w;
    w.crash(h).await;
    w.x.runtime.release(M::CreateAgent, None);
    w.control_ready().await;
    assert_eq!(startup(&w).await, 0, "unresolved inside its window");
    assert_eq!(rows_remain(&w).await, 1);
    w.x.advance(Duration::from_mins(6));
    assert_eq!(startup(&w).await, 1);
    assert!(
        w.x.kinds(w.agent("probe-a").id)
            .iter()
            .any(|k| k == "deploy_failed")
    );
    assert!(w.x.open_ops().await.is_empty());
    assert_eq!(rows_remain(&w).await, 0);
}

#[tokio::test]
async fn rtm_011_probe_delete_cancelled_settles() {
    // contract: RTM-011
    let (mut w, _) = leftover(ExecWorld::new(), &[(1, &["probe-a"])]).await;
    // A first process was cut short inside the delete call: the op is open, the sandbox stays.
    let h = w.x.spawn();
    tokio::time::timeout(FIVE_S, w.x.w.deps.control.ready())
        .await
        .unwrap()
        .unwrap();
    let key = w.x.sandbox_key(w.agent("probe-a").id).await;
    w.x.runtime.block(M::Delete, Some(&key));
    let task = {
        let (h2, ids) = (h.clone(), w.ids.clone());
        tokio::spawn(async move { h2.remove_probe(&ids).await })
    };
    w.x.held(M::Delete, 1).await;
    task.abort();
    w.crash(h).await;
    w.x.runtime.release(M::Delete, Some(&key));
    w.control_ready().await;
    assert_eq!(
        w.x.open_ops().await.len(),
        1,
        "the cancelled delete is open"
    );
    assert_eq!(startup(&w).await, 1);
    assert!(w.x.runtime.inner.sandboxes().is_empty());
    assert!(w.x.open_ops().await.is_empty());
    assert_eq!(rows_remain(&w).await, 0);
}

#[tokio::test]
async fn rtm_011_probe_linked_create_without_result_recovered() {
    // contract: RTM-011
    // The restart case: fortd stopped between the link and the finalization. The start-up
    // cleanup writes `deploy_failed {removed_before_ready}` before the delete, and the rows go
    // last.
    let mut x = ExecWorld::new();
    let ledger = Arc::new(LedgerFault::new(x.ledger.clone(), "deployed"));
    x.w.deps.ledger = ledger.clone();
    let mut w = ProbeWorld::new(x, 1, &["probe-a"]).await;
    let h = w.start().await;
    ledger.fail(true);
    assert!(w.deploy(&h).await.is_err());
    w.crash(h).await;
    w.control_ready().await;
    ledger.fail(false);
    assert_eq!(startup(&w).await, 1);
    let kinds = w.x.kinds(w.agent("probe-a").id);
    assert!(
        position(&kinds, "deploy_failed") < position(&kinds, "sandbox_deleted"),
        "{kinds:?}"
    );
    assert_eq!(*w.host.rows_at_removal.lock().unwrap(), vec![true]);
    assert!(w.x.runtime.inner.sandboxes().is_empty());
    assert_eq!(rows_remain(&w).await, 0);
}
