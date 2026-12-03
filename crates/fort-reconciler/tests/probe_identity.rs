//! The probe flows act on the sandbox they mapped, never on whatever now has its name (M08e2c
//! sweep, same family as #191's last rounds): OpenShell deletes and reads by workspace and name,
//! so a same-name replacement must never be deleted, finalized as the old run, or recorded as it,
//! and the absolute deploy deadline bounds the whole deployment.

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
use std::time::{Duration, Instant};

use fort_config::ConfigDuration;
use fort_core::ledger::StreamRef;
use fort_core::ledger::payload::{EntryBody, SandboxDeleteOutcome};
use fort_core::runtime::{Runtime, RuntimeError, WorkspaceRef};
use fort_reconciler::{Handle, ReconcileError};
use fort_store::types::OpKind;
use fort_testkit::RuntimeMethod as M;
use support::exec::{Event, ExecWorld, FIVE_S, within};
use support::ledger_fault::LedgerFault;
use support::probe_cleanup::{failures, leftover, rows_remain, startup};
use support::probe_replace::{Swap, replace};
use support::probe_world::ProbeWorld;

const ALL: [Swap; 4] = [
    Swap::OtherId,
    Swap::WrongGeneration,
    Swap::OtherAgent,
    Swap::NoRunLabel,
];

fn quick(mut x: ExecWorld) -> ExecWorld {
    x.w.deps.config.delete_wait_timeout = ConfigDuration::from_millis(400);
    x.w.deps.config.backoff_initial = ConfigDuration::from_millis(10);
    x
}

async fn deployed(x: ExecWorld) -> (ProbeWorld, Handle) {
    let w = ProbeWorld::new(x, 1, &["probe-a"]).await;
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

fn removed(w: &ProbeWorld) -> usize {
    w.host.removed.lock().unwrap().len()
}

fn present(w: &ProbeWorld, id: Option<&fort_core::SandboxId>) -> bool {
    w.x.runtime
        .inner
        .sandboxes()
        .iter()
        .any(|o| o.sandbox.id.as_ref() == id)
}

fn outcomes(w: &ProbeWorld) -> Vec<SandboxDeleteOutcome> {
    w.x.bodies(StreamRef::Agent(w.agent("probe-a").id))
        .into_iter()
        .filter_map(|b| match b {
            EntryBody::SandboxDeleted(d) => Some(d.outcome),
            _ => None,
        })
        .collect()
}

/// The old mapping is settled as gone, the replacement is untouched and the run is not finished.
async fn assert_replacement_kept(w: &ProbeWorld, original: &fort_store::types::SandboxRecord) {
    assert_eq!(deletes(w), 0, "no Delete was ever sent");
    assert!(w.live("probe-a").await.is_none(), "the old mapping ended");
    assert!(
        w.x.log
            .all()
            .contains(&Event::End(original.sandbox_id.clone())),
        "the gate ended the old sandbox"
    );
    assert_eq!(outcomes(w).len(), 1, "one result for the old sandbox");
    assert!(w.x.open_ops().await.is_empty());
    assert_eq!(
        removed(w),
        0,
        "the run is not finished: the container stays"
    );
    assert_eq!(rows_remain(w).await, 1, "the rows stay");
}

#[tokio::test]
async fn rtm_011_probe_remove_never_deletes_a_replacement() {
    // contract: RTM-011
    for how in ALL {
        let (w, h) = deployed(ExecWorld::new()).await;
        let original = w.live("probe-a").await.unwrap();
        let replacement = replace(&w, "probe-a", how).await;
        assert!(h.remove_probe(&w.ids).await.is_err(), "{how:?}");
        assert!(
            present(&w, replacement.sandbox.id.as_ref()),
            "{how:?}: kept"
        );
        assert_replacement_kept(&w, &original).await;
    }
}

#[tokio::test]
async fn rtm_011_probe_remove_does_not_delete_a_mislabelled_sandbox() {
    // contract: RTM-011
    // The mapped sandbox itself, now carrying a label that is not this run's: not ours to
    // delete, and nothing about the mapping is settled.
    for label in ["not-a-run", "01JAAAAAAAAAAAAAAAAAAAAAAA"] {
        let (w, h) = deployed(ExecWorld::new()).await;
        let sbx = w.live("probe-a").await.unwrap();
        *w.label.lock().unwrap() = Some(label.to_owned());
        assert!(h.remove_probe(&w.ids).await.is_err(), "{label}");
        assert_eq!(deletes(&w), 0, "{label}");
        assert!(w.live("probe-a").await.is_some(), "the mapping is kept");
        assert!(!w.x.log.all().contains(&Event::End(sbx.sandbox_id.clone())));
        assert_eq!(removed(&w), 0);
    }
}

#[tokio::test]
async fn rtm_011_probe_replacement_after_accepted_delete_is_kept() {
    // contract: RTM-011
    let (w, h) = deployed(quick(ExecWorld::new())).await;
    let original = w.live("probe-a").await.unwrap();
    let key = w.x.sandbox_key(w.agent("probe-a").id).await;
    w.x.runtime.accept_deletes(&key);
    let task = {
        let (ids, h2) = (w.ids.clone(), h.clone());
        tokio::spawn(async move { h2.remove_probe(&ids).await })
    };
    within(FIVE_S, "the delete is sent", async || deletes(&w) == 1).await;
    // The accepted delete took effect, and another sandbox took the name.
    let replacement = replace(&w, "probe-a", Swap::OtherId).await;
    assert!(task.await.unwrap().is_err());
    assert_eq!(deletes(&w), 1, "the replacement is never deleted");
    assert!(present(&w, replacement.sandbox.id.as_ref()));
    assert_eq!(outcomes(&w), vec![SandboxDeleteOutcome::AcceptedGone]);
    assert!(w.live("probe-a").await.is_none());
    assert!(
        w.x.log
            .all()
            .contains(&Event::End(original.sandbox_id.clone()))
    );
    assert_eq!(removed(&w), 0);
}

#[tokio::test]
async fn rtm_011_probe_settlement_retry_never_deletes_a_replacement() {
    // contract: RTM-011
    // A delete the runtime refused stays open for the executor's settlement to retry, by name;
    // once its sandbox is replaced, that retry must not delete the sandbox now holding the name.
    let (w, h) = deployed(quick(ExecWorld::new())).await;
    let refused = RuntimeError::Unavailable {
        retry_after: Duration::ZERO,
    };
    w.x.runtime.inner.fail_next(M::Delete, refused, 1);
    assert!(h.remove_probe(&w.ids).await.is_err(), "the delete failed");
    assert_eq!(deletes(&w), 1);
    assert!(
        w.x.open_ops()
            .await
            .iter()
            .any(|o| o.kind == OpKind::DeleteSandbox)
    );
    // Past `delete_wait_timeout`, a still-present sandbox is due a fresh delete op.
    w.x.advance(Duration::from_secs(10));
    let replacement = replace(&w, "probe-a", Swap::OtherId).await;
    assert!(h.remove_probe(&w.ids).await.is_err());
    assert_eq!(deletes(&w), 1, "no retry reached the replacement");
    assert!(present(&w, replacement.sandbox.id.as_ref()));
    assert!(w.x.open_ops().await.is_empty(), "the old op is settled");
    assert!(w.live("probe-a").await.is_none());
}

#[tokio::test]
async fn rtm_011_probe_cleanup_never_deletes_a_replacement() {
    // contract: RTM-011
    let (w, _) = leftover(ExecWorld::new(), &[(1, &["probe-a"])]).await;
    let original = w.live("probe-a").await.unwrap();
    let replacement = replace(&w, "probe-a", Swap::OtherId).await;
    assert_eq!(startup(&w).await, 0, "the run is not cleaned");
    assert!(
        present(&w, replacement.sandbox.id.as_ref()),
        "never deleted"
    );
    assert_replacement_kept(&w, &original).await;
    assert_eq!(failures(&w).len(), 1, "the attempt is recorded as failed");
}

/// A deploy whose sandbox never becomes ready by itself.
async fn waiting() -> (ProbeWorld, Handle) {
    let w = ProbeWorld::new(ExecWorld::new(), 1, &["probe-a"]).await;
    w.x.runtime.inner.set_ready_after(1_000);
    let h = w.start().await;
    (w, h)
}

#[tokio::test]
async fn rtm_011_probe_replacement_never_finalizes_the_old_run() {
    // contract: RTM-011
    for how in [Swap::OtherId, Swap::NoRunLabel] {
        let (w, h) = waiting().await;
        let (r, ()) = tokio::join!(w.deploy(&h), async {
            within(FIVE_S, "the sandbox is linked", async || {
                w.live("probe-a").await.is_some()
            })
            .await;
            replace(&w, "probe-a", how).await;
        });
        assert!(r.is_err(), "{how:?}: a replacement's readiness is not ours");
        let a = w.agent("probe-a");
        let kinds = w.x.kinds(a.id);
        assert!(!kinds.iter().any(|k| k == "deployed"), "{how:?}: {kinds:?}");
        let ev = w.x.log.all();
        assert!(
            !ev.iter().any(|e| matches!(e, Event::Commit { .. })),
            "{ev:#?}"
        );
        let row = w.live("probe-a").await.unwrap();
        assert!(row.policy_hash.is_empty(), "no policy was recorded");
        // A later removal settles the old mapping without touching the replacement, and then
        // finishes.
        assert!(h.remove_probe(&w.ids).await.is_err(), "{how:?}");
        h.remove_probe(&w.ids).await.unwrap();
        assert_eq!(deletes(&w), 0, "{how:?}: the replacement is never deleted");
        assert_eq!(w.x.runtime.inner.sandboxes().len(), 1);
        assert_eq!(removed(&w), 1);
    }
}

fn expired() -> Instant {
    Instant::now()
}

#[tokio::test]
async fn probe_deploy_expired_deadline_creates_nothing() {
    let w = ProbeWorld::new(ExecWorld::new(), 1, &["probe-a"]).await;
    let h = w.start().await;
    let r = h.deploy_probe(w.deployment(), expired()).await;
    assert!(matches!(r, Err(ReconcileError::Deadline)), "{r:?}");
    assert!(w.x.log.write_methods().is_empty(), "no runtime write");
    assert!(
        w.x.kinds(w.agent("probe-a").id).is_empty(),
        "no ledger entry"
    );
    assert!(w.x.open_ops().await.is_empty(), "no op");
    assert!(w.host.ensured.lock().unwrap().is_empty(), "no tool server");
    assert!(w.x.runtime.inner.sandboxes().is_empty());
}

/// Deploys with `ms` milliseconds: the deadline error, in good time.
async fn times_out(w: &ProbeWorld, h: &Handle, ms: u64) {
    let began = Instant::now();
    let r = w.deploy_within(h, Duration::from_millis(ms)).await;
    assert!(matches!(r, Err(ReconcileError::Deadline)), "{r:?}");
    assert!(
        began.elapsed() < Duration::from_secs(3),
        "bounded by the deadline"
    );
}

#[tokio::test]
async fn probe_deploy_deadline_bounds_tool_server_setup() {
    let w = ProbeWorld::new(ExecWorld::new(), 1, &["probe-a"]).await;
    let h = w.start().await;
    *w.host.ensure_delay.lock().unwrap() = Duration::from_secs(30);
    times_out(&w, &h, 300).await;
    assert!(!w.x.log.write_methods().contains(&M::CreateAgent));
    // Nothing was created, so the removal finishes and removes the container.
    *w.host.ensure_delay.lock().unwrap() = Duration::ZERO;
    h.remove_probe(&w.ids).await.unwrap();
    assert_eq!(removed(&w), 1);
}

#[tokio::test]
async fn probe_deploy_deadline_bounds_the_create() {
    let w = ProbeWorld::new(ExecWorld::new(), 1, &["probe-a"]).await;
    let h = w.start().await;
    w.x.runtime.block(M::CreateAgent, None);
    times_out(&w, &h, 300).await;
    w.x.runtime.release(M::CreateAgent, None);
    // The create op stays open: removal waits for it to resolve, and the rows stay.
    let op =
        w.x.open_ops()
            .await
            .into_iter()
            .find(|o| o.kind == OpKind::CreateSandbox)
            .expect("an open create");
    assert!(h.remove_probe(&w.ids).await.is_err());
    // The late sandbox lands: the next removal links and deletes it.
    let dep = w.deployment().agents.remove(0);
    let ws = WorkspaceRef::new("fort-probe").unwrap();
    w.x.runtime.create_agent(&dep, &ws, op.id).await.unwrap();
    h.remove_probe(&w.ids).await.unwrap();
    assert!(w.x.runtime.inner.sandboxes().is_empty());
    assert_eq!(removed(&w), 1);
}

#[tokio::test]
async fn probe_deploy_deadline_bounds_the_readiness_wait() {
    let (w, h) = waiting().await;
    times_out(&w, &h, 500).await;
    assert!(w.live("probe-a").await.is_some(), "the sandbox is linked");
    h.remove_probe(&w.ids).await.unwrap();
    assert!(w.x.runtime.inner.sandboxes().is_empty());
    assert!(
        w.x.kinds(w.agent("probe-a").id)
            .iter()
            .any(|k| k == "deploy_failed"),
        "the create's outcome is recorded before the delete"
    );
    assert_eq!(removed(&w), 1);
}

#[tokio::test]
async fn probe_deploy_deadline_bounds_finalization() {
    let mut x = ExecWorld::new();
    let ledger = Arc::new(LedgerFault::new(x.ledger.clone(), "deployed"));
    x.w.deps.ledger = ledger.clone();
    let w = ProbeWorld::new(x, 1, &["probe-a"]).await;
    let h = w.start().await;
    ledger.hold(true);
    times_out(&w, &h, 800).await;
    ledger.hold(false);
    assert!(
        !ledger.attempts().is_empty(),
        "the result was being written"
    );
    assert!(w.live("probe-a").await.is_some());
    h.remove_probe(&w.ids).await.unwrap();
    assert!(w.x.runtime.inner.sandboxes().is_empty());
    assert_eq!(removed(&w), 1);
    assert_eq!(rows_remain(&w).await, 1, "M16b removes the rows");
}
