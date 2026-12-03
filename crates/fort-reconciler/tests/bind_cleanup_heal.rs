//! SPA-586: a bind clean-up journalled at the recreate limit whose `crashed/bind_failed`
//! transition then fails leaves an unsent Stop and Delete beside the row as it was (`running`,
//! `stopped`, or `failed` with its last-known-good sandbox). Once binding heals, the same
//! sandbox is bound again and stays wanted: that old Delete must never reach `Runtime.delete`. A clean-up still owed (`crashed/bind_failed` written) goes out as
//! before, healed binding or not. No contract id.

// Test helpers panic on failure; the no-panic rule covers production paths (engineering-standards §5).
#![allow(clippy::unwrap_used, clippy::panic, clippy::indexing_slicing)]

mod support;

use std::time::Duration;

use fort_core::AgentId;
use fort_core::approval::StopScope;
use fort_core::gate::GateError;
use fort_core::ledger::{StreamRef, payload::EntryBody};
use fort_reconciler::Handle;
use fort_reconciler::QueueKey;
use fort_store::repos::{RuntimeOpRepo, SandboxMapRepo};
use fort_store::types::{AgentRecord, AgentStatus, OpKind, OpState, RuntimeOp, SandboxRecord};
use fort_testkit::RuntimeMethod as M;
use support::exec::{ExecWorld, FIVE_S, network_change, within};
use support::faults::{Step, at_limit, ids, rejected};

/// The clean-up's two ops, by their `bind_failed` intents, once both are durable.
async fn cleanup_ops(x: &ExecWorld, a: AgentId, what: &str) -> (RuntimeOp, RuntimeOp) {
    let intents = || {
        x.bodies(StreamRef::Agent(a))
            .into_iter()
            .filter_map(|b| match b {
                EntryBody::RuntimeWriteRequested(r) if r.cause == "bind_failed" => Some(r.op_id),
                _ => None,
            })
            .collect::<Vec<_>>()
    };
    let deadline = tokio::time::Instant::now() + FIVE_S;
    while intents().len() != 2 {
        if tokio::time::Instant::now() > deadline {
            let r = x.row(a).await;
            panic!(
                "{what} not within {FIVE_S:?}: n={} row={:?}/{} kinds={:?} open={:?} writes={:?}",
                intents().len(),
                r.status,
                r.status_reason,
                x.kinds(a),
                x.open_ops()
                    .await
                    .iter()
                    .map(|o| (o.kind, o.attempts))
                    .collect::<Vec<_>>(),
                x.log.write_methods()
            );
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    let [stop, delete] = intents()[..] else {
        panic!("exactly two clean-up intents");
    };
    let get = async |id| x.w.store.get(id).await.unwrap().unwrap();
    (get(stop).await, get(delete).await)
}

/// A row that keeps its bound sandbox: how the test reaches it.
#[derive(Clone, Copy, Debug)]
enum Kept {
    /// `running`.
    Running,
    /// `stopped/stopped`: the stop switch stopped it, the sandbox is kept.
    Stopped,
    /// `failed/policy_update_failed`: a refused update, the last-known-good sandbox runs on.
    LastKnownGood,
}

/// `kind` reached, its row and live sandbox before the clean-up.
async fn kept(x: &ExecWorld, h: &Handle, a: AgentId, kind: Kept) {
    match kind {
        Kept::Running => {}
        Kept::Stopped => {
            x.stop(StopScope::Agent(a), 1);
            x.status_is(h, a, AgentStatus::Stopped).await;
        }
        Kept::LastKnownGood => {
            let refused = rejected("INVALID_ARGUMENT");
            x.runtime.inner.fail_next(M::UpdatePolicy, refused, 1);
            x.apply_many(2, vec![network_change("worker")]).await;
            x.status_is(h, a, AgentStatus::Failed).await;
            assert_eq!(x.row(a).await.status_reason, "policy_update_failed");
        }
    }
    tokio::time::sleep(Duration::from_millis(100)).await;
}

/// What the test saw before binding healed: the row, its sandbox, the clean-up's two ops and
/// how many writes came before it.
struct Before {
    row: AgentRecord,
    mapped: SandboxRecord,
    stop0: RuntimeOp,
    delete0: RuntimeOp,
    writes: usize,
}

/// One bind fails at the limit, and the store refuses the `crashed/bind_failed` transition.
/// Binding then heals: the retried pass binds the same sandbox again, and so does a later
/// worker pass in a new process, with time run past any wait.
async fn cut_then_heal(x: &mut ExecWorld, h: Handle, a: AgentId, kind: Kept) -> (Handle, Before) {
    let (mapped, row) = (x.live(a).await, x.row(a).await);
    at_limit(x, a).await;
    let writes = x.log.write_methods().len();
    x.gate.fail_binds(GateError::Internal, 1);
    x.faults().fail_at(Step::Transition, 1);
    let h = x.restart(h).await;
    h.enqueue(QueueKey::Agent(a));
    let (stop0, delete0) = cleanup_ops(x, a, &format!("{kind:?}: both clean-up intents")).await;
    for op in [&stop0, &delete0] {
        let bound = (op.target.as_str(), op.generation);
        let expected = (mapped.name.as_str(), Some(mapped.generation));
        assert_eq!(bound, expected, "{kind:?}");
    }
    x.passes(&h, QueueKey::Agent(a), 10).await;
    assert_eq!(x.faults().pending(Step::Transition), 0, "{kind:?}: not cut");
    let h = x.restart(h).await;
    x.passes(&h, QueueKey::Agent(a), 10).await;
    x.advance(Duration::from_mins(1));
    x.passes(&h, QueueKey::Agent(a), 10).await;
    let before = Before {
        row,
        mapped,
        stop0,
        delete0,
        writes,
    };
    (h, before)
}

/// Never sent: the old Delete and Stop never reached the runtime, and the row and its sandbox
/// are as they were.
async fn assert_kept(x: &ExecWorld, a: AgentId, kind: Kept, b: &Before) {
    let after = &x.log.write_methods()[b.writes..];
    let sent = after.contains(&M::Delete);
    assert!(!sent, "{kind:?}: the old Delete was sent: {after:?}");
    let stop_sent = ids(x, M::Stop).contains(&b.stop0.id);
    assert!(!stop_sent, "{kind:?}: the old Stop was sent");
    let r = x.row(a).await;
    let now = (r.status, r.status_reason.as_str(), r.generation);
    let was = (b.row.status, b.row.status_reason.as_str(), b.row.generation);
    assert_eq!(now, was, "{kind:?}");
    assert_eq!(x.live(a).await.sandbox_id, b.mapped.sandbox_id, "{kind:?}");
    let sandboxes = x.runtime.inner.sandboxes().len();
    assert_eq!(sandboxes, 1, "{kind:?}: the sandbox is gone");
    assert_evidence(x, a, kind, b).await;
}

/// The old Delete is closed with no attempt beside both intents, the old Stop was never
/// attempted, and no Delete is left open to hold the agent's planning.
async fn assert_evidence(x: &ExecWorld, a: AgentId, kind: Kept, b: &Before) {
    let delete = x.w.store.get(b.delete0.id).await.unwrap().unwrap();
    let closed = (delete.state, delete.attempts);
    assert_eq!(closed, (OpState::Abandoned, 0), "{kind:?}");
    let kept_as = (delete.target, delete.generation);
    assert_eq!(kept_as, (b.delete0.target.clone(), b.delete0.generation));
    let old_stop = x.w.store.get(b.stop0.id).await.unwrap().unwrap();
    assert_eq!(old_stop.attempts, 0, "{kind:?}: the old Stop was attempted");
    let intents = cleanup_ops(x, a, &format!("{kind:?}: both clean-up intents")).await;
    assert_eq!(intents.1.id, b.delete0.id, "{kind:?}: the intents stay");
    let still_open = x.open_ops().await;
    let held = still_open
        .iter()
        .any(|o| o.kind == OpKind::DeleteSandbox && o.agent_id == Some(a));
    assert!(!held, "{kind:?}: a Delete still open: {still_open:?}");
}

#[tokio::test]
async fn an_unsent_cleanup_delete_never_deletes_a_kept_sandbox_once_binding_heals() {
    for kind in [Kept::Running, Kept::Stopped, Kept::LastKnownGood] {
        let mut x = ExecWorld::flaky();
        let (agents, h) = x.running(&["worker"]).await;
        let a = agents[0].id;
        kept(&x, &h, a, kind).await;
        let (_h, before) = cut_then_heal(&mut x, h, a, kind).await;
        assert_kept(&x, a, kind, &before).await;
    }
}

#[tokio::test]
async fn a_cleanup_still_owed_goes_out_after_binding_heals() {
    // Positive control: the transition lands and the Stop's attempt is cut, so the row is
    // `crashed/bind_failed` with both ops unsent. Binding heals, yet the clean-up is still owed.
    let mut x = ExecWorld::flaky();
    let (agents, h) = x.running(&["worker"]).await;
    let a = agents[0].id;
    let mapped = x.live(a).await;
    at_limit(&x, a).await;
    x.gate.fail_binds(GateError::Internal, u32::MAX);
    x.faults().fail_at(Step::Attempt, 1);
    let h = x.restart(h).await;
    h.enqueue(QueueKey::Agent(a));
    let (_, delete0) = cleanup_ops(&x, a, "both clean-up intents").await;
    within(FIVE_S, "crashed/bind_failed", async || {
        x.row(a).await.status_reason == "bind_failed"
    })
    .await;
    tokio::time::sleep(Duration::from_millis(50)).await;
    x.gate.fail_binds(GateError::Internal, 0);
    let h = x.restart(h).await;
    x.until(&h, QueueKey::Agent(a), "cleaned up", async || {
        x.advance(Duration::from_secs(1));
        x.w.store.live_for_agent(a).await.unwrap().is_none()
    })
    .await;
    assert_eq!(x.status(a).await, AgentStatus::Crashed);
    assert_eq!(
        ids(&x, M::Delete),
        [delete0.id],
        "the owed Delete, by its own id"
    );
    assert!(x.runtime.inner.sandboxes().is_empty());
    assert!(
        x.w.store
            .by_sandbox_id(&mapped.sandbox_id)
            .await
            .unwrap()
            .unwrap()
            .ended_at
            .is_some()
    );
}
