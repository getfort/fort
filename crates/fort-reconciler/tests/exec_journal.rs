//! The executor's journal (design/06 §3.11, V17): an applied agent is created, deployed and
//! committed; a removed one is stopped, then deleted; a delete the runtime goes on with, or one
//! that failed, is settled by observing the sandbox, with a fresh op when it has to be sent
//! again (RTM-006).

// Test helpers panic on failure; the no-panic rule covers production paths (engineering-standards §5).
#![allow(
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::many_single_char_names,
    clippy::cognitive_complexity
)]

mod support;

use std::time::Duration;

use fort_core::Generation;
use fort_core::ledger::StreamRef;
use fort_core::ledger::payload::{AgentChange, EntryBody, RuntimeWrite, SandboxDeleteOutcome};
use fort_core::runtime::OpId;
use fort_reconciler::{Handle, QueueKey};
use fort_store::repos::{RuntimeOpRepo, SandboxMapRepo};
use fort_store::types::{AgentStatus, OpKind, OpState};
use fort_testkit::RuntimeMethod as M;
use support::exec::{B1, Event, ExecWorld};
use support::faults::{Step, lose_at_limit, open_op, unavailable};

#[tokio::test]
async fn rtm_006_applied_agent_is_created_deployed_and_committed() {
    // contract: RTM-006
    let x = ExecWorld::new();
    let (agents, h) = x.running(&["worker"]).await;
    let (a, sbx) = (&agents[0], x.live(agents[0].id).await);
    // One create, sent with its op's id as the request id, and the op succeeded with it.
    let writes = x.log.writes();
    assert_eq!(x.log.write_methods(), vec![M::CreateAgent]);
    let op = RuntimeOpRepo::get(&*x.w.store, writes[0].1)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        (op.kind, op.state, op.attempts),
        (OpKind::CreateSandbox, OpState::Succeeded, 1)
    );
    assert_eq!(op.target, sbx.name.as_str());
    assert_ne!(op.payload_digest, [0; 32]);
    assert_eq!((sbx.last_op_id, sbx.generation), (op.id, Generation::FIRST));
    assert!(!sbx.policy_hash.is_empty(), "revision 1 recorded at Ready");
    // Its intent before it, its result after; the gate staged, bound, then committed it.
    assert_eq!(x.kinds(a.id), ["deploy_requested", "deployed"]);
    let bodies = x.bodies(StreamRef::Agent(a.id));
    assert!(
        matches!(&bodies[0], EntryBody::DeployRequested(d) if d.op_id == op.id && d.sandbox_name == sbx.name)
    );
    assert!(
        matches!(&bodies[1], EntryBody::Deployed(d) if d.op_id == op.id && d.sandbox_id == sbx.sandbox_id)
    );
    let g = Generation::FIRST;
    assert_eq!(
        x.log.registry(),
        [
            Event::Stage {
                generation: g,
                bundle: B1,
                sandbox: None
            },
            Event::Bind {
                sandbox: sbx.sandbox_id.clone(),
                generation: g,
                bundle: B1
            },
            Event::Commit {
                generation: g,
                bundle: B1
            },
        ]
    );
    assert_eq!(x.w.deps.sandbox_index.get(&sbx.sandbox_id), Some((a.id, g)));
    assert!(x.open_ops().await.is_empty());
    // Converged: more passes write nothing (RTM-002).
    x.passes(&h, QueueKey::Agent(a.id), 5).await;
    assert_eq!(x.log.write_methods(), vec![M::CreateAgent]);
    assert_eq!(x.kinds(a.id).len(), 2);
}

#[tokio::test]
async fn rtm_004_removed_agent_stopped_then_deleted() {
    // contract: RTM-004
    let x = ExecWorld::new();
    let (agents, h) = x.running(&["worker"]).await;
    let (a, sbx) = (&agents[0], x.live(agents[0].id).await);
    x.apply(2, support::hashes(1, 1), AgentChange::Removed, vec![])
        .await;
    x.status_is(&h, a.id, AgentStatus::Deleted).await;
    assert_eq!(x.log.write_methods(), [M::CreateAgent, M::Stop, M::Delete]);
    assert!(
        x.runtime.inner.sandboxes().is_empty(),
        "the sandbox is gone"
    );
    let ended = x.w.store.by_sandbox_id(&sbx.sandbox_id).await.unwrap();
    assert!(ended.unwrap().ended_at.is_some(), "the mapping ended");
    assert!(x.w.store.live_for_agent(a.id).await.unwrap().is_none());
    assert!(!x.w.deps.sandbox_index.is_active(&sbx.sandbox_id));
    // The ledger stream is retained, with the removal's intents and results on it.
    assert_eq!(
        x.kinds(a.id),
        [
            "deploy_requested",
            "deployed",
            "agent_removal_requested",
            "runtime_write_requested",
            "sandbox_deleted",
            "agent_deleted",
        ]
    );
    let writes = x.log.writes();
    let (stop, delete) = (writes[1].1, writes[2].1);
    let bodies = x.bodies(StreamRef::Agent(a.id));
    assert!(
        matches!(&bodies[2], EntryBody::AgentRemovalRequested(r) if r.op_id == stop && r.sandbox_id.as_ref() == Some(&sbx.sandbox_id))
    );
    assert!(matches!(&bodies[3], EntryBody::RuntimeWriteRequested(r)
        if r.op_id == delete && r.write == RuntimeWrite::Delete && r.cause == "agent_removal_requested"));
    assert!(
        matches!(&bodies[4], EntryBody::SandboxDeleted(d) if d.op_id == delete && d.outcome == SandboxDeleteOutcome::Completed)
    );
    for op in [stop, delete] {
        assert_eq!(
            RuntimeOpRepo::get(&*x.w.store, op)
                .await
                .unwrap()
                .unwrap()
                .state,
            OpState::Succeeded
        );
    }
    let tail: Vec<Event> = x.log.registry().into_iter().skip(3).collect();
    assert_eq!(
        tail,
        [Event::End(sbx.sandbox_id.clone()), Event::Remove(a.id)]
    );
    assert!(x.open_ops().await.is_empty());
}

/// The request ids of every `Delete` call.
fn deletes(x: &ExecWorld) -> Vec<OpId> {
    let writes = x.log.writes().into_iter().filter(|w| w.0 == M::Delete);
    writes.map(|w| w.1).collect()
}

async fn state(x: &ExecWorld, op: OpId) -> OpState {
    RuntimeOpRepo::get(&*x.w.store, op)
        .await
        .unwrap()
        .unwrap()
        .state
}

/// The `sandbox_deleted` outcome written for `op`.
fn deleted_as(x: &ExecWorld, a: fort_core::AgentId, op: OpId) -> Option<SandboxDeleteOutcome> {
    x.bodies(StreamRef::Agent(a))
        .into_iter()
        .find_map(|b| match b {
            EntryBody::SandboxDeleted(d) if d.op_id == op => Some(d.outcome),
            _ => None,
        })
}

#[tokio::test]
async fn rtm_006_delete_settled_by_observation() {
    // contract: RTM-006
    accepted_delete_waits_then_retries_with_a_fresh_op().await;
    for at_limit_accepted in [true, false] {
        lost_at_its_limit_stays_crashed(at_limit_accepted).await;
    }
    for crash_at in [Step::Finish, Step::Attempt] {
        retry_survives_a_crash(crash_at).await;
    }
}

/// A removal's delete answered `Accepted` with the sandbox still present: the mapping and the
/// op stay, the status is `deleting`, no poll issues a delete or replays the cached answer;
/// past `delete_wait_timeout` a fresh op goes out; once gone, `accepted_gone`.
async fn accepted_delete_waits_then_retries_with_a_fresh_op() {
    let x = ExecWorld::new();
    let (agents, h) = x.running(&["worker"]).await;
    let a = agents[0].id;
    let sbx = x.live(a).await;
    x.runtime.accept_deletes(&x.sandbox_key(a).await);
    x.apply(2, support::hashes(1, 1), AgentChange::Removed, vec![])
        .await;
    x.status_is(&h, a, AgentStatus::Deleting).await;
    x.passes(&h, QueueKey::Agent(a), 10).await;
    let first = deletes(&x);
    assert_eq!(first.len(), 1, "one delete, no replay per poll");
    assert_eq!(state(&x, first[0]).await, OpState::Issued);
    assert!(
        x.w.store.live_for_agent(a).await.unwrap().is_some(),
        "the mapping stays"
    );
    assert_eq!(x.status(a).await, AgentStatus::Deleting);
    x.advance(Duration::from_mins(3));
    x.until(&h, QueueKey::Agent(a), "a fresh delete", async || {
        deletes(&x).len() >= 2
    })
    .await;
    let sent = deletes(&x);
    assert_ne!(sent[1], first[0]);
    assert_eq!(state(&x, first[0]).await, OpState::Abandoned);
    let retry = x.bodies(StreamRef::Agent(a)).into_iter().any(|b| {
        matches!(b, EntryBody::RuntimeWriteRequested(r) if r.op_id == sent[1] && r.cause == "delete_retry")
    });
    assert!(retry, "{:?}", x.kinds(a));
    x.runtime.finish_deletes();
    x.status_is(&h, a, AgentStatus::Deleted).await;
    assert_eq!(
        deleted_as(&x, a, sent[1]),
        Some(SandboxDeleteOutcome::AcceptedGone)
    );
    let ended =
        x.w.store
            .by_sandbox_id(&sbx.sandbox_id)
            .await
            .unwrap()
            .unwrap();
    assert!(ended.ended_at.is_some());
    assert_eq!(deletes(&x).len(), 2);
}

/// `lost` at its limit: an `Accepted` delete keeps the agent `crashed` with no second create;
/// an `UNAVAILABLE` one is retried with a fresh op after the backoff, and the sandbox goes while
/// the agent stays `crashed`.
async fn lost_at_its_limit_stays_crashed(accepted: bool) {
    let x = ExecWorld::new();
    let (agents, h) = x.running(&["worker"]).await;
    let a = agents[0].id;
    if accepted {
        x.runtime.accept_deletes(&x.sandbox_key(a).await);
    } else {
        x.runtime.inner.fail_next(M::Delete, unavailable(), 1);
    }
    lose_at_limit(&x, &h, a).await;
    let op = open_op(&x, OpKind::DeleteSandbox, 1).await;
    x.passes(&h, QueueKey::Agent(a), 10).await;
    assert_eq!(
        deletes(&x),
        [op.id],
        "accepted={accepted}: nothing before the backoff"
    );
    if accepted {
        x.runtime.finish_deletes();
    } else {
        x.advance(Duration::from_secs(10));
    }
    x.until(&h, QueueKey::Agent(a), "the sandbox gone", async || {
        x.w.store.live_for_agent(a).await.unwrap().is_none()
    })
    .await;
    x.passes(&h, QueueKey::Agent(a), 5).await;
    assert_eq!(x.status(a).await, AgentStatus::Crashed);
    let creates = x
        .log
        .write_methods()
        .iter()
        .filter(|m| **m == M::CreateAgent)
        .count();
    assert_eq!(creates, 1, "accepted={accepted}: no second create");
    assert!(x.runtime.inner.sandboxes().is_empty());
    let want = if accepted { 1 } else { 2 };
    assert_eq!(deletes(&x).len(), want);
    assert!(x.open_ops().await.is_empty());
}

/// A crash in the fresh-op retry, after its intent and before the old op ends (`Finish`), and
/// after the old op ended and before the call (`Attempt`): after a restart the sandbox still
/// goes, and the agent stays `crashed`.
async fn retry_survives_a_crash(crash_at: Step) {
    let mut x = ExecWorld::flaky();
    let (agents, h) = x.running(&["worker"]).await;
    let a = agents[0].id;
    x.runtime.inner.fail_next(M::Delete, unavailable(), 1);
    lose_at_limit(&x, &h, a).await;
    open_op(&x, OpKind::DeleteSandbox, 1).await;
    x.faults().fail_at(crash_at, 1);
    x.advance(Duration::from_secs(10));
    x.until(&h, QueueKey::Agent(a), "the crash point", async || {
        x.faults().pending(crash_at) == 0
    })
    .await;
    let h = x.restart(h).await;
    x.until(&h, QueueKey::Agent(a), "the sandbox gone", async || {
        x.w.store.live_for_agent(a).await.unwrap().is_none()
    })
    .await;
    assert!(x.runtime.inner.sandboxes().is_empty(), "{crash_at:?}");
    assert_eq!(x.status(a).await, AgentStatus::Crashed);
    within_open_ops_empty(&x, &h, a).await;
}

async fn within_open_ops_empty(x: &ExecWorld, h: &Handle, a: fort_core::AgentId) {
    x.until(h, QueueKey::Agent(a), "no open op", async || {
        x.open_ops().await.is_empty()
    })
    .await;
}
