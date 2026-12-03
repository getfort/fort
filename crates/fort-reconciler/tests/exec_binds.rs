//! Bind failures (impl-plan "Bind failures"): a bind the gate registry refuses with `Internal`
//! ends the sandbox like row 18, counted with `plan::failure::record`. Below the recreate limit
//! the agent is `pending/bind_failed` and cleaned up; at it, the clean-up is journalled before
//! `crashed/bind_failed`, and the sandbox goes across any crash. No contract id.

// Test helpers panic on failure; the no-panic rule covers production paths (engineering-standards §5).
#![allow(
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::many_single_char_names
)]

mod support;

use std::time::Duration;

use fort_core::gate::GateError;
use fort_core::ledger::{
    StreamRef,
    payload::{EntryBody, RuntimeWrite, RuntimeWriteRequested},
};
use fort_core::runtime::PolicyLoadStatus;
use fort_core::{AgentId, Generation};
use fort_reconciler::QueueKey;
use fort_store::repos::SandboxMapRepo;
use fort_store::types::{
    AgentStatus, OpKind, OpOutcome, OpState, RuntimeOp, SandboxRecord, StopJournal,
    StopSettlementBasis,
};
use fort_testkit::RuntimeMethod as M;
use support::exec::{Event, ExecWorld, FIVE_S, within};
use support::faults::{Step, at_limit, cause, ids, unavailable};

fn binds(x: &ExecWorld) -> usize {
    let registry = x.log.registry().into_iter();
    registry.filter(|e| matches!(e, Event::Bind { .. })).count()
}

fn lost(x: &ExecWorld, a: AgentId) -> usize {
    x.kinds(a).iter().filter(|k| *k == "sandbox_lost").count()
}

async fn gone(x: &ExecWorld, a: AgentId) -> bool {
    let row = x.w.store.live_for_agent(a).await.unwrap();
    row.is_none() && x.runtime.inner.sandboxes().is_empty()
}

#[tokio::test]
async fn permanent_bind_failure_reaches_cleanup() {
    // Also `bind_error_marks_sandbox_lost`: one `sandbox_lost`, `pending/bind_failed`, one
    // failure, and the sandbox is never bound again.
    let mut x = ExecWorld::new();
    let (agents, h) = x.running(&["worker"]).await;
    let a = agents[0].id;
    x.gate.fail_binds(GateError::Internal, u32::MAX);
    let h = x.restart(h).await;
    h.enqueue(QueueKey::Agent(a));
    within(FIVE_S, "handled", async || {
        x.row(a).await.status_reason == "bind_failed"
    })
    .await;
    assert_eq!(x.status(a).await, AgentStatus::Pending);
    x.until(&h, QueueKey::Agent(a), "cleaned up", async || {
        gone(&x, a).await
    })
    .await;
    assert_eq!((x.row(a).await.failure_count, lost(&x, a)), (1, 1));
    assert_eq!(binds(&x), 2, "the create's bind and the one refused");
    assert_eq!(x.log.write_methods()[1..], [M::Stop, M::Delete]);
    // Across a restart, and after the backoff: generation 2, bound once.
    x.gate.fail_binds(GateError::Internal, 0);
    let h = x.restart(h).await;
    x.passes(&h, QueueKey::Agent(a), 5).await;
    assert_eq!(ids(&x, M::CreateAgent).len(), 1, "not before the backoff");
    x.advance(Duration::from_secs(10));
    x.running_at(&h, a, 2).await;
    assert_eq!((binds(&x), lost(&x, a)), (3, 1));
}

#[tokio::test]
async fn bind_error_with_failed_append_completes_next_pass() {
    let x = ExecWorld::new();
    let a = x.agent().await.id;
    x.gate.fail_binds(GateError::Internal, u32::MAX);
    let h = x.spawn();
    h.enqueue(QueueKey::Agent(a));
    within(FIVE_S, "the create's bind", async || binds(&x) == 1).await;
    tokio::time::sleep(Duration::from_millis(50)).await;
    // `sandbox_lost` cannot be appended: the next pass meets the bind error again.
    x.ledger.fail_next_append(3);
    x.until(&h, QueueKey::Agent(a), "handled", async || lost(&x, a) == 1)
        .await;
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(binds(&x) >= 3, "the bind was retried");
    assert_eq!((lost(&x, a), x.row(a).await.failure_count), (1, 1));
    assert!(!x.kinds(a).iter().any(|k| k == "deployed"));
}

/// Where the at-limit handling is cut: nowhere, by the store between the clean-up intents and
/// the transition, between the transition and the Stop call, or between the Stop and Delete.
#[derive(Clone, Copy, Debug)]
enum Cut {
    None,
    Transition,
    Attempt,
    StopCall,
}

#[tokio::test]
async fn permanent_bind_failure_at_the_limit_cleans_up_and_stays_crashed() {
    for cut in [Cut::None, Cut::Transition, Cut::Attempt, Cut::StopCall] {
        let mut x = ExecWorld::flaky();
        let (agents, h) = x.running(&["worker"]).await;
        let a = agents[0].id;
        let mapped = x.live(a).await;
        at_limit(&x, a).await;
        x.gate.fail_binds(GateError::Internal, u32::MAX);
        // A delete answered UNAVAILABLE is retried by its own open op.
        x.runtime.inner.fail_next(M::Delete, unavailable(), 1);
        match cut {
            Cut::Transition => x.faults().fail_at(Step::Transition, 1),
            Cut::Attempt => x.faults().fail_at(Step::Attempt, 1),
            Cut::StopCall => x.runtime.block(M::Stop, None),
            Cut::None => {}
        }
        let mut h = x.restart(h).await;
        h.enqueue(QueueKey::Agent(a));
        cleanup_journalled(&x, &mapped, cut).await;
        if !matches!(cut, Cut::None) {
            tokio::time::sleep(Duration::from_millis(50)).await;
            h = x.restart(h).await;
            x.runtime.release(M::Stop, None);
        }
        // The clock runs on, so the failed delete's backoff passes.
        x.until(&h, QueueKey::Agent(a), "cleaned up", async || {
            x.advance(Duration::from_secs(1));
            gone(&x, a).await
        })
        .await;
        let r = x.row(a).await;
        let limit = x.w.deps.config.recreate_limit;
        assert_eq!(r.status, AgentStatus::Crashed, "{cut:?}");
        assert_eq!(r.failure_count, limit + 1, "{cut:?}: one failure");
        // A transition cut short: the next pass meets the bind error once more and completes
        // the handling; once `crashed`, never re-bound.
        let refused = if matches!(cut, Cut::Transition) { 3 } else { 2 };
        assert!(binds(&x) <= refused, "{cut:?}: {}", binds(&x));
        let refused = binds(&x);
        if matches!(cut, Cut::None) {
            assert_eq!((r.status_reason.as_str(), lost(&x, a)), ("bind_failed", 1));
            let (stop, delete) = (ids(&x, M::Stop)[0], ids(&x, M::Delete)[0]);
            assert_eq!(cause(&x, a, stop).as_deref(), Some("bind_failed"));
            assert_eq!(cause(&x, a, delete).as_deref(), Some("bind_failed"));
        }
        // After a restart: no rebind, still crashed, no new generation.
        let h = x.restart(h).await;
        x.passes(&h, QueueKey::Agent(a), 5).await;
        let r = x.row(a).await;
        assert_eq!(
            (r.status, r.generation),
            (AgentStatus::Crashed, Generation::new(1).ok())
        );
        assert_eq!(binds(&x), refused, "{cut:?}");
    }
}

#[tokio::test]
async fn restart_rebinds_every_live_sandbox_once() {
    let mut x = ExecWorld::new();
    let (agents, h) = x.running(&["a", "b"]).await;
    assert_eq!(binds(&x), 2);
    let h = x.restart(h).await;
    for a in &agents {
        h.enqueue(QueueKey::Agent(a.id));
    }
    within(FIVE_S, "re-bound", async || binds(&x) == 4).await;
    for a in &agents {
        x.passes(&h, QueueKey::Agent(a.id), 5).await;
    }
    assert_eq!(binds(&x), 4, "once each");
}

#[tokio::test]
async fn loaded_update_recovered_during_cleanup() {
    // An update Pending when its sandbox's clean-up began, loaded after a restart: its result is
    // written with no gate state for the unbound sandbox, and the delete goes on.
    let mut x = ExecWorld::new();
    let (agents, h) = x.running(&["worker"]).await;
    let a = agents[0].id;
    let s = support::faults::sref(&x.live(a).await);
    x.runtime
        .inner
        .fail_after_apply(M::UpdatePolicy, unavailable(), 1);
    x.apply_many(2, vec![support::exec::network_change("worker")])
        .await;
    h.enqueue(QueueKey::Agent(a));
    let op = support::faults::open_op(&x, fort_store::types::OpKind::UpdatePolicy, 1).await;
    let (pending, loaded) = (PolicyLoadStatus::Pending, PolicyLoadStatus::Loaded);
    x.runtime.inner.set_policy_status(&s, pending).unwrap();
    x.runtime.inner.fail_next(M::Delete, unavailable(), 1_000);
    x.force(a, AgentStatus::Deleting, "removed", None).await;
    x.until(&h, QueueKey::Agent(a), "a delete", async || {
        !ids(&x, M::Delete).is_empty()
    })
    .await;
    let h = x.restart(h).await;
    x.runtime.inner.set_policy_status(&s, loaded).unwrap();
    x.until(&h, QueueKey::Agent(a), "the result", async || {
        support::faults::state(&x, op.id).await == fort_store::types::OpState::Succeeded
    })
    .await;
    assert!(x.kinds(a).iter().any(|k| k == "policy_updated"));
    let commits = x.log.registry().into_iter();
    assert_eq!(
        commits
            .filter(|e| matches!(e, Event::Commit { .. }))
            .count(),
        1
    );
}

#[tokio::test]
async fn removal_goes_out_while_binds_fail() {
    // After a restart every bind fails (not `Internal`): a removal's Stop and Delete still go.
    let mut x = ExecWorld::new();
    let (agents, h) = x.running(&["worker"]).await;
    let a = agents[0].id;
    x.gate.fail_binds(GateError::UnknownAgent, u32::MAX);
    let removed = fort_core::ledger::payload::AgentChange::Removed;
    x.apply(2, support::hashes(1, 1), removed, vec![]).await;
    let h = x.restart(h).await;
    x.until(&h, QueueKey::Agent(a), "removed", async || {
        gone(&x, a).await
    })
    .await;
    assert_eq!(x.log.write_methods()[1..], [M::Stop, M::Delete]);
}

/// Journalled means both durable intents and matching rows, including a settled Stop.
async fn cleanup_journalled(x: &ExecWorld, mapped: &SandboxRecord, cut: Cut) {
    let deadline = tokio::time::Instant::now() + FIVE_S;
    loop {
        let intents = cleanup_intents(x, mapped.agent_id);
        assert!(intents.len() <= 2, "{cut:?}: duplicate cleanup intents");
        if intents.len() == 2 {
            let (stop, delete) = cleanup_rows(x, mapped, &intents).await;
            if cleanup_stage_ready(x, cut, &stop, &delete) {
                return;
            }
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "clean-up journalled not within {FIVE_S:?}: {}",
            cleanup_failure_context(x, mapped.agent_id, cut).await
        );
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

fn cleanup_intents(x: &ExecWorld, agent: AgentId) -> Vec<RuntimeWriteRequested> {
    x.bodies(StreamRef::Agent(agent))
        .into_iter()
        .filter_map(|body| match body {
            EntryBody::RuntimeWriteRequested(intent) if intent.cause == "bind_failed" => {
                Some(intent)
            }
            _ => None,
        })
        .collect()
}

async fn cleanup_rows(
    x: &ExecWorld,
    mapped: &SandboxRecord,
    intents: &[RuntimeWriteRequested],
) -> (StopJournal, RuntimeOp) {
    let [stop_intent, delete_intent] = intents else {
        panic!("exactly two cleanup intents");
    };
    assert_eq!(stop_intent.write, RuntimeWrite::Stop);
    assert_eq!(delete_intent.write, RuntimeWrite::Delete);
    assert_ne!(stop_intent.op_id, delete_intent.op_id);
    let stop =
        x.w.deps
            .ops
            .stop_journal(stop_intent.op_id)
            .await
            .unwrap()
            .unwrap();
    let delete =
        x.w.deps
            .ops
            .get(delete_intent.op_id)
            .await
            .unwrap()
            .unwrap();
    let project = x.row(mapped.agent_id).await.agent.project_id;
    for (intent, row, kind) in [
        (stop_intent, &stop.op, OpKind::StopSandbox),
        (delete_intent, &delete, OpKind::DeleteSandbox),
    ] {
        assert_cleanup_row(intent, row, kind, mapped, project);
    }
    let context = stop.context.as_ref().unwrap();
    assert_eq!(context.target.sandbox, support::faults::sref(mapped));
    assert_eq!(context.target.agent, mapped.agent_id);
    assert_eq!(context.target.generation, mapped.generation);
    (stop, delete)
}

fn assert_cleanup_row(
    intent: &RuntimeWriteRequested,
    row: &RuntimeOp,
    kind: OpKind,
    mapped: &SandboxRecord,
    project: fort_core::ProjectId,
) {
    assert_eq!(intent.generation, Some(mapped.generation));
    assert_eq!(intent.target, mapped.name.as_str());
    assert_eq!(row.id, intent.op_id);
    assert_eq!(row.kind, kind);
    assert_cleanup_identity(row, mapped, project);
}

fn assert_cleanup_identity(row: &RuntimeOp, mapped: &SandboxRecord, project: fort_core::ProjectId) {
    assert_eq!(row.target, mapped.name.as_str());
    assert_eq!(row.agent_id, Some(mapped.agent_id));
    assert_eq!(row.project_id, Some(project));
    assert_eq!(row.generation, Some(mapped.generation));
}

fn cleanup_stage_ready(x: &ExecWorld, cut: Cut, stop: &StopJournal, delete: &RuntimeOp) -> bool {
    assert_eq!(
        delete.state,
        OpState::Issued,
        "{cut:?}: Delete remains retryable"
    );
    if matches!(cut, Cut::None) {
        cleanup_returned_ready(x, stop, delete)
    } else {
        cleanup_held_ready(x, cut, stop, delete)
    }
}

fn cleanup_returned_ready(x: &ExecWorld, stop: &StopJournal, delete: &RuntimeOp) -> bool {
    if stop.op.state != OpState::Succeeded || delete.attempts == 0 || ids(x, M::Delete).is_empty() {
        return false;
    }
    let settlement = stop.settlement.as_ref().unwrap();
    assert_eq!(settlement.basis, StopSettlementBasis::RpcReturned);
    assert_eq!(settlement.outcome, OpOutcome::Succeeded);
    assert_eq!(settlement.returned, Some(OpOutcome::Succeeded));
    assert!(!settlement.return_pending);
    assert_eq!(ids(x, M::Stop), [stop.op.id]);
    assert_eq!(ids(x, M::Delete), [delete.id]);
    true
}

fn cleanup_held_ready(x: &ExecWorld, cut: Cut, stop: &StopJournal, delete: &RuntimeOp) -> bool {
    if matches!(cut, Cut::StopCall) && x.runtime.waiting(M::Stop) == 0 {
        return false;
    }
    assert_eq!(stop.op.state, OpState::Issued, "{cut:?}");
    assert!(stop.settlement.is_none(), "{cut:?}");
    assert_eq!(delete.attempts, 0, "{cut:?}");
    assert!(ids(x, M::Delete).is_empty(), "{cut:?}");
    if matches!(cut, Cut::StopCall) {
        assert_held_stop(x, stop);
    } else {
        assert_eq!(stop.op.attempts, 0, "{cut:?}");
        assert!(ids(x, M::Stop).is_empty(), "{cut:?}");
    }
    true
}

fn assert_held_stop(x: &ExecWorld, stop: &StopJournal) {
    assert!(stop.op.attempts > 0);
    let target = &stop.context.as_ref().unwrap().target.sandbox;
    assert_eq!(
        x.runtime.entered(M::Stop),
        [format!(
            "{}/{}",
            target.workspace.as_str(),
            target.name.as_str()
        )]
    );
    assert_eq!(x.runtime.waiting(M::Stop), 1);
    assert!(ids(x, M::Stop).is_empty());
}

async fn cleanup_failure_context(x: &ExecWorld, agent: AgentId, cut: Cut) -> String {
    let row = x.row(agent).await;
    let open = x.open_ops().await;
    let mut open_stops = Vec::new();
    for op in open
        .iter()
        .filter(|op| op.kind == fort_store::types::OpKind::StopSandbox)
        .take(2)
    {
        let journal = x.w.deps.ops.stop_journal(op.id).await.unwrap().unwrap();
        open_stops.push((op.id, journal.settlement));
    }
    let mut calls = Vec::new();
    for method in [M::Stop, M::Delete] {
        for id in ids(x, method).into_iter().take(2) {
            let op = x.w.deps.ops.get(id).await.unwrap().unwrap();
            let journal = if method == M::Stop {
                x.w.deps.ops.stop_journal(id).await.unwrap()
            } else {
                None
            };
            calls.push((
                method,
                id,
                op.state,
                op.attempts,
                journal.and_then(|j| j.settlement),
            ));
        }
    }
    format!(
        "cut={cut:?}, row={:?}/{:?}/{:?}, open={:?}, openStops={open_stops:?}, calls={calls:?}",
        row.status,
        row.desired,
        row.generation,
        open.iter()
            .take(4)
            .map(|op| (op.id, op.kind, op.state, op.attempts))
            .collect::<Vec<_>>()
    )
}
