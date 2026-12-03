//! RTM-011 through the executor (design/06 V25, and the ledger side of V7): no runtime write
//! before its own intent entry is durable, and every write has its own intent.

// Test helpers panic on failure; the no-panic rule covers production paths (engineering-standards §5).
#![allow(
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::many_single_char_names
)]

mod support;

use std::sync::Arc;
use std::time::Duration;

use fort_core::AgentId;
use fort_core::ledger::StreamRef;
use fort_core::ledger::payload::{AgentChange, AgentRemovalRequested, EntryBody, RuntimeWrite};
use fort_core::runtime::{OpId, PolicyLoadStatus, ProjectState};
use fort_reconciler::QueueKey;
use fort_store::repos::{ProjectRepo, RuntimeOpRepo};
use fort_store::types::{
    AgentStatus, Desired, NewRuntimeOp, OpKind, OpState, OrgId, SandboxRecord, StopJournal,
    StopOwner, WorkerStopPurpose,
};
use fort_testkit::RuntimeMethod as M;
use support::exec::{ExecWorld, FIVE_S, network_change, within};
use support::faults::sref;

/// Waits (without enqueuing) until an open op of `kind` exists, then lets its pass end.
async fn open_op(x: &ExecWorld, kind: OpKind) -> fort_store::types::RuntimeOp {
    for _ in 0..500 {
        if let Some(op) = x.open_ops().await.into_iter().find(|o| o.kind == kind) {
            tokio::time::sleep(Duration::from_millis(50)).await;
            return op;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("no open {kind:?} op");
}

/// The `runtime_write_requested` entry of `op` on `stream`.
fn write_requested(x: &ExecWorld, stream: StreamRef, op: OpId) -> (RuntimeWrite, String) {
    x.bodies(stream)
        .into_iter()
        .find_map(|b| match b {
            EntryBody::RuntimeWriteRequested(r) if r.op_id == op => Some((r.write, r.cause)),
            _ => None,
        })
        .unwrap_or_else(|| panic!("no runtime_write_requested for {op}"))
}

#[tokio::test]
async fn rtm_011_no_write_without_durable_intent() {
    // contract: RTM-011
    create_waits_for_its_intent().await;
    project_write_waits_for_its_intent().await;
    every_write_has_its_own_intent().await;
}

/// V25: the intent append fails before a create: no `CreateSandbox`; the next pass sends it,
/// with the same id, after a durable resume intent.
async fn create_waits_for_its_intent() {
    let x = ExecWorld::new();
    let a = x.agent().await;
    x.connected_durable().await;
    x.ledger.fail_next_append(1);
    let h = x.spawn();
    h.enqueue(QueueKey::Agent(a.id));
    let op = open_op(&x, OpKind::CreateSandbox).await;
    assert_eq!(op.attempts, 0, "never sent");
    assert!(
        x.log.writes().is_empty(),
        "no CreateSandbox without its intent"
    );
    assert!(x.kinds(a.id).is_empty(), "the failed append left no entry");
    x.running_at(&h, a.id, 1).await;
    let writes = x.log.writes();
    assert_eq!(x.log.write_methods(), [M::CreateAgent]);
    assert_eq!(writes[0].1, op.id, "retried with the same request id");
    let stream = StreamRef::Agent(a.id);
    assert_eq!(
        write_requested(&x, stream, op.id),
        (RuntimeWrite::Create, "resume".to_owned())
    );
    assert_eq!(x.kinds(a.id), ["runtime_write_requested", "deployed"]);
}

/// A project write whose intent append fails is not sent; the next pass settles the never-sent
/// op: it goes out with the same id, after a durable `resume` intent on `system`.
async fn project_write_waits_for_its_intent() {
    let x = ExecWorld::new();
    let a = x.agent().await;
    let s = &*x.w.store;
    s.set_state(a.project_id, ProjectState::Pending, "", support::at(0))
        .await
        .unwrap();
    x.connected_durable().await;
    x.ledger.fail_next_append(1);
    let h = x.spawn();
    let key = QueueKey::Project(a.project_id);
    h.enqueue(key);
    let first = open_op(&x, OpKind::EnsureProject).await;
    assert!(
        x.log.writes().is_empty(),
        "no EnsureProject without its intent"
    );
    x.until(&h, key, "project ready", async || {
        let p = s
            .resolve(&OrgId::default(), &a.project_id.to_string())
            .await;
        p.unwrap().unwrap().state == ProjectState::Ready
    })
    .await;
    let writes = x.log.writes();
    assert_eq!(x.log.write_methods(), [M::EnsureProject]);
    let sent = writes[0].1;
    assert_eq!(sent, first.id, "the never-sent op, with its own id");
    let cause = write_requested(&x, StreamRef::System, sent);
    assert_eq!(cause, (RuntimeWrite::EnsureProject, "resume".to_owned()));
    let system = x.bodies(StreamRef::System);
    assert!(
        matches!(system.last(), Some(EntryBody::ProjectReady(p)) if p.project_id == a.project_id)
    );
}

/// A removal's Delete and a `pending` agent's clean-up Stop and Delete have no row kind of
/// their own: each gets `runtime_write_requested` for its own op.
async fn every_write_has_its_own_intent() {
    let x = ExecWorld::new();
    let a = x.agent().await;
    let h = x.spawn();
    x.running_at(&h, a.id, 1).await;
    // Row 26's reset leaves a `pending` agent with its old sandbox: stop and delete it first.
    x.force(a.id, AgentStatus::Pending, "restart_requested", None)
        .await;
    x.running_at(&h, a.id, 2).await;
    assert_eq!(
        x.log.write_methods(),
        [M::CreateAgent, M::Stop, M::Delete, M::CreateAgent]
    );
    let writes = x.log.writes();
    let stream = StreamRef::Agent(a.id);
    let cleanup = "replace_leftover".to_owned();
    assert_eq!(
        write_requested(&x, stream, writes[1].1),
        (RuntimeWrite::Stop, cleanup.clone())
    );
    assert_eq!(
        write_requested(&x, stream, writes[2].1),
        (RuntimeWrite::Delete, cleanup)
    );
    // The removal: its Stop's intent is the row kind, its Delete's is its own.
    let sbx = x.live(a.id).await;
    x.apply(2, support::hashes(1, 1), AgentChange::Removed, vec![])
        .await;
    x.status_is(&h, a.id, AgentStatus::Deleted).await;
    let writes = x.log.writes();
    let (stop, delete) = (writes[4].1, writes[5].1);
    assert_eq!((writes[4].0, writes[5].0), (M::Stop, M::Delete));
    let removal = x.bodies(stream).into_iter().find_map(|b| match b {
        EntryBody::AgentRemovalRequested(r) => Some(r),
        _ => None,
    });
    let removal = removal.unwrap();
    assert_eq!(
        (removal.op_id, removal.sandbox_id),
        (stop, Some(sbx.sandbox_id))
    );
    let cause = write_requested(&x, stream, delete);
    assert_eq!(
        cause,
        (RuntimeWrite::Delete, "agent_removal_requested".to_owned())
    );
    // Each op's intent precedes its own result.
    let kinds = x.kinds(a.id);
    let intents = kinds
        .iter()
        .filter(|k| *k == "runtime_write_requested")
        .count();
    assert_eq!(intents, 3);
}

/// The request ids of every `m` call.
fn ids(x: &ExecWorld, m: M) -> Vec<OpId> {
    let writes = x.log.writes().into_iter().filter(|w| w.0 == m);
    writes.map(|w| w.1).collect()
}

#[tokio::test]
async fn rtm_011_resume_waits_for_durable_intent() {
    // contract: RTM-011
    unsent_stop_resumes_after_its_intent().await;
    unsent_delete_resumes_after_its_intent().await;
}

/// An interrupted transition leaves Removal with its original intent durable but unsent.
/// Recovery derives fresh authority and durably records its own intent, never replays the old ID.
async fn unsent_stop_resumes_after_its_intent() {
    let mut x = ExecWorld::flaky();
    let ledger = Arc::new(support::ledger_fault::LedgerFault::new(
        x.ledger.clone(),
        "runtime_write_requested",
    ));
    x.w.deps.ledger = ledger.clone();
    let (agents, h) = x.running(&["worker"]).await;
    let a = agents[0].id;
    let mapped = x.live(a).await;
    let (entered, release_transition) = x.faults().pause_transition();
    ledger.fail(true);
    x.apply(2, support::hashes(1, 1), AgentChange::Removed, vec![])
        .await;
    h.enqueue(QueueKey::Agent(a));
    tokio::time::timeout(FIVE_S, entered)
        .await
        .unwrap()
        .unwrap();
    let journal = initial_stop_journal(&x, a, &mapped).await;
    assert_transition_held(&x, a).await;
    let old = drain_old_transition(&mut x, h, a, &journal, release_transition).await;
    ledger.hold(true);
    let attempt_start = ledger.attempts().len();
    ledger.fail(false);
    let h = x.spawn();
    let fresh = assert_held_retry(&x, &ledger, attempt_start, &old).await;
    ledger.hold(false);
    x.status_is(&h, a, AgentStatus::Deleted).await;
    assert_recovered_removal(&x, a, fresh, &old).await;
}

async fn assert_transition_held(x: &ExecWorld, a: AgentId) {
    assert_eq!(
        (x.row(a).await.status, x.row(a).await.desired),
        (AgentStatus::Running, Desired::Absent)
    );
    assert!(ids(x, M::Stop).is_empty(), "transition is still held");
    assert!(ids(x, M::Delete).is_empty());
}

async fn drain_old_transition(
    x: &mut ExecWorld,
    h: fort_reconciler::Handle,
    a: AgentId,
    journal: &StopJournal,
    release_transition: tokio::sync::oneshot::Sender<()>,
) -> StopJournal {
    x.prepare_restart(h).await;
    assert!(release_transition.is_closed(), "old transition was dropped");
    assert!(
        release_transition.send(()).is_err(),
        "no delayed transition"
    );
    let old =
        x.w.deps
            .ops
            .stop_journal(journal.op.id)
            .await
            .unwrap()
            .unwrap();
    assert_eq!(old, *journal);
    assert_eq!(
        (x.row(a).await.status, x.row(a).await.desired),
        (AgentStatus::Running, Desired::Absent)
    );
    old
}

async fn initial_stop_journal(x: &ExecWorld, a: AgentId, mapped: &SandboxRecord) -> StopJournal {
    let intents: Vec<_> = x
        .bodies(StreamRef::Agent(a))
        .into_iter()
        .filter_map(|body| match body {
            EntryBody::AgentRemovalRequested(intent) => Some(intent),
            _ => None,
        })
        .collect();
    assert_eq!(intents.len(), 1);
    let intent = &intents[0];
    let stop = x.w.deps.ops.get(intent.op_id).await.unwrap().unwrap();
    assert_eq!(stop.kind, OpKind::StopSandbox);
    assert_eq!((stop.state, stop.attempts), (OpState::Issued, 0));
    assert_eq!(
        (stop.agent_id, stop.generation),
        (Some(a), Some(mapped.generation))
    );
    assert_eq!(stop.target, mapped.name.as_str());
    let journal = x.w.deps.ops.stop_journal(stop.id).await.unwrap().unwrap();
    assert_eq!(journal.op, stop);
    assert_initial_stop_context(&journal, intent, mapped, a);
    journal
}

fn assert_initial_stop_context(
    journal: &StopJournal,
    intent: &AgentRemovalRequested,
    mapped: &SandboxRecord,
    a: AgentId,
) {
    let context = journal.context.as_ref().unwrap();
    assert_eq!(context.target.sandbox, sref(mapped));
    assert_eq!(context.target.agent, a);
    assert_eq!(context.target.generation, intent.generation);
    assert_eq!(intent.sandbox_id.as_ref(), Some(&mapped.sandbox_id));
    let evidence = context.evidence.as_ref().unwrap();
    assert_eq!(intent.bundle_hash, evidence.bundle_hash);
    assert_eq!(intent.intent_hash, evidence.intent_hash);
}

async fn assert_held_retry(
    x: &ExecWorld,
    ledger: &support::ledger_fault::LedgerFault,
    attempt_start: usize,
    old: &StopJournal,
) -> OpId {
    within(
        FIVE_S,
        "fresh Removal reached its held intent",
        async || retry_intent(ledger, attempt_start).is_some(),
    )
    .await;
    let fresh = retry_intent(ledger, attempt_start).unwrap();
    assert_ne!(fresh, old.op.id);
    assert!(ids(x, M::Stop).is_empty());
    assert!(
        ids(x, M::Delete).is_empty(),
        "Delete cannot bypass held Stop evidence"
    );
    assert_eq!(
        x.w.deps.ops.stop_journal(old.op.id).await.unwrap().unwrap(),
        *old
    );
    let pending = x.w.deps.ops.stop_journal(fresh).await.unwrap().unwrap();
    assert_eq!(
        (pending.op.state, pending.op.attempts),
        (OpState::Issued, 0)
    );
    fresh
}

fn retry_intent(ledger: &support::ledger_fault::LedgerFault, start_index: usize) -> Option<OpId> {
    ledger
        .attempts()
        .iter()
        .skip(start_index)
        .find_map(|record| match record.body() {
            EntryBody::RuntimeWriteRequested(r) if r.cause == "stop_retry" => Some(r.op_id),
            _ => None,
        })
}

async fn assert_recovered_removal(
    x: &ExecWorld,
    agent: fort_core::AgentId,
    fresh: OpId,
    old: &fort_store::types::StopJournal,
) {
    assert_eq!(
        ids(x, M::Stop),
        [fresh],
        "fresh authority, never old-ID replay"
    );
    let actual = x.w.deps.ops.stop_journal(fresh).await.unwrap().unwrap();
    let context = actual.context.unwrap();
    let original = old.context.as_ref().unwrap();
    assert_eq!(context.target, original.target);
    assert_eq!(context.evidence, original.evidence);
    assert_ne!(context.lifetime, original.lifetime);
    match context.owner {
        StopOwner::Worker {
            purpose: WorkerStopPurpose::Removal,
            predecessor,
        } => {
            assert!(predecessor.is_none() || predecessor == Some(old.op.id));
        }
        other => panic!("not current Removal authority: {other:?}"),
    }
    assert_eq!(
        write_requested(x, StreamRef::Agent(agent), fresh),
        (RuntimeWrite::Stop, "stop_retry".to_owned())
    );
    let retained = x.w.deps.ops.stop_journal(old.op.id).await.unwrap().unwrap();
    assert_eq!(retained.context, old.context);
    assert_eq!(retained.op.attempts, 0);
    assert!(
        retained.settlement.is_none_or(|s| s.returned.is_none()),
        "observation cannot invent an old call answer"
    );
    let writes = x.log.write_methods();
    let stop_at = writes.iter().position(|m| *m == M::Stop).unwrap();
    let delete_at = writes.iter().position(|m| *m == M::Delete).unwrap();
    assert!(stop_at < delete_at);
}

/// The same for a Delete op of a `crashed` agent (no planner row plans it again).
async fn unsent_delete_resumes_after_its_intent() {
    let mut x = ExecWorld::new();
    let (agents, h) = x.running(&["worker"]).await;
    let a = agents[0].id;
    // A row whose plan deletes its sandbox, so the unsent Delete is still wanted (SPA-586).
    x.force(a, AgentStatus::Crashed, "sandbox_lost", None).await;
    let sbx = x.live(a).await;
    let op = OpId::from_random([6; 16]);
    let unsent = NewRuntimeOp {
        id: op,
        kind: OpKind::DeleteSandbox,
        agent_id: Some(a),
        project_id: Some(agents[0].project_id),
        generation: Some(sbx.generation),
        target: sbx.name.as_str().to_owned(),
        payload_digest: [0; 32],
        now: support::at(0),
    };
    RuntimeOpRepo::issue(&*x.w.store, unsent).await.unwrap();
    x.prepare_restart(h).await;
    x.connected_durable().await;
    x.ledger.fail_next_append(1);
    let h = x.spawn();
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(
        ids(&x, M::Delete).is_empty(),
        "no Delete before the resume intent is durable"
    );
    x.until(&h, QueueKey::Agent(a), "deleted", async || {
        x.runtime.inner.sandboxes().is_empty()
    })
    .await;
    assert_eq!(ids(&x, M::Delete), [op]);
    assert_eq!(
        write_requested(&x, StreamRef::Agent(a), op),
        (RuntimeWrite::Delete, "resume".to_owned())
    );
    assert_eq!(x.status(a).await, AgentStatus::Crashed);
}

#[tokio::test]
async fn rtm_011_results_recorded_after_their_write() {
    // contract: RTM-011
    project_result_lost_then_crash(false).await;
    project_result_lost_then_crash(true).await;
    failed_revisions_each_get_their_result().await;
}

/// The project's write to resume: its removal, or its workspace pending.
async fn project_write(x: &ExecWorld, delete: bool) -> (M, OpKind) {
    if delete {
        x.w.apply(1, vec![]).await;
        x.w.apply_with(2, fort_store::types::Desired::Absent, vec![])
            .await;
        (M::DeleteProject, OpKind::DeleteProject)
    } else {
        let a = x.agent().await;
        let s = &*x.w.store;
        s.set_state(a.project_id, ProjectState::Pending, "", support::at(0))
            .await
            .unwrap();
        (M::EnsureProject, OpKind::EnsureProject)
    }
}

/// `EnsureProject` (or `DeleteProject`) succeeds, its `project_ready` (`project_deleted`)
/// append fails, then a crash: the replay with the same id writes the result, once.
async fn project_result_lost_then_crash(delete: bool) {
    let mut x = ExecWorld::new();
    let (m, kind) = project_write(&x, delete).await;
    let p = support::exec::project(&x).await.id;
    x.runtime.block(m, None);
    let h = x.spawn();
    let key = QueueKey::Project(p);
    h.enqueue(key);
    x.held(m, 1).await;
    x.ledger.fail_next_append(3);
    x.runtime.release(m, None);
    let op = open_op(&x, kind).await;
    assert_eq!(op.attempts, 1);
    let ready = |x: &ExecWorld| {
        let system = x.bodies(StreamRef::System).into_iter();
        system
            .filter(|b| matches!(b, EntryBody::ProjectReady(_) | EntryBody::ProjectDeleted(_)))
            .count()
    };
    assert_eq!(ready(&x), 0);
    let h = x.restart(h).await;
    x.until(&h, key, "the result", async || ready(&x) == 1)
        .await;
    assert_eq!(ids(&x, m), [op.id, op.id]);
    let row = RuntimeOpRepo::get(&*x.w.store, op.id).await.unwrap();
    assert_eq!(row.unwrap().state, OpState::Succeeded);
    x.passes(&h, key, 3).await;
    assert_eq!(ready(&x), 1);
}

/// Two failed revisions, then success: one `policy_update_failed` per failed op with its own
/// id, then `policy_updated` for the third.
async fn failed_revisions_each_get_their_result() {
    let x = ExecWorld::new();
    let (agents, h) = x.running(&["worker"]).await;
    let a = agents[0].id;
    let s = sref(&x.live(a).await);
    x.runtime.block(M::UpdatePolicy, None);
    x.apply_many(2, vec![network_change("worker")]).await;
    h.enqueue(QueueKey::Agent(a));
    for round in 1..=2 {
        x.held(M::UpdatePolicy, 1).await;
        // The next pass waits on its policy read until this revision has failed.
        x.runtime.block(M::PolicyStatus, None);
        x.runtime.release(M::UpdatePolicy, None);
        let sent = async || ids(&x, M::UpdatePolicy).len() == round;
        support::exec::within(support::exec::FIVE_S, "the update", sent).await;
        x.runtime.block(M::UpdatePolicy, None);
        let failed = PolicyLoadStatus::Failed {
            error: "bad".to_owned(),
        };
        x.runtime.inner.set_policy_status(&s, failed).unwrap();
        x.runtime.release(M::PolicyStatus, None);
        h.enqueue(QueueKey::Agent(a));
    }
    x.held(M::UpdatePolicy, 1).await;
    x.runtime.release(M::UpdatePolicy, None);
    x.status_is(&h, a, AgentStatus::Running).await;
    let sent = ids(&x, M::UpdatePolicy);
    assert_eq!(sent.len(), 3);
    let results: Vec<(String, OpId)> = x
        .bodies(StreamRef::Agent(a))
        .into_iter()
        .filter_map(|b| match b {
            EntryBody::PolicyUpdateFailed(f) => Some((f.error_code, f.op_id)),
            EntryBody::PolicyUpdated(u) => Some(("updated".to_owned(), u.op_id)),
            _ => None,
        })
        .collect();
    let want = [
        ("policy_load_failed".to_owned(), sent[0]),
        ("policy_load_failed".to_owned(), sent[1]),
        ("updated".to_owned(), sent[2]),
    ];
    assert_eq!(results, want);
}
