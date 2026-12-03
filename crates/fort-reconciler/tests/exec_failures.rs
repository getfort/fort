//! Failed runtime calls, one case per `classify` row (impl-plan "Failed runtime calls"): what a
//! write's error means for its op, its result entry and the agent's status. No contract id:
//! the rows are design/06 §3.11's table, which RTM-006 and RTM-011 build on.

// Test helpers panic on failure; the no-panic rule covers production paths (engineering-standards §5).
#![allow(
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::many_single_char_names
)]

#[path = "exec_failures/recovery_evidence.rs"]
mod recovery_evidence;
mod support;

use std::time::Duration;

use fort_core::ledger::StreamRef;
use fort_core::ledger::payload::{AgentChange, EntryBody, SandboxDeleteOutcome};
use fort_core::runtime::{OpId, Runtime as _, RuntimeError, SandboxPhase};
use fort_reconciler::QueueKey;
use fort_store::repos::RuntimeOpRepo;
use fort_store::types::{AgentStatus, Desired, OpKind, OpState, RuntimeOp};
use fort_testkit::RuntimeMethod as M;
use support::exec::{B1, Event, ExecWorld, network_change};
use support::faults::{Step, denied, open_op, rejected, unavailable};

const FP: &str = "FAILED_PRECONDITION";

fn ids(x: &ExecWorld, m: M) -> Vec<OpId> {
    let writes = x.log.writes().into_iter().filter(|w| w.0 == m);
    writes.map(|w| w.1).collect()
}

async fn op(x: &ExecWorld, id: OpId) -> RuntimeOp {
    RuntimeOpRepo::get(&*x.w.store, id).await.unwrap().unwrap()
}

fn failed_code(x: &ExecWorld, a: fort_core::AgentId, id: OpId) -> Option<String> {
    x.bodies(StreamRef::Agent(a))
        .into_iter()
        .find_map(|b| match b {
            EntryBody::PolicyUpdateFailed(f) if f.op_id == id => Some(f.error_code),
            EntryBody::DeployFailed(f) if f.op_id == id => Some(f.error_code),
            _ => None,
        })
}

#[tokio::test]
async fn rejected_create_ends_failed() {
    let x = ExecWorld::new();
    let a = x.agent().await;
    x.runtime
        .inner
        .fail_next(M::CreateAgent, rejected("INVALID_ARGUMENT"), 1);
    let h = x.spawn();
    x.status_is(&h, a.id, AgentStatus::Failed).await;
    x.passes(&h, QueueKey::Agent(a.id), 5).await;
    let sent = ids(&x, M::CreateAgent);
    assert_eq!(sent.len(), 1, "no replay");
    let row = op(&x, sent[0]).await;
    assert_eq!(
        (row.state, row.last_error.as_str()),
        (OpState::Failed, "invalid_argument")
    );
    assert_eq!(x.row(a.id).await.status_reason, "deploy_failed");
    assert_eq!(
        failed_code(&x, a.id, sent[0]).as_deref(),
        Some("invalid_argument")
    );
}

#[tokio::test]
async fn rejected_update_keeps_last_known_good() {
    let x = ExecWorld::new();
    let (agents, h) = x.running(&["worker"]).await;
    let a = agents[0].id;
    let before = x.live(a).await;
    x.runtime
        .inner
        .fail_next(M::UpdatePolicy, rejected("INVALID_ARGUMENT"), 1);
    x.apply_many(2, vec![network_change("worker")]).await;
    x.status_is(&h, a, AgentStatus::Failed).await;
    assert_eq!(x.row(a).await.status_reason, "policy_update_failed");
    let sent = ids(&x, M::UpdatePolicy);
    assert_eq!(op(&x, sent[0]).await.state, OpState::Failed);
    assert_eq!(
        failed_code(&x, a, sent[0]).as_deref(),
        Some("invalid_argument")
    );
    // The last-known-good sandbox runs on, unrecorded and uncommitted to the new bundle.
    let row = x.live(a).await;
    assert_eq!(
        (row.sandbox_id, row.bundle_hash, row.hashes),
        (before.sandbox_id, B1, before.hashes)
    );
    let commits = x
        .log
        .registry()
        .into_iter()
        .filter(|e| matches!(e, Event::Commit { .. }));
    assert_eq!(commits.count(), 1, "only the create's commit");
}

#[tokio::test]
async fn rejected_update_after_a_newer_apply_keeps_it() {
    // Update A is rejected after apply B: A's result is written, B's row is not failed.
    let x = ExecWorld::new();
    let (agents, h) = x.running(&["worker"]).await;
    let a = agents[0].id;
    x.runtime.block(M::UpdatePolicy, None);
    x.apply_many(2, vec![network_change("worker")]).await;
    h.enqueue(QueueKey::Agent(a));
    x.held(M::UpdatePolicy, 1).await;
    let network = vec![fort_core::ledger::payload::AgentSection::Network];
    let b = (
        "worker",
        support::hashes(1, 3),
        Some(AgentChange::Changed),
        network,
    );
    x.apply_many(3, vec![b]).await;
    let rejection = rejected("INVALID_ARGUMENT");
    x.runtime.inner.fail_next(M::UpdatePolicy, rejection, 1);
    x.runtime.release(M::UpdatePolicy, None);
    x.until(&h, QueueKey::Agent(a), "B applied", async || {
        x.advance(Duration::from_secs(30));
        x.live(a).await.hashes == support::hashes(1, 3)
    })
    .await;
    let first = ids(&x, M::UpdatePolicy)[0];
    assert_eq!(
        failed_code(&x, a, first).as_deref(),
        Some("invalid_argument")
    );
}

#[tokio::test]
async fn rejected_update_with_an_apply_before_its_transition() {
    // Apply B commits after the failure read the row, before its transition: B is not failed.
    let x = ExecWorld::flaky();
    let (agents, h) = x.running(&["worker"]).await;
    let a = agents[0].id;
    x.runtime.block(M::UpdatePolicy, None);
    x.apply_many(2, vec![network_change("worker")]).await;
    h.enqueue(QueueKey::Agent(a));
    x.held(M::UpdatePolicy, 1).await;
    let rejection = rejected("INVALID_ARGUMENT");
    x.runtime.inner.fail_next(M::UpdatePolicy, rejection, 1);
    let (arrived, go) = x.faults().pause_transition();
    x.runtime.release(M::UpdatePolicy, None);
    arrived.await.unwrap();
    let network = vec![fort_core::ledger::payload::AgentSection::Network];
    let b = (
        "worker",
        support::hashes(1, 3),
        Some(AgentChange::Changed),
        network,
    );
    x.apply_many(3, vec![b]).await;
    go.send(()).unwrap();
    x.until(&h, QueueKey::Agent(a), "B applied", async || {
        x.advance(Duration::from_secs(30));
        x.live(a).await.hashes == support::hashes(1, 3)
    })
    .await;
}

#[tokio::test]
async fn refusal_cut_before_its_finish_is_kept() {
    // A rejected create, a denied create and a rejected update (also with the sandbox stopped
    // before the restart, which moves its resource version), each with a crash after its status and before
    // its op's finish: the op ends with the refusal, never as lost.
    let wants = [
        "deploy_failed",
        "denied",
        "policy_update_failed",
        "policy_update_failed",
    ];
    for (case, want) in wants.iter().enumerate() {
        let mut x = ExecWorld::flaky();
        let (a, h, m) = if case >= 2 {
            let (agents, h) = x.running(&["worker"]).await;
            let e = rejected("INVALID_ARGUMENT");
            x.runtime.inner.fail_next(M::UpdatePolicy, e, 1);
            x.apply_many(2, vec![network_change("worker")]).await;
            (agents[0].id, h, M::UpdatePolicy)
        } else {
            let a = x.agent().await.id;
            let e = [rejected("INVALID_ARGUMENT"), denied("interceptor")][case].clone();
            x.runtime.inner.fail_next(M::CreateAgent, e, 1);
            (a, x.spawn(), M::CreateAgent)
        };
        x.faults().fail_at(Step::Finish, 1);
        h.enqueue(QueueKey::Agent(a));
        let cut = async || x.faults().pending(Step::Finish) == 0;
        support::exec::within(support::exec::FIVE_S, "the cut", cut).await;
        let sent = ids(&x, m)[0];
        if case == 3 {
            // The sandbox stops before recovery: a new resource version.
            let s = support::faults::sref(&x.live(a).await);
            let stopped = vec![(SandboxPhase::Stopped, 1)];
            x.runtime.inner.script_phases(&s, stopped).unwrap();
            x.runtime.inner.tick();
        }
        let h = x.restart(h).await;
        x.until(&h, QueueKey::Agent(a), "finished", async || {
            op(&x, sent).await.state == OpState::Failed
        })
        .await;
        assert_eq!(op(&x, sent).await.last_error, *want);
        let lost = ["create_lost", "update_lost"];
        assert!(!lost.contains(&failed_code(&x, a, sent).unwrap_or_default().as_str()));
        if case == 1 {
            x.running_at(&h, a, 2).await;
        }
    }
}

#[tokio::test]
async fn already_exists_create_links_by_name() {
    let mut x = ExecWorld::new();
    let a = x.agent().await;
    x.runtime
        .inner
        .fail_after_apply(M::CreateAgent, unavailable(), 1);
    let h = x.spawn();
    h.enqueue(QueueKey::Agent(a.id));
    let first = open_op(&x, OpKind::CreateSandbox, 1).await;
    x.runtime
        .inner
        .fail_next(M::CreateAgent, RuntimeError::AlreadyExists, 1);
    let h = x.restart_after_creating_registered(h, &first).await;
    x.running_at(&h, a.id, 1).await;
    assert_eq!(ids(&x, M::CreateAgent), [first.id, first.id]);
    x.assert_inner_create_calls(&[first.id, first.id]);
    assert_eq!(x.runtime.inner.sandboxes().len(), 1);
    assert_eq!(op(&x, first.id).await.state, OpState::Succeeded);
    x.assert_original_create(a.id, first.id).await;
}

#[tokio::test]
async fn conflict_update_is_replanned() {
    let x = ExecWorld::new();
    let (agents, h) = x.running(&["worker"]).await;
    let a = agents[0].id;
    x.runtime
        .inner
        .fail_next(M::UpdatePolicy, RuntimeError::Conflict, 1);
    x.apply_many(2, vec![network_change("worker")]).await;
    x.until(&h, QueueKey::Agent(a), "the conflict", async || {
        !ids(&x, M::UpdatePolicy).is_empty()
    })
    .await;
    // Asked again once its `next_attempt_at` (the conflict's own time) has passed.
    x.advance(Duration::from_secs(1));
    x.until(&h, QueueKey::Agent(a), "updated", async || {
        x.live(a).await.hashes == support::hashes(1, 2)
    })
    .await;
    let sent = ids(&x, M::UpdatePolicy);
    assert_eq!(sent.len(), 2);
    assert_ne!(sent[0], sent[1], "replanned with a fresh op");
    let first = op(&x, sent[0]).await;
    assert_eq!(
        (first.state, first.last_error.as_str()),
        (OpState::Failed, "conflict")
    );
    assert_eq!(failed_code(&x, a, sent[0]).as_deref(), Some("conflict"));
    x.status_is(&h, a, AgentStatus::Running).await;
}

#[tokio::test]
async fn failed_precondition_delete_is_retried() {
    let x = ExecWorld::new();
    let (agents, h) = x.running(&["worker"]).await;
    let a = agents[0].id;
    x.runtime.inner.fail_next(M::Delete, rejected(FP), 1);
    x.apply(2, support::hashes(1, 1), AgentChange::Removed, vec![])
        .await;
    h.enqueue(QueueKey::Agent(a));
    let first = open_op(&x, OpKind::DeleteSandbox, 1).await;
    x.passes(&h, QueueKey::Agent(a), 5).await;
    assert_eq!(ids(&x, M::Delete), [first.id], "it stays issued");
    x.advance(Duration::from_secs(10));
    x.status_is(&h, a, AgentStatus::Deleted).await;
    let sent = ids(&x, M::Delete);
    assert_eq!(sent.len(), 2);
    assert_ne!(sent[1], first.id);
}

#[tokio::test]
async fn failed_precondition_start_waits_for_stopped() {
    let x = ExecWorld::new();
    let (agents, h) = x.running(&["worker"]).await;
    let (a, key) = (agents[0].id, QueueKey::Agent(agents[0].id));
    let s = support::faults::sref(&x.live(a).await);
    x.stop(fort_core::approval::StopScope::Agent(a), 1);
    x.status_is(&h, a, AgentStatus::Stopped).await;
    x.runtime.inner.fail_next(M::Start, rejected(FP), 1);
    x.runtime.block(M::Start, None);
    x.release(fort_core::approval::StopScope::Agent(a));
    h.enqueue(key);
    x.held(M::Start, 1).await;
    // Still Stopping: the op stays issued, nothing else goes out.
    let phase = |p| vec![(p, 1)];
    x.runtime
        .inner
        .script_phases(&s, phase(SandboxPhase::Stopping))
        .unwrap();
    x.runtime.inner.tick();
    let observed = x.runtime.inner.get_agent(&s).await.unwrap().unwrap();
    assert_eq!(observed.phase, SandboxPhase::Stopping);
    x.runtime.release(M::Start, None);
    x.passes(&h, key, 10).await;
    let first = ids(&x, M::Start);
    let original = op(&x, first[0]).await;
    let diagnostic = if original.state == OpState::Issued {
        None
    } else {
        Some(recovery_evidence::start_failure_context(&x, a, &s).await)
    };
    assert_eq!(original.state, OpState::Issued, "{diagnostic:?}");
    assert_eq!(first.len(), 1);
    assert_eq!(x.status(a).await, AgentStatus::Restarting);
    // Seen Stopped: a fresh Start brings it up.
    x.runtime
        .inner
        .script_phases(&s, phase(SandboxPhase::Stopped))
        .unwrap();
    x.runtime.inner.tick();
    x.status_is(&h, a, AgentStatus::Running).await;
    let starts = ids(&x, M::Start);
    assert_eq!(starts.len(), 2);
    assert_ne!(starts[0], starts[1]);
    assert_eq!(starts[0], first[0]);
}

#[tokio::test]
async fn not_found_start_is_abandoned_then_row_18() {
    let x = ExecWorld::new();
    let (agents, h) = x.running(&["worker"]).await;
    let a = agents[0].id;
    x.stop(fort_core::approval::StopScope::Agent(a), 1);
    x.status_is(&h, a, AgentStatus::Stopped).await;
    x.runtime
        .inner
        .fail_next(M::Start, RuntimeError::NotFound, 1);
    x.release(fort_core::approval::StopScope::Agent(a));
    x.until(&h, QueueKey::Agent(a), "the Start sent", async || {
        !ids(&x, M::Start).is_empty()
    })
    .await;
    let start = ids(&x, M::Start)[0];
    x.until(&h, QueueKey::Agent(a), "the Start abandoned", async || {
        op(&x, start).await.state == OpState::Abandoned
    })
    .await;
    // Its deadline passes: row 18 replaces the sandbox.
    x.advance(Duration::from_mins(6));
    x.status_is(&h, a, AgentStatus::Pending).await;
    x.advance(Duration::from_mins(1));
    x.running_at(&h, a, 2).await;
}

#[tokio::test]
async fn replay_refused_as_reused_id_is_observed() {
    // A replayed create refused as a reused id: settled by name, never `failed`.
    let mut x = ExecWorld::new();
    let a = x.agent().await;
    x.runtime
        .inner
        .fail_after_apply(M::CreateAgent, unavailable(), 1);
    let h = x.spawn();
    h.enqueue(QueueKey::Agent(a.id));
    let create = open_op(&x, OpKind::CreateSandbox, 1).await;
    x.runtime.inner.fail_next(M::CreateAgent, rejected(FP), 1);
    let h = x.restart_after_creating_registered(h, &create).await;
    x.running_at(&h, a.id, 1).await;
    assert_eq!(ids(&x, M::CreateAgent), [create.id, create.id]);
    x.assert_inner_create_calls(&[create.id, create.id]);
    x.assert_original_create(a.id, create.id).await;
    assert_eq!(
        failed_code(&x, a.id, create.id),
        None,
        "never deploy_failed"
    );
    // A replayed update refused so: observed (no revision of it: lost), never `failed`; the
    // planner's fresh update loads.
    x.runtime.inner.fail_next(M::UpdatePolicy, unavailable(), 1);
    x.apply_many(2, vec![network_change("worker")]).await;
    h.enqueue(QueueKey::Agent(a.id));
    let update = open_op(&x, OpKind::UpdatePolicy, 1).await;
    x.runtime.inner.fail_next(M::UpdatePolicy, rejected(FP), 1);
    x.until(&h, QueueKey::Agent(a.id), "the update lost", async || {
        op(&x, update.id).await.state == OpState::Abandoned
    })
    .await;
    x.advance(Duration::from_secs(1));
    x.until(&h, QueueKey::Agent(a.id), "updated", async || {
        x.live(a.id).await.hashes == support::hashes(1, 2)
    })
    .await;
    let sent = ids(&x, M::UpdatePolicy);
    assert_eq!(&sent[..2], [update.id, update.id]);
    assert_ne!(sent[2], update.id);
    assert_eq!(op(&x, update.id).await.state, OpState::Abandoned);
    assert_eq!(
        failed_code(&x, a.id, update.id).as_deref(),
        Some("update_lost")
    );
    assert_ne!(x.status(a.id).await, AgentStatus::Failed);
}

#[tokio::test]
async fn replay_refused_or_broken_project_and_create() {
    // A replayed `DeleteProject` refused as a reused id is abandoned; a fresh op goes out.
    let x = ExecWorld::new();
    x.w.apply(1, vec![]).await;
    let p = support::exec::project(&x).await;
    x.runtime
        .inner
        .fail_next(M::DeleteProject, unavailable(), 1);
    x.w.apply_with(2, Desired::Absent, vec![]).await;
    let h = x.spawn();
    let key = QueueKey::Project(p.id);
    h.enqueue(key);
    let old = open_op(&x, OpKind::DeleteProject, 1).await;
    x.runtime.inner.fail_next(M::DeleteProject, rejected(FP), 1);
    x.until(&h, key, "the project deleted", async || {
        let system = x.bodies(StreamRef::System);
        system
            .iter()
            .any(|b| matches!(b, EntryBody::ProjectDeleted(_)))
    })
    .await;
    let sent = ids(&x, M::DeleteProject);
    assert_eq!(&sent[..2], [old.id, old.id]);
    assert_ne!(sent[2], old.id);
    assert_eq!(op(&x, old.id).await.state, OpState::Abandoned);
    // A `Protocol` error on a replayed create leaves the op issued; the next replay links.
    let x = ExecWorld::new();
    let a = x.agent().await;
    let key = QueueKey::Agent(a.id);
    x.runtime.inner.fail_next(M::CreateAgent, unavailable(), 1);
    let h = x.spawn();
    h.enqueue(key);
    let create = open_op(&x, OpKind::CreateSandbox, 1).await;
    let broken = RuntimeError::Protocol {
        detail: "garbled".to_owned(),
    };
    x.runtime.inner.fail_next(M::CreateAgent, broken, 1);
    // The op is checked between the failed replay and the next one. The passes `until`
    // enqueues skip the retry backoff, so without gates the next replay could follow the
    // failed one within one of its checks (SPA-608). The failing replay waits at its gate;
    // then every later pass waits at its governance read, so no further replay goes out.
    x.runtime.block(M::CreateAgent, None);
    x.until(&h, key, "the replay held", async || {
        x.runtime.waiting(M::CreateAgent) == 1
    })
    .await;
    x.runtime.block(M::Info, None);
    x.runtime.release(M::CreateAgent, None);
    let replayed = async || ids(&x, M::CreateAgent).len() == 2;
    support::exec::within(support::exec::FIVE_S, "the replay", replayed).await;
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(op(&x, create.id).await.state, OpState::Issued);
    assert_eq!(ids(&x, M::CreateAgent), [create.id; 2]);
    x.runtime.release(M::Info, None);
    x.running_at(&h, a.id, 1).await;
    assert_eq!(ids(&x, M::CreateAgent), [create.id; 3]);
}

#[tokio::test]
async fn denied_records_its_grpc_code() {
    for (reason, code) in [
        ("unauthenticated", "UNAUTHENTICATED"),
        ("interceptor", "PERMISSION_DENIED"),
    ] {
        let x = ExecWorld::new();
        let a = x.agent().await;
        x.runtime.inner.fail_next(M::CreateAgent, denied(reason), 1);
        let h = x.spawn();
        h.enqueue(QueueKey::Agent(a.id));
        let denials = async || {
            let system = x.bodies(StreamRef::System).into_iter();
            system
                .filter_map(|b| match b {
                    EntryBody::RuntimeWriteDenied(d) => Some(d),
                    _ => None,
                })
                .collect::<Vec<_>>()
        };
        let what = format!("{reason} reported");
        support::exec::within(support::exec::FIVE_S, &what, async || {
            !denials().await.is_empty()
        })
        .await;
        let d = denials().await.remove(0);
        let sent = ids(&x, M::CreateAgent)[0];
        assert_eq!(d.op_id, sent.to_string());
        assert_eq!(
            (d.rpc.as_str(), d.grpc_code.as_str()),
            ("CreateSandbox", code)
        );
        assert_eq!(d.target, op(&x, sent).await.target);
        drop(h);
    }
}
