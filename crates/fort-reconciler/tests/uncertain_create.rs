//! SPA-620: a create the runtime answers with an unknown outcome (`Timeout`, OpenShell's
//! `REQUEST_OUTCOME_UNCERTAIN`) is never replayed under its id, which could only come back
//! uncertain again. It is settled by observation: linked at once when the gateway created it
//! (lane F's run B), or given up after 60 s and redeployed under a new op when it did not (runs A
//! and C). Real reconciler, wrapped fakes, a test clock for the window.

// Test helpers panic on failure; the no-panic rule covers production paths (engineering-standards §5).
#![allow(clippy::unwrap_used, clippy::panic, clippy::indexing_slicing)]

mod support;

use std::time::Duration;

use fort_config::ConfigDuration;
use fort_core::AgentId;
use fort_core::ledger::StreamRef;
use fort_core::ledger::payload::EntryBody;
use fort_core::runtime::{OpId, ProjectState, RuntimeError};
use fort_reconciler::QueueKey;
use fort_store::repos::ProjectRepo;
use fort_store::repos::RuntimeOpRepo;
use fort_store::types::{AgentStatus, OpKind, OpState};
use fort_testkit::RuntimeMethod as M;
use support::adopt_world::sandbox_n;
use support::exec::{ExecWorld, within};
use support::faults::open_op;

/// The request ids of every `CreateAgent` call, in order.
fn creates(x: &ExecWorld) -> Vec<OpId> {
    let writes = x.log.writes().into_iter().filter(|w| w.0 == M::CreateAgent);
    writes.map(|w| w.1).collect()
}

/// `deploy_failed {create_lost}` of `op` is in the agent's stream.
fn lost(x: &ExecWorld, a: AgentId, op: OpId) -> bool {
    x.bodies(StreamRef::Agent(a)).into_iter().any(|b| {
        matches!(b, EntryBody::DeployFailed(f) if f.op_id == op && f.error_code == "create_lost")
    })
}

async fn state(x: &ExecWorld, op: OpId) -> OpState {
    x.w.store.get(op).await.unwrap().unwrap().state
}

/// No sandbox of the agent was ever orphaned.
fn no_orphan(x: &ExecWorld) -> bool {
    !x.bodies(StreamRef::System)
        .iter()
        .any(|b| matches!(b, EntryBody::SandboxOrphaned(_)))
}

/// An uncertain create that is absent: open, with no same-id replay, through 50 s after the
/// uncertain answer, and given up by 62 s (60 s, not the 5 minutes of another absent create);
/// then `create_lost`, and the agent is redeployed under a new op. `attempts`: the op's sends.
async fn given_up_at_60_s_then_new_op(
    x: &ExecWorld,
    h: &fort_reconciler::Handle,
    a: AgentId,
    attempts: u32,
) {
    let op = open_op(x, OpKind::CreateSandbox, attempts).await.id;
    let sent = creates(x);
    x.advance(Duration::from_secs(50));
    x.passes(h, QueueKey::Agent(a), 10).await;
    assert_eq!(state(x, op).await, OpState::Issued, "open before 60 s");
    assert_eq!(creates(x), sent, "never replayed under its id");
    assert!(!lost(x, a, op));
    x.advance(Duration::from_secs(12));
    x.passes(h, QueueKey::Agent(a), 10).await;
    assert!(lost(x, a, op), "given up by 62 s: {:?}", x.kinds(a));
    x.until(
        h,
        QueueKey::Agent(a),
        "running under a new op",
        async || {
            x.advance(Duration::from_secs(1));
            x.status(a).await == AgentStatus::Running
        },
    )
    .await;
    assert_eq!(state(x, op).await, OpState::Abandoned);
    let all = creates(x);
    assert_eq!(&all[..sent.len()], sent.as_slice());
    let fresh = &all[sent.len()..];
    assert!(
        !fresh.is_empty() && fresh.iter().all(|o| *o != op),
        "{all:?}"
    );
}

// Run B (cctel): the gateway created the sandbox and still answered uncertain. It is linked by
// its op-id at once, with no settle window, no second create and no orphan.
#[tokio::test]
async fn spa_620_run_b_created_then_uncertain_is_linked_at_once() {
    // contract: RTM-006
    let x = ExecWorld::new();
    let a = x.agent().await;
    x.runtime
        .inner
        .fail_after_apply(M::CreateAgent, RuntimeError::Timeout, 1);
    let h = x.spawn();
    h.enqueue(QueueKey::Agent(a.id));
    x.status_is(&h, a.id, AgentStatus::Running).await;
    assert_eq!(creates(&x).len(), 1, "no second create");
    assert_eq!(x.runtime.inner.sandboxes().len(), 1);
    let none_lost = !x
        .bodies(StreamRef::Agent(a.id))
        .iter()
        .any(|b| matches!(b, EntryBody::DeployFailed(_)));
    assert!(none_lost, "{:?}", x.kinds(a.id));
    assert!(no_orphan(&x));
}

// Run A: uncertain at once, nothing was created: no same-id replay, given up at 60 s (not 5
// minutes), and redeployed under a new op id.
#[tokio::test]
async fn spa_620_run_a_uncertain_and_absent_redeploys_under_a_new_op() {
    // contract: RTM-006
    let x = ExecWorld::new();
    let a = x.agent().await;
    x.runtime
        .inner
        .fail_next(M::CreateAgent, RuntimeError::Timeout, 1);
    let h = x.spawn();
    h.enqueue(QueueKey::Agent(a.id));
    given_up_at_60_s_then_new_op(&x, &h, a.id, 1).await;
    assert_eq!(x.runtime.inner.sandboxes().len(), 1, "one sandbox");
}

// Run C: INTERNAL first (`Protocol`: kept open and replayed under its id), then the replay is
// uncertain: from there, as run A.
#[tokio::test]
async fn spa_620_run_c_internal_then_uncertain_redeploys_under_a_new_op() {
    // contract: RTM-006
    let x = ExecWorld::new();
    let a = x.agent().await;
    let internal = RuntimeError::Protocol {
        detail: "INTERNAL".to_owned(),
    };
    x.runtime
        .inner
        .fail_then(M::CreateAgent, internal, RuntimeError::Timeout);
    let h = x.spawn();
    h.enqueue(QueueKey::Agent(a.id));
    x.until(&h, QueueKey::Agent(a.id), "the replay sent", async || {
        x.advance(Duration::from_secs(1));
        creates(&x).len() >= 2
    })
    .await;
    let sent = creates(&x);
    assert_eq!(
        sent[0], sent[1],
        "the Protocol answer is replayed under its id"
    );
    given_up_at_60_s_then_new_op(&x, &h, a.id, 2).await;
    assert_eq!(x.runtime.inner.sandboxes().len(), 1, "one sandbox");
}

// A project write answered uncertain is abandoned, never replayed under its id, and the planner
// issues a fresh op, which brings the project to `ready` (classify's `failed_project`).
#[tokio::test]
async fn spa_620_uncertain_project_write_is_abandoned_for_a_fresh_op() {
    let x = ExecWorld::new();
    let a = x.agent().await;
    let store = &*x.w.store;
    store
        .set_state(a.project_id, ProjectState::Pending, "", support::at(0))
        .await
        .unwrap();
    x.runtime
        .inner
        .fail_next(M::EnsureProject, RuntimeError::Timeout, 1);
    let h = x.spawn();
    let key = QueueKey::Project(a.project_id);
    let org = fort_store::types::OrgId::default();
    x.until(&h, key, "project ready", async || {
        x.advance(Duration::from_secs(1));
        let project = store.resolve(&org, &a.project_id.to_string()).await;
        project.unwrap().unwrap().state == ProjectState::Ready
    })
    .await;
    let sent: Vec<OpId> = x
        .log
        .writes()
        .into_iter()
        .filter(|write| write.0 == M::EnsureProject)
        .map(|write| write.1)
        .collect();
    assert_eq!(sent.len(), 2, "{sent:?}");
    assert_ne!(sent[0], sent[1], "a fresh op, not a same-id replay");
    assert_eq!(state(&x, sent[0]).await, OpState::Abandoned);
    assert_eq!(state(&x, sent[1]).await, OpState::Succeeded);
}

// A sandbox of the abandoned op that lands only after the redeploy is an orphan of a generation
// the agent left: stopped (and deleted) by adoption, while the agent keeps its new sandbox. One of
// the two safe outcomes (coordinator decision on #412); one landing before the redeploy is
// adopted under RTM-003 instead.
#[tokio::test]
async fn spa_620_late_landing_after_redeploy_is_an_orphan() {
    // contract: RTM-006
    let mut x = ExecWorld::new();
    x.w.deps.config.resync_interval = ConfigDuration::from_secs(5);
    let a = x.agent().await;
    x.runtime
        .inner
        .fail_next(M::CreateAgent, RuntimeError::Timeout, 1);
    let h = x.spawn();
    h.enqueue(QueueKey::Agent(a.id));
    let old = open_op(&x, OpKind::CreateSandbox, 1).await.id;
    given_up_at_60_s_then_new_op(&x, &h, a.id, 1).await;
    let late = sandbox_n(1, a.id, &[("fort.io/op-id", old.to_string())]);
    x.runtime.inner.oob_add(late);
    within(
        Duration::from_secs(20),
        "the late sandbox stopped",
        async || {
            x.runtime
                .entered(M::Stop)
                .iter()
                .any(|t| t == "proj/orphan1")
        },
    )
    .await;
    assert_eq!(
        x.status(a.id).await,
        AgentStatus::Running,
        "the agent keeps its sandbox"
    );
    let orphaned = x
        .bodies(StreamRef::System)
        .iter()
        .any(|b| matches!(b, EntryBody::SandboxOrphaned(_)));
    assert!(orphaned, "recorded as an orphan");
}
