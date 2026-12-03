//! Denied writes (question 7, decided (a) on #156): a denied create goes `pending` with reason
//! `runtime_write_denied`; a denied update, start, delete or project write stays open as its own
//! retry and keeps the agent's status (an open Start holds the agent's other plans);
//! `runtime_write_denied` is written once per op. No contract id.

// Test helpers panic on failure; the no-panic rule covers production paths (engineering-standards §5).
#![allow(
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::many_single_char_names
)]

mod support;

use std::time::Duration;

use fort_core::Generation;
use fort_core::approval::StopScope;
use fort_core::ledger::StreamRef;
use fort_core::ledger::payload::{EntryBody, RuntimeWriteDenied};
use fort_core::runtime::{PolicyLoadStatus, ProjectState};
use fort_reconciler::QueueKey;
use fort_store::repos::{ProjectRepo, RuntimeOpRepo, SandboxMapRepo};
use fort_store::types::{AgentStatus, OpKind, OpState};
use fort_testkit::RuntimeMethod as M;
use support::exec::{ExecWorld, FIVE_S, network_change, within};
use support::faults::{denied, ids, lose_at_limit, open_op, sref, state, unavailable};

fn denials(x: &ExecWorld) -> Vec<RuntimeWriteDenied> {
    let system = x.bodies(StreamRef::System).into_iter();
    system
        .filter_map(|b| match b {
            EntryBody::RuntimeWriteDenied(d) => Some(d),
            _ => None,
        })
        .collect()
}

#[tokio::test]
async fn denied_create_goes_pending() {
    let x = ExecWorld::new();
    let a = x.agent().await;
    x.runtime
        .inner
        .fail_next(M::CreateAgent, denied("interceptor"), 1);
    let h = x.spawn();
    h.enqueue(QueueKey::Agent(a.id));
    within(FIVE_S, "the denial", async || !denials(&x).is_empty()).await;
    tokio::time::sleep(Duration::from_millis(50)).await;
    let op = ids(&x, M::CreateAgent)[0];
    let row = RuntimeOpRepo::get(&*x.w.store, op).await.unwrap().unwrap();
    assert_eq!(
        (row.state, row.last_error.as_str()),
        (OpState::Failed, "denied")
    );
    let r = x.row(a.id).await;
    assert_eq!(
        (r.status, r.status_reason.as_str()),
        (AgentStatus::Pending, "runtime_write_denied")
    );
    assert_eq!(r.next_attempt_at, None, "retried at the next resync");
    // Credentials back: the next pass creates the next generation.
    x.running_at(&h, a.id, 2).await;
    assert_eq!(denials(&x).len(), 1);
}

#[tokio::test]
async fn denied_delete_keeps_crashed() {
    let x = ExecWorld::new();
    let (agents, h) = x.running(&["worker"]).await;
    let a = agents[0].id;
    x.runtime
        .inner
        .fail_next(M::Delete, denied("gateway_extension_auth"), 2);
    lose_at_limit(&x, &h, a).await;
    let first = open_op(&x, OpKind::DeleteSandbox, 1).await;
    // Denied: the op stays open, the agent `crashed`, and nothing goes out before the backoff.
    x.passes(&h, QueueKey::Agent(a), 10).await;
    assert_eq!(ids(&x, M::Delete), [first.id]);
    assert_eq!(state(&x, first.id).await, OpState::Issued);
    assert_eq!(x.status(a).await, AgentStatus::Crashed);
    // The retries: a fresh op each, on a doubling backoff, until the gateway lets it through.
    x.advance(Duration::from_secs(10));
    x.until(&h, QueueKey::Agent(a), "a fresh delete", async || {
        ids(&x, M::Delete).len() >= 2
    })
    .await;
    x.advance(Duration::from_secs(30));
    x.until(&h, QueueKey::Agent(a), "the sandbox gone", async || {
        x.runtime.inner.sandboxes().is_empty()
    })
    .await;
    let sent = ids(&x, M::Delete);
    assert_eq!(sent.len(), 3);
    assert_eq!(x.status(a).await, AgentStatus::Crashed);
    // One denial entry per op, each with its own id.
    let reported: Vec<String> = denials(&x).into_iter().map(|d| d.op_id).collect();
    assert_eq!(reported, [sent[0].to_string(), sent[1].to_string()]);
    assert!(denials(&x).iter().all(|d| d.rpc == "DeleteSandbox"));
}

#[tokio::test]
async fn denied_entry_once_per_op() {
    let x = ExecWorld::new();
    let a = x.agent().await;
    let s = &*x.w.store;
    s.set_state(a.project_id, ProjectState::Pending, "", support::at(0))
        .await
        .unwrap();
    x.runtime
        .inner
        .fail_next(M::EnsureProject, denied("interceptor"), 3);
    let h = x.spawn();
    let key = QueueKey::Project(a.project_id);
    let org = fort_store::types::OrgId::default();
    x.until(&h, key, "project ready", async || {
        let p = s.resolve(&org, &a.project_id.to_string()).await;
        p.unwrap().unwrap().state == ProjectState::Ready
    })
    .await;
    // Denied three times, the same op each time: one entry for it.
    let sent = ids(&x, M::EnsureProject);
    assert_eq!(sent.len(), 4);
    assert!(sent.iter().all(|op| *op == sent[0]));
    let reported = denials(&x);
    assert_eq!(reported.len(), 1, "{reported:?}");
    assert_eq!(reported[0].op_id, sent[0].to_string());
    assert_eq!(reported[0].rpc, "CreateWorkspace");
    assert_eq!(state(&x, sent[0]).await, OpState::Succeeded);
}

#[tokio::test]
async fn denied_update_keeps_running_and_retries() {
    let x = ExecWorld::new();
    let (agents, h) = x.running(&["worker"]).await;
    let (a, key) = (agents[0].id, QueueKey::Agent(agents[0].id));
    x.runtime
        .inner
        .fail_next(M::UpdatePolicy, denied("gateway_extension_auth"), 2);
    x.apply_many(2, vec![network_change("worker")]).await;
    h.enqueue(key);
    within(FIVE_S, "the denial", async || !denials(&x).is_empty()).await;
    let op = ids(&x, M::UpdatePolicy)[0];
    // Open as its own retry: no second update beside it, no Stop, the sandbox runs on.
    x.passes(&h, key, 10).await;
    assert_eq!(ids(&x, M::UpdatePolicy), [op]);
    assert_eq!(state(&x, op).await, OpState::Issued);
    assert_eq!(x.status(a).await, AgentStatus::Updating);
    // Replayed with its own id on the doubling backoff, denied once more, then it loads.
    x.until(&h, key, "updated", async || {
        x.advance(Duration::from_secs(5));
        x.live(a).await.hashes == support::hashes(1, 2)
    })
    .await;
    x.status_is(&h, a, AgentStatus::Running).await;
    assert_eq!(ids(&x, M::UpdatePolicy), [op; 3]);
    assert!(!x.log.write_methods().contains(&M::Stop));
    assert_eq!(denials(&x).len(), 1, "once per op");
}

#[tokio::test]
async fn denied_update_retry_keeps_row_12_count() {
    let x = ExecWorld::new();
    let (agents, h) = x.running(&["worker"]).await;
    let (a, key) = (agents[0].id, QueueKey::Agent(agents[0].id));
    let s = sref(&x.live(a).await);
    x.runtime.block(M::UpdatePolicy, None);
    x.apply_many(2, vec![network_change("worker")]).await;
    h.enqueue(key);
    x.held(M::UpdatePolicy, 1).await;
    // The next pass waits on its policy read until the revision has failed.
    x.runtime.block(M::PolicyStatus, None);
    x.runtime.release(M::UpdatePolicy, None);
    within(FIVE_S, "the update", async || {
        ids(&x, M::UpdatePolicy).len() == 1
    })
    .await;
    let failed = PolicyLoadStatus::Failed {
        error: "bad".to_owned(),
    };
    x.runtime.inner.set_policy_status(&s, failed).unwrap();
    x.runtime
        .inner
        .fail_next(M::UpdatePolicy, denied("interceptor"), 3);
    x.runtime.release(M::PolicyStatus, None);
    // Row 12's retry is denied three times, then loads: its count is never used up again.
    x.until(&h, key, "running", async || {
        x.advance(Duration::from_secs(20));
        x.status(a).await == AgentStatus::Running
    })
    .await;
    let sent = ids(&x, M::UpdatePolicy);
    assert_eq!(sent.len(), 5, "{sent:?}");
    assert!(sent[1..].iter().all(|op| *op == sent[1]));
    assert_eq!(x.live(a).await.hashes, support::hashes(1, 2));
}

#[tokio::test]
async fn denied_start_holds_released_agent() {
    let x = ExecWorld::new();
    let (agents, h) = x.running(&["worker"]).await;
    let (a, key) = (agents[0].id, QueueKey::Agent(agents[0].id));
    x.stop(StopScope::Agent(a), 1);
    x.status_is(&h, a, AgentStatus::Stopped).await;
    x.runtime
        .inner
        .fail_next(M::Start, denied("interceptor"), 2);
    x.release(StopScope::Agent(a));
    x.until(&h, key, "the denial", async || !denials(&x).is_empty())
        .await;
    // Past `ready_timeout`, the open Start holds the agent: no Delete, no `sandbox_lost`.
    x.advance(Duration::from_mins(6));
    x.passes(&h, key, 10).await;
    assert_eq!(x.status(a).await, AgentStatus::Restarting);
    assert!(!x.kinds(a).iter().any(|k| k == "sandbox_lost"));
    // After the backoff, fresh Starts until one goes through: same sandbox and generation.
    x.until(&h, key, "running", async || {
        x.advance(Duration::from_secs(10));
        x.status(a).await == AgentStatus::Running
    })
    .await;
    let starts = ids(&x, M::Start);
    assert_eq!(starts.len(), 3);
    assert!(starts[0] != starts[1] && starts[1] != starts[2]);
    assert!(!x.log.write_methods().contains(&M::Delete));
    assert_eq!(x.row(a).await.generation, Generation::new(1).ok());
    assert_eq!(denials(&x).len(), 2, "one per op");
}

#[tokio::test]
async fn denied_start_survives_a_failed_governance_read() {
    // An overdue denied Start, then `Runtime.info` failing for a while: the op stays open, so no
    // Delete and no new generation once reads recover.
    let x = ExecWorld::new();
    let (agents, h) = x.running(&["worker"]).await;
    let (a, key) = (agents[0].id, QueueKey::Agent(agents[0].id));
    x.stop(StopScope::Agent(a), 1);
    x.status_is(&h, a, AgentStatus::Stopped).await;
    x.runtime
        .inner
        .fail_next(M::Start, denied("interceptor"), 1);
    x.release(StopScope::Agent(a));
    x.until(&h, key, "the denial", async || !denials(&x).is_empty())
        .await;
    x.runtime.inner.fail_next(M::Info, unavailable(), 6);
    x.advance(Duration::from_mins(6));
    x.passes(&h, key, 10).await;
    x.until(&h, key, "running", async || {
        x.advance(Duration::from_secs(10));
        x.status(a).await == AgentStatus::Running
    })
    .await;
    assert!(!x.log.write_methods().contains(&M::Delete));
    assert_eq!(x.row(a).await.generation, Generation::new(1).ok());
}

#[tokio::test]
async fn denied_start_while_creating() {
    let x = ExecWorld::new();
    x.runtime.inner.set_ready_after(1_000);
    let a = x.agent().await.id;
    let (h, key) = (x.spawn(), QueueKey::Agent(a));
    x.until(&h, key, "linked", async || {
        x.w.store.live_for_agent(a).await.unwrap().is_some()
    })
    .await;
    x.stop(StopScope::Agent(a), 1);
    x.until(&h, key, "stopped", async || {
        x.log.write_methods().contains(&M::Stop) && x.open_ops().await.is_empty()
    })
    .await;
    x.runtime
        .inner
        .fail_next(M::Start, denied("interceptor"), 2);
    x.release(StopScope::Agent(a));
    x.until(&h, key, "the denial", async || !denials(&x).is_empty())
        .await;
    x.advance(Duration::from_mins(6));
    x.passes(&h, key, 10).await;
    assert_eq!(x.status(a).await, AgentStatus::Creating);
    x.until(&h, key, "running", async || {
        x.advance(Duration::from_secs(10));
        x.status(a).await == AgentStatus::Running
    })
    .await;
    assert!(!x.log.write_methods().contains(&M::Delete), "no delete");
    assert_eq!(x.row(a).await.generation, Generation::new(1).ok());
}
