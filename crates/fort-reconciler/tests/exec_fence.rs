//! The bundle fence, reconciler half (ENF-023): no create, update or start goes out until the
//! gate and the store are both on the bundle the plan was made under; stops always go out.
//! Real reconciler, wrapped fakes, real short timeouts.

mod support;

use std::time::Duration;

use fort_core::BundleHash;
use fort_core::approval::StopScope;
use fort_core::ledger::payload::{AgentChange, AgentSection};
use fort_core::runtime::OpId;
use fort_reconciler::QueueKey;
use fort_store::repos::RuntimeOpRepo;
use fort_store::types::{AgentStatus, NewRuntimeOp, OpKind, RestartMode, RestartRequest};
use fort_testkit::RuntimeMethod as M;
use support::exec::{B1, Event, ExecWorld, FIVE_S, network_change, within};

const B2: BundleHash = BundleHash::from_bytes([2; 32]);

#[tokio::test]
async fn enf_023_executor_waits_for_gate_load() {
    // contract: ENF-023
    let x = ExecWorld::new();
    let a = x.agent().await;
    // The pass reads H = B1 and the rows, then waits on the runtime.
    x.runtime.block(M::Info, None);
    let h = x.spawn();
    h.enqueue(QueueKey::Agent(a.id));
    x.held(M::Info, 1).await;
    // B2 commits in the store; the gate's load of it has not happened.
    let change = AgentChange::Changed;
    x.apply(2, support::hashes(2, 1), change, vec![AgentSection::Static])
        .await;
    x.gate.set_active(Some(B1));
    x.runtime.release(M::Info, None);
    // The plan made under B1, and every later one under B2 while the gate has B1: requeued,
    // nothing written (no op row, no intent, no staged deployment).
    x.passes(&h, QueueKey::Agent(a.id), 15).await;
    assert!(x.log.write_methods().is_empty(), "{:#?}", x.log.all());
    assert!(x.open_ops().await.is_empty());
    assert!(x.kinds(a.id).is_empty(), "{:?}", x.kinds(a.id));
    assert!(x.log.registry().is_empty(), "{:#?}", x.log.registry());
    assert_eq!(x.status(a.id).await, AgentStatus::Pending);
    // The gate loads B2: replanned under B2 and issued.
    x.gate.set_active(Some(B2));
    x.status_is(&h, a.id, AgentStatus::Running).await;
    assert_eq!(x.log.write_methods(), [M::CreateAgent]);
    let staged: Vec<BundleHash> = x
        .log
        .registry()
        .into_iter()
        .filter_map(|e| match e {
            Event::Stage { bundle, .. } => Some(bundle),
            _ => None,
        })
        .collect();
    assert_eq!(staged, [B2]);
}

#[tokio::test]
async fn enf_023_fence_lets_stops_through() {
    // contract: ENF-023
    let x = ExecWorld::new();
    let (agents, h) = x.running(&["a0", "a1", "a2"]).await;
    let mut keys = Vec::new();
    for a in &agents {
        keys.push(x.sandbox_key(a.id).await);
    }
    // B2 commits with a network change for every agent; the gate's load of it fails.
    x.apply_many(2, ["a0", "a1", "a2"].map(network_change).into())
        .await;
    x.gate.set_active(None);
    for a in &agents {
        x.passes(&h, QueueKey::Agent(a.id), 3).await;
    }
    assert_eq!(x.log.write_methods(), [M::CreateAgent; 3], "fenced");
    x.stop(StopScope::All, 1);
    for a in &agents {
        h.enqueue(QueueKey::Agent(a.id));
    }
    within(FIVE_S, "every sandbox stopped", async || {
        let stopped = x.runtime.inner.sandboxes();
        stopped.len() == 3
            && stopped
                .iter()
                .all(|s| s.phase == fort_core::runtime::SandboxPhase::Stopped)
    })
    .await;
    for k in &keys {
        assert!(x.runtime.entered(M::Stop).contains(k));
    }
    assert!(!x.log.write_methods().contains(&M::UpdatePolicy));
}

#[tokio::test]
async fn enf_023_inflight_key_reruns_after_load() {
    // contract: ENF-023
    let x = ExecWorld::new();
    let (agents, h) = x.running(&["worker"]).await;
    let a = agents[0].id;
    // A pass in flight on B1's rows.
    x.runtime.block(M::Info, None);
    h.enqueue(QueueKey::Agent(a));
    x.held(M::Info, 1).await;
    // The apply of B2 commits, the gate loads it, and the apply enqueues every key.
    x.apply_many(2, vec![network_change("worker")]).await;
    h.enqueue_all();
    tokio::time::sleep(Duration::from_millis(100)).await;
    x.runtime.release(M::Info, None);
    // The in-flight pass planned B1's rows (nothing to do); the key runs again under B2,
    // with nothing else enqueuing it.
    within(FIVE_S, "the update under B2", async || {
        x.log.write_methods().contains(&M::UpdatePolicy)
    })
    .await;
}

#[tokio::test]
async fn enf_023_stop_start_under_a_fence_writes_neither() {
    // contract: ENF-023
    let x = ExecWorld::new();
    let (agents, h) = x.running(&["worker"]).await;
    let a = agents[0].id;
    // B2 commits (the agent unchanged); the gate still has B1.
    x.apply_many(2, vec![("worker", support::hashes(1, 1), None, vec![])])
        .await;
    x.gate.set_active(Some(B1));
    let restart = RestartRequest {
        mode: RestartMode::InPlace,
        request_id: OpId::from_random([8; 16]),
    };
    x.force(a, AgentStatus::Running, "", Some(restart)).await;
    x.passes(&h, QueueKey::Agent(a), 10).await;
    assert_eq!(x.log.write_methods(), [M::CreateAgent], "neither write");
    assert!(x.open_ops().await.is_empty());
    assert_eq!(x.status(a).await, AgentStatus::Running);
    // The gate loads B2: the restart runs, in place.
    let before = x.live(a).await;
    x.gate.set_active(Some(B2));
    x.until(&h, QueueKey::Agent(a), "restarted", async || {
        x.log.write_methods().contains(&M::Start)
    })
    .await;
    x.status_is(&h, a, AgentStatus::Running).await;
    assert_eq!(x.log.write_methods(), [M::CreateAgent, M::Stop, M::Start]);
    let after = x.live(a).await;
    assert_eq!(after.sandbox_id, before.sandbox_id);
}

#[tokio::test]
async fn enf_023_unsent_start_with_a_global_policy_gets_no_start() {
    // contract: ENF-023
    let x = ExecWorld::new();
    let (agents, h) = x.running(&["worker"]).await;
    let a = agents[0].id;
    x.stop(StopScope::Agent(a), 1);
    x.status_is(&h, a, AgentStatus::Stopped).await;
    // `info().governed` stays true, but a global policy is active; and a Start op that never
    // reached the runtime is open.
    x.runtime.inner.oob_set_global_policy(true);
    let sbx = x.live(a).await;
    let project = x.row(a).await.agent.project_id;
    let unsent = NewRuntimeOp {
        id: OpId::from_random([9; 16]),
        kind: OpKind::StartSandbox,
        agent_id: Some(a),
        project_id: Some(project),
        generation: Some(sbx.generation),
        target: sbx.name.as_str().to_owned(),
        payload_digest: [7; 32],
        now: support::at(0),
    };
    RuntimeOpRepo::issue(&*x.w.store, unsent).await.unwrap();
    x.release(StopScope::Agent(a));
    x.passes(&h, QueueKey::Agent(a), 15).await;
    assert!(
        !x.log.write_methods().contains(&M::Start),
        "{:?}",
        x.log.write_methods()
    );
    // The global policy cleared: the agent starts again.
    x.runtime.inner.oob_set_global_policy(false);
    x.status_is(&h, a, AgentStatus::Running).await;
    assert_eq!(x.log.write_methods(), [M::CreateAgent, M::Stop, M::Start]);
}

#[tokio::test]
async fn enf_023_fenced_replay_still_stops_an_ungoverned_runtime() {
    // contract: ENF-023
    // An open update (UNAVAILABLE), then the gate's load fails and the runtime goes
    // ungoverned: the replay stays fenced, and row 29's Stop goes out.
    let x = ExecWorld::new();
    let (agents, h) = x.running(&["worker"]).await;
    let a = agents[0].id;
    let unavailable = support::faults::unavailable();
    x.runtime.inner.fail_next(M::UpdatePolicy, unavailable, 1);
    x.apply_many(2, vec![network_change("worker")]).await;
    h.enqueue(QueueKey::Agent(a));
    support::faults::open_op(&x, OpKind::UpdatePolicy, 1).await;
    x.gate.set_active(None);
    x.runtime.inner.oob_set_global_policy(true);
    x.until(&h, QueueKey::Agent(a), "row 29's Stop", async || {
        x.log.write_methods().contains(&M::Stop)
    })
    .await;
    let updates = x
        .log
        .write_methods()
        .into_iter()
        .filter(|m| *m == M::UpdatePolicy);
    assert_eq!(updates.count(), 1, "never replayed under the fence");
}
