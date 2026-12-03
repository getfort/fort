//! The stop dispatcher (STP-006, SPA-354): a Stop goes out within 5 s whatever the workers
//! are doing, and the follow-up pass keeps the planner's statuses; a release restarts in place
//! or recreates (STP-008). Real reconciler, wrapped fakes, real short timeouts.

mod support;

use std::time::Duration;

use fort_core::approval::{StopReason, StopRecord, StopScope, StopVia};
use fort_core::ledger::StreamRef;
use fort_core::ledger::payload::EntryBody;
use fort_core::{ActorRef, AgentId, Generation, OrgId, StopId};
use fort_reconciler::{Handle, QueueKey};
use fort_store::repos::{SandboxMapRepo, StopRepo};
use fort_store::types::{AgentStatus, OpKind, StopUnit};
use fort_testkit::RuntimeMethod as M;
use support::exec::{Event, ExecWorld, FIVE_S, network_change, within};

/// The completed `Runtime.stop` calls on `key`.
fn stops_on(x: &ExecWorld, key: &str) -> usize {
    x.log
        .all()
        .iter()
        .filter(|e| matches!(e, Event::Runtime { method: M::Stop, target, .. } if target == key))
        .count()
}

/// A Stop of `key` reached the runtime (held at a gate or not) within 5 s.
async fn stop_within_5s(x: &ExecWorld, key: &str) {
    within(FIVE_S, "Runtime.stop", async || {
        x.runtime.entered(M::Stop).iter().any(|t| t == key)
    })
    .await;
}

/// `a`'s open Stop ops.
async fn open_stop_ops(x: &ExecWorld, a: AgentId) -> usize {
    let open = x.open_ops().await;
    open.iter()
        .filter(|o| o.kind == OpKind::StopSandbox && o.agent_id == Some(a))
        .count()
}

#[tokio::test]
async fn stp_006_reconciler_workers_blocked_on_reads() {
    // contract: STP-006
    let x = ExecWorld::new();
    let (agents, h) = x.running(&["a0", "a1", "a2", "a3", "a4"]).await;
    let target = agents[0].id;
    let key = x.sandbox_key(target).await;
    // All four workers hold another agent's pass on a slow `Runtime.info`.
    x.runtime.block(M::Info, None);
    for a in &agents[1..] {
        h.enqueue(QueueKey::Agent(a.id));
    }
    x.held(M::Info, 4).await;
    x.stop(StopScope::Agent(target), 1);
    h.enqueue(QueueKey::Agent(target));
    stop_within_5s(&x, &key).await;
    // The four workers are still held (the follow-up pass may be held beside them).
    assert!(x.runtime.waiting(M::Info) >= 4);
}

#[tokio::test]
async fn stp_006_reconciler_workers_blocked_on_writes() {
    // contract: STP-006
    let x = ExecWorld::new();
    let (agents, h) = x.running(&["a0", "a1", "a2", "a3", "a4"]).await;
    let target = agents[0].id;
    let key = x.sandbox_key(target).await;
    // A network change for the four others, whose `UpdatePolicy` calls hang.
    x.runtime.block(M::UpdatePolicy, None);
    let mut apply = vec![("a0", support::hashes(1, 1), None, vec![])];
    apply.extend(["a1", "a2", "a3", "a4"].map(network_change));
    x.apply_many(2, apply).await;
    for a in &agents[1..] {
        h.enqueue(QueueKey::Agent(a.id));
    }
    x.held(M::UpdatePolicy, 4).await;
    x.stop(StopScope::Agent(target), 1);
    h.enqueue(QueueKey::Agent(target));
    stop_within_5s(&x, &key).await;
    assert_eq!(x.runtime.waiting(M::UpdatePolicy), 4);
}

#[tokio::test]
async fn stp_006_reconciler_own_update_in_flight() {
    // contract: STP-006
    let x = ExecWorld::new();
    let (agents, h) = x.running(&["worker"]).await;
    let a = agents[0].id;
    let key = x.sandbox_key(a).await;
    x.runtime.block(M::UpdatePolicy, None);
    x.apply_many(2, vec![network_change("worker")]).await;
    h.enqueue(QueueKey::Agent(a));
    x.held(M::UpdatePolicy, 1).await;
    x.stop(StopScope::Agent(a), 1);
    h.enqueue(QueueKey::Agent(a));
    stop_within_5s(&x, &key).await;
    // The pass was cancelled with its update unsent: crash-equivalent, the op stays open
    // until settlement observes it. The update was cancelled.
    x.held(M::UpdatePolicy, 0).await;
    x.runtime.release(M::UpdatePolicy, None);
    x.status_is(&h, a, AgentStatus::Stopped).await;
    x.passes(&h, QueueKey::Agent(a), 5).await;
    assert_eq!(x.log.write_methods(), [M::CreateAgent, M::Stop]);
    // No revision of it exists and the agent no longer updates: it is lost, with its result.
    let open = x.open_ops().await;
    assert!(
        !open.iter().any(|o| o.kind == OpKind::UpdatePolicy),
        "{open:#?}"
    );
    let lost = x
        .bodies(StreamRef::Agent(a))
        .into_iter()
        .any(|b| matches!(b, EntryBody::PolicyUpdateFailed(f) if f.error_code == "update_lost"));
    assert!(lost, "{:?}", x.kinds(a));
}

#[tokio::test]
async fn stp_006_reconciler_stop_all_with_first_stop_blocked() {
    // contract: STP-006
    let mut x = ExecWorld::new();
    // One worker: without the dispatcher, the held Stop would hold every other one.
    x.w.deps.config.workers = 1;
    let (agents, h) = x.running(&["a0", "a1", "a2"]).await;
    let mut keys = Vec::new();
    for a in &agents {
        keys.push(x.sandbox_key(a.id).await);
    }
    x.runtime.block(M::Stop, Some(&keys[0]));
    x.stop(StopScope::All, 1);
    for a in &agents {
        h.enqueue(QueueKey::Agent(a.id));
    }
    for k in &keys {
        stop_within_5s(&x, k).await;
    }
    within(FIVE_S, "the others stopped", async || {
        stops_on(&x, &keys[1]) >= 1 && stops_on(&x, &keys[2]) >= 1
    })
    .await;
    assert_eq!(stops_on(&x, &keys[0]), 0, "the first is still held");
}

#[tokio::test]
async fn stp_006_reconciler_stop_before_start_uses_the_stored_id() {
    // contract: STP-006
    let x = ExecWorld::new();
    let a = x.agent().await;
    x.w.deploy(&a).await;
    let id = StopId::from_ulid(ulid::Ulid::from_parts(7, 9));
    let record = StopRecord {
        id,
        scope: StopScope::Agent(a.id),
        stopped_by: ActorRef::system(),
        via: StopVia::Cli,
        reason: StopReason::sanitized("maintenance"),
        stopped_at: support::at(0),
        released_by: None,
        released_at: None,
    };
    let unit = StopUnit {
        stop: record,
        org_id: OrgId::default(),
        outbox: vec![],
    };
    StopRepo::engage(&*x.w.store, &unit).await.unwrap();
    *x.w.stops.0.lock().unwrap() = Some(StopScope::Agent(a.id));
    let key = x.sandbox_key(a.id).await;
    // Nothing enqueues the key: the dispatcher's start-up scan finds the stop.
    let _h = x.spawn();
    stop_within_5s(&x, &key).await;
    within(FIVE_S, "agent_stop_requested", async || {
        x.kinds(a.id).iter().any(|k| k == "agent_stop_requested")
    })
    .await;
    let requested = x
        .bodies(StreamRef::Agent(a.id))
        .into_iter()
        .find_map(|b| match b {
            EntryBody::AgentStopRequested(r) => Some(r),
            _ => None,
        })
        .unwrap();
    assert_eq!(requested.stop_id, id);
    x.settles(a.id, AgentStatus::Stopped).await;
}

#[tokio::test]
async fn stp_006_reconciler_no_second_stop_from_the_follow_up_pass() {
    // contract: STP-006
    let x = ExecWorld::new();
    let (agents, _h) = x.running(&["worker"]).await;
    let a = agents[0].id;
    let key = x.sandbox_key(a).await;
    // The dispatcher's Stop hangs, so its follow-up pass still sees the sandbox Ready.
    x.runtime.block(M::Stop, Some(&key));
    let stop_id = x.stop(StopScope::Agent(a), 1);
    stop_within_5s(&x, &key).await;
    // The follow-up pass wrote `stopping`.
    x.settles(a, AgentStatus::Stopping).await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(x.runtime.entered(M::Stop).len(), 1, "one Stop only");
    assert_eq!(open_stop_ops(&x, a).await, 1, "one Stop op only");
    let kinds = x.kinds(a);
    let requested = kinds
        .iter()
        .filter(|k| *k == "agent_stop_requested")
        .count();
    assert_eq!(requested, 1, "the follow-up's intent is dropped: {kinds:?}");
    x.runtime.release(M::Stop, Some(&key));
    // The call returns, the key is queued again, and a pass records the result.
    x.settles(a, AgentStatus::Stopped).await;
    assert_eq!(stops_on(&x, &key), 1);
    let stopped: Vec<_> = x
        .bodies(StreamRef::Agent(a))
        .into_iter()
        .filter_map(|b| match b {
            EntryBody::AgentStopped(s) => Some(s.op_id),
            EntryBody::AgentStopRequested(r) => {
                assert_eq!(r.stop_id, stop_id, "the id the stop switch announced");
                None
            }
            _ => None,
        })
        .collect();
    assert_eq!(
        stopped,
        [x.log.op_of(M::Stop)],
        "exactly one agent_stopped, for the dispatcher's op"
    );
}

/// Runs `a` through a stop, carried by the dispatcher alone (nothing enqueues the key), and a
/// release.
async fn stop_and_release(x: &ExecWorld, h: &Handle, a: AgentId) {
    let key = x.sandbox_key(a).await;
    x.stop(StopScope::Agent(a), 1);
    stop_within_5s(x, &key).await;
    within(FIVE_S, "the Stop returned", async || stops_on(x, &key) == 1).await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    x.release(StopScope::Agent(a));
    x.passes(h, QueueKey::Agent(a), 10).await;
}

#[tokio::test]
async fn stp_006_reconciler_held_statuses_are_kept() {
    // contract: STP-006
    for (status, reason) in [
        (AgentStatus::Crashed, "crash_loop"),
        (AgentStatus::Failed, "exited"),
        (AgentStatus::Completed, "completed"),
    ] {
        let x = ExecWorld::new();
        let (agents, h) = x.running(&["worker"]).await;
        let a = agents[0].id;
        x.force(a, status, reason, None).await;
        x.passes(&h, QueueKey::Agent(a), 3).await;
        stop_and_release(&x, &h, a).await;
        assert_eq!(x.status(a).await, status, "{status:?} is kept");
        assert_eq!(
            x.log.write_methods(),
            [M::CreateAgent, M::Stop],
            "{status:?}: no restart without a restart request"
        );
    }
}

#[tokio::test]
async fn stp_006_reconciler_creating_restarts_in_place() {
    // contract: STP-006
    // contract: STP-008
    let x = ExecWorld::new();
    x.runtime.inner.set_ready_after(1_000);
    let a = x.agent().await;
    let h = x.spawn();
    x.until(&h, QueueKey::Agent(a.id), "linked", async || {
        x.w.store.live_for_agent(a.id).await.unwrap().is_some()
    })
    .await;
    assert_eq!(x.status(a.id).await, AgentStatus::Creating);
    stop_and_release(&x, &h, a.id).await;
    x.status_is(&h, a.id, AgentStatus::Running).await;
    let r = x.row(a.id).await;
    assert_eq!(r.generation, Some(Generation::FIRST), "same generation");
    assert_eq!(x.log.write_methods(), [M::CreateAgent, M::Stop, M::Start]);
}

#[tokio::test]
async fn stp_006_reconciler_never_starts_while_stopped() {
    // contract: STP-006
    let x = ExecWorld::new();
    let (agents, h) = x.running(&["worker"]).await;
    let a = agents[0].id;
    let key = x.sandbox_key(a).await;
    x.stop(StopScope::Agent(a), 1);
    x.status_is(&h, a, AgentStatus::Stopped).await;
    // Released: the Start is planned and hangs; then the agent is stopped again.
    x.runtime.block(M::Start, None);
    x.release(StopScope::Agent(a));
    h.enqueue(QueueKey::Agent(a));
    x.held(M::Start, 1).await;
    x.stop(StopScope::Agent(a), 2);
    h.enqueue(QueueKey::Agent(a));
    // The start was cancelled.
    x.held(M::Start, 0).await;
    x.runtime.release(M::Start, None);
    x.passes(&h, QueueKey::Agent(a), 10).await;
    assert!(
        !x.log.write_methods().contains(&M::Start),
        "{:?}",
        x.log.write_methods()
    );
    let phase = x.runtime.inner.sandboxes()[0].phase;
    assert_eq!(phase, fort_core::runtime::SandboxPhase::Stopped);
    assert_eq!(stops_on(&x, &key), 2);
    x.status_is(&h, a, AgentStatus::Stopped).await;
}

#[tokio::test]
async fn stp_008_release_keeps_or_bumps_generation() {
    // contract: STP-008
    // Released with its sandbox kept: started in place, same generation.
    let x = ExecWorld::new();
    let (agents, h) = x.running(&["worker"]).await;
    let a = agents[0].id;
    let first = x.live(a).await;
    // The dispatcher alone carries the stop: nothing enqueues the key.
    x.stop(StopScope::Agent(a), 1);
    x.settles(a, AgentStatus::Stopped).await;
    let stopped = x.kinds(a).iter().filter(|k| *k == "agent_stopped").count();
    assert_eq!(stopped, 1, "exactly one agent_stopped");
    x.release(StopScope::Agent(a));
    x.status_is(&h, a, AgentStatus::Running).await;
    let row = x.live(a).await;
    assert_eq!(
        (row.sandbox_id, row.generation),
        (first.sandbox_id.clone(), Generation::FIRST)
    );
    assert_eq!(x.log.write_methods(), [M::CreateAgent, M::Stop, M::Start]);
    // Released after its sandbox was deleted: recreated at generation + 1.
    x.stop(StopScope::Agent(a), 2);
    x.settles(a, AgentStatus::Stopped).await;
    let sref = fort_core::runtime::SandboxRef {
        workspace: first.workspace.clone(),
        name: first.name.clone(),
        id: Some(first.sandbox_id.clone()),
    };
    x.runtime.inner.oob_delete(&sref).unwrap();
    x.until(&h, QueueKey::Agent(a), "mapping ended", async || {
        x.w.store.live_for_agent(a).await.unwrap().is_none()
    })
    .await;
    x.release(StopScope::Agent(a));
    x.running_at(&h, a, 2).await;
}

#[tokio::test]
async fn stp_006_reconciler_restop_interrupts_the_follow_up_pass() {
    // contract: STP-006
    let x = ExecWorld::new();
    let (agents, _h) = x.running(&["worker"]).await;
    let a = agents[0].id;
    let key = x.sandbox_key(a).await;
    // The dispatcher's Stop and its follow-up pass are both held, so that pass is the only one.
    x.runtime.block(M::Stop, None);
    x.runtime.block(M::GetAgent, None);
    x.stop(StopScope::Agent(a), 1);
    x.held(M::Stop, 1).await;
    x.held(M::GetAgent, 1).await;
    x.runtime.release(M::Stop, None);
    within(FIVE_S, "the first Runtime.stop", async || {
        stops_on(&x, &key) == 1
    })
    .await;
    // Released before the follow-up pass reads the stop state: it plans the Start, which hangs.
    x.runtime.block(M::Start, None);
    x.release(StopScope::Agent(a));
    x.runtime.release(M::GetAgent, None);
    x.held(M::Start, 1).await;
    // Stopped again: the follow-up pass's hanging Start must not hold back the second Stop.
    x.stop(StopScope::Agent(a), 2);
    within(FIVE_S, "a second Runtime.stop", async || {
        stops_on(&x, &key) >= 2
    })
    .await;
    x.runtime.release(M::Start, None);
}
