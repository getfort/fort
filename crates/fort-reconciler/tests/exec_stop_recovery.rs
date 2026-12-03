//! RTM-006 for Stops and Starts: a sent Stop or Start is settled by what the sandbox shows,
//! never replayed with its id; one whose effect is gone is replaced by a fresh op
//! (`stop_retry`, `start_retry`), replacement first, so the Stop or Start still happens across
//! any crash. A Start op open on the sandbox holds the agent's other plans.

// Test helpers panic on failure; the no-panic rule covers production paths (engineering-standards §5).
#![allow(
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::many_single_char_names
)]

mod support;

#[path = "exec_stop_recovery/retention.rs"]
mod retention;

use std::time::Duration;

use fort_core::approval::StopScope;
use fort_core::runtime::{AgentDeployment, OpId, Runtime as _, SandboxPhase};
use fort_core::{ActorRef, AgentId, Generation};
use fort_reconciler::{Handle, QueueKey};
use fort_store::repos::SandboxMapRepo;
use fort_store::types::{AgentStatus, OpKind, OpState, RestartMode, RestartRequest};
use fort_testkit::RuntimeMethod as M;
use support::exec::{ExecWorld, FIVE_S, within};
use support::faults::{Step, cause, ids, open_op, sref, state, unavailable};

/// Restarts `a`'s sandbox in a crash loop: the planner stops it (`crashed`).
async fn crash_loop(x: &ExecWorld, h: &Handle, a: AgentId) {
    let s = sref(&x.live(a).await);
    for _ in 0..x.w.deps.config.crash_loop_limit {
        x.runtime.inner.oob_crash(&s, 1).unwrap();
    }
    h.enqueue(QueueKey::Agent(a));
}

/// A `RestartAgent(IN_PLACE)` on running `a`: row 28's Stop–Start.
async fn restart_in_place(x: &ExecWorld, a: AgentId) {
    let restart = RestartRequest {
        mode: RestartMode::InPlace,
        request_id: OpId::from_random([5; 16]),
    };
    x.force(a, AgentStatus::Running, "", Some(restart)).await;
}

async fn phase(x: &ExecWorld, a: AgentId) -> SandboxPhase {
    let obs = x.runtime.inner.get_agent(&sref(&x.live(a).await)).await;
    obs.unwrap().unwrap().phase
}

/// The sandbox ends `Running` at generation 1 with the request consumed, after one Start.
async fn restarted_in_place(x: &ExecWorld, h: &Handle, a: AgentId) {
    x.until(h, QueueKey::Agent(a), "restarted", async || {
        let started = x.log.write_methods().contains(&M::Start);
        started && x.status(a).await == AgentStatus::Running
    })
    .await;
    let r = x.row(a).await;
    assert_eq!(r.generation, Generation::new(1).ok());
    assert_eq!(r.restart_request, None);
    let writes = x.log.write_methods();
    assert_eq!(writes.iter().filter(|m| **m == M::Start).count(), 1);
    assert_eq!(
        writes.last(),
        Some(&M::Start),
        "the Start after its Stop: {writes:?}"
    );
}

#[tokio::test]
async fn rtm_006_crash_loop_stop_unavailable_is_retried() {
    // contract: RTM-006
    // The Stop answered UNAVAILABLE, or sent and then lost with the process while the sandbox
    // ran on: observed Running, it is replaced by a fresh Stop with a new id.
    for crash in [false, true] {
        let mut x = ExecWorld::new();
        let (agents, h) = x.running(&["worker"]).await;
        let a = agents[0].id;
        if !crash {
            x.runtime.inner.fail_next(M::Stop, unavailable(), 1);
        }
        crash_loop(&x, &h, a).await;
        within(FIVE_S, "the Stop", async || ids(&x, M::Stop).len() == 1).await;
        let first = ids(&x, M::Stop)[0];
        let mapped = x.live(a).await;
        let h = if crash {
            x.runtime.inner.oob_start(&sref(&x.live(a).await)).unwrap();
            x.prepare_restart(h).await;
            None
        } else {
            within(FIVE_S, "actual Unavailable answer retained", async || {
                x.w.deps
                    .ops
                    .stop_journal(first)
                    .await
                    .unwrap()
                    .unwrap()
                    .settlement
                    .is_some_and(|s| {
                        s.returned
                            == Some(fort_store::types::OpOutcome::Failed("unavailable".into()))
                    })
            })
            .await;
            Some(h)
        };
        // In the crash branch the old service is fully drained and new recovery
        // has not started: this snapshots real evidence, never a guessed lost answer.
        let original = x.w.deps.ops.stop_journal(first).await.unwrap().unwrap();
        let _h = h.unwrap_or_else(|| x.spawn());
        within(FIVE_S, "the Stop retried automatically", async || {
            ids(&x, M::Stop).len() == 2
        })
        .await;
        let stops = ids(&x, M::Stop);
        assert_ne!(stops[0], stops[1], "crash {crash}");
        assert_eq!(cause(&x, a, stops[1]).as_deref(), Some("stop_retry"));
        retention::assert_original_retry_result(&x, first, original).await;
        let retry = x.w.deps.ops.stop_journal(stops[1]).await.unwrap().unwrap();
        let context = retry.context.unwrap();
        if !crash {
            assert!(
                matches!(context.owner, fort_store::types::StopOwner::Worker {
                purpose: fort_store::types::WorkerStopPurpose::PlannerStop,
                predecessor: Some(op)
            } if op == first)
            );
        }
        let target = &context.target;
        assert_eq!(target.sandbox, sref(&mapped));
        assert_eq!(target.generation, mapped.generation);
        assert_eq!(phase(&x, a).await, SandboxPhase::Stopped);
        assert_eq!(x.status(a).await, AgentStatus::Crashed);
    }
}

#[tokio::test]
async fn rtm_006_in_place_restart_unavailable_stop() {
    // contract: RTM-006
    // Row 28's Stop answered UNAVAILABLE: a fresh Stop, and the Start waits for Stopped.
    let x = ExecWorld::new();
    let (agents, h) = x.running(&["worker"]).await;
    let a = agents[0].id;
    x.runtime.inner.fail_next(M::Stop, unavailable(), 1);
    restart_in_place(&x, a).await;
    restarted_in_place(&x, &h, a).await;
    let writes = x.log.write_methods();
    assert_eq!(writes, [M::CreateAgent, M::Stop, M::Stop, M::Start]);
}

#[tokio::test]
async fn rtm_006_in_place_restart_crash_around_the_stop_call() {
    // contract: RTM-006
    // Also `_before_stop_call` and `stop_start_crash_before_stop_call_within_grace`: a crash
    // before the Stop's attempt, or after it with the call never made (the old sandbox still
    // Ready). The agent stays `restarting`; the Stop, then the Start, run in place.
    for after in [false, true] {
        let mut x = ExecWorld::flaky();
        let (agents, h) = x.running(&["worker"]).await;
        let a = agents[0].id;
        if after {
            x.runtime.block(M::Stop, None);
        } else {
            x.faults().fail_at(Step::Attempt, 1);
        }
        restart_in_place(&x, a).await;
        h.enqueue(QueueKey::Agent(a));
        let attempts = u32::from(after);
        open_op(&x, OpKind::StopSandbox, attempts).await;
        let h = x.restart(h).await;
        x.runtime.release(M::Stop, None);
        restarted_in_place(&x, &h, a).await;
    }
}

#[tokio::test]
async fn rtm_006_start_observed_after_restart() {
    // contract: RTM-006
    // A released agent's Start lost with the process: the sandbox shows Stopped, so a fresh
    // Start (`start_retry`) brings up the same sandbox at the same generation, even when the
    // recovery comes past `op_resume_window` (which bounds only same-id replays).
    let mut x = ExecWorld::new();
    let (agents, h) = x.running(&["worker"]).await;
    let a = agents[0].id;
    let before = x.live(a).await.sandbox_id;
    x.stop(StopScope::Agent(a), 1);
    x.status_is(&h, a, AgentStatus::Stopped).await;
    x.runtime.block(M::Start, None);
    x.release(StopScope::Agent(a));
    h.enqueue(QueueKey::Agent(a));
    x.held(M::Start, 1).await;
    x.advance(Duration::from_hours(24));
    let h = x.restart(h).await;
    x.runtime.release(M::Start, None);
    x.status_is(&h, a, AgentStatus::Running).await;
    let start = ids(&x, M::Start);
    assert_eq!(start.len(), 1, "the lost call never landed");
    assert_eq!(cause(&x, a, start[0]).as_deref(), Some("start_retry"));
    let r = x.row(a).await;
    assert_eq!(r.generation, Generation::new(1).ok());
    assert_eq!(x.live(a).await.sandbox_id, before);
}

#[tokio::test]
async fn rtm_006_fresh_retry_survives_crash() {
    // contract: RTM-006
    // A `stop_retry` cut after the fresh op's intent (the old op not yet finished), or after the
    // old op is finished (the fresh one not yet sent): after the restart the Stop still happens.
    for cut in [Step::Finish, Step::Attempt] {
        let mut x = ExecWorld::flaky();
        let (agents, h) = x.running(&["worker"]).await;
        let a = agents[0].id;
        x.runtime.inner.fail_next(M::Stop, unavailable(), 1);
        crash_loop(&x, &h, a).await;
        within(FIVE_S, "the Stop", async || ids(&x, M::Stop).len() == 1).await;
        x.faults().fail_at(cut, 1);
        h.enqueue(QueueKey::Agent(a));
        within(FIVE_S, "the cut", async || x.faults().pending(cut) == 0).await;
        let h = x.restart(h).await;
        x.until(&h, QueueKey::Agent(a), "stopped", async || {
            phase(&x, a).await == SandboxPhase::Stopped && x.open_ops().await.is_empty()
        })
        .await;
        assert_eq!(x.status(a).await, AgentStatus::Crashed, "{cut:?}");
    }
}

#[tokio::test]
async fn rtm_006_create_in_flight_settled_by_name_while_stopped() {
    // contract: RTM-006
    // A create cut off by a stop before it answered: looked up by name while stopped (absent),
    // then it lands late: linked under its own op, then stopped.
    let x = ExecWorld::new();
    let a = x.agent().await;
    x.runtime.block(M::CreateAgent, None);
    let h = x.spawn();
    h.enqueue(QueueKey::Agent(a.id));
    x.held(M::CreateAgent, 1).await;
    x.stop(StopScope::Agent(a.id), 1);
    let op = open_op(&x, OpKind::CreateSandbox, 1).await;
    x.runtime.release(M::CreateAgent, None);
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(x.w.store.live_for_agent(a.id).await.unwrap().is_none());
    let r = x.row(a.id).await;
    let dep = AgentDeployment {
        agent: r.agent.clone(),
        generation: Generation::FIRST,
        bundle_hash: r.bundle_hash,
        intent: support::intent("proj", "worker"),
        hashes: r.hashes,
        applied_by: ActorRef::system(),
        apply_id: r.policy_apply_id.unwrap(),
    };
    let ws = support::exec::project(&x).await.workspace;
    x.runtime.create_agent(&dep, &ws, op.id).await.unwrap();
    within(FIVE_S, "linked and stopped", async || {
        let linked = x.w.store.live_for_agent(a.id).await.unwrap();
        linked.is_some() && phase(&x, a.id).await == SandboxPhase::Stopped
    })
    .await;
    assert_eq!(state(&x, op.id).await, OpState::Succeeded);
    assert_eq!(x.runtime.inner.sandboxes().len(), 1);
}

#[tokio::test]
async fn rtm_006_open_create_and_stop_before_restart() {
    // contract: RTM-006
    // An open create, a stop, then a restart: no replay while stopped; the release sends it
    // with its own id.
    let mut x = ExecWorld::new();
    let a = x.agent().await.id;
    x.runtime.inner.fail_next(M::CreateAgent, unavailable(), 1);
    let h = x.spawn();
    h.enqueue(QueueKey::Agent(a));
    let op = open_op(&x, OpKind::CreateSandbox, 1).await;
    x.stop(StopScope::Agent(a), 1);
    let h = x.restart(h).await;
    x.passes(&h, QueueKey::Agent(a), 10).await;
    assert_eq!(ids(&x, M::CreateAgent), [op.id]);
    x.release(StopScope::Agent(a));
    x.running_at(&h, a, 1).await;
    assert_eq!(ids(&x, M::CreateAgent), [op.id; 2]);
}

#[tokio::test]
async fn start_stuck_past_ready_timeout_then_row_18() {
    // contract: RTM-006
    // `lost_start_stuck_starting_times_out` (Starting, Provisioning) and
    // `stop_start_stuck_stopping_times_out` (no contract id): past `ready_timeout` the Start op
    // is abandoned, never sent onto a sandbox not seen Stopped, and row 18 replaces it.
    for stuck in [
        SandboxPhase::Starting,
        SandboxPhase::Provisioning,
        SandboxPhase::Stopping,
    ] {
        let x = ExecWorld::new();
        let (agents, h) = x.running(&["worker"]).await;
        let (a, key) = (agents[0].id, QueueKey::Agent(agents[0].id));
        let s = sref(&x.live(a).await);
        let failed = if stuck == SandboxPhase::Stopping {
            x.runtime.inner.fail_after_apply(M::Stop, unavailable(), 1);
            x.runtime.hold_stop_answers(true);
            restart_in_place(&x, a).await;
            M::Stop
        } else {
            x.stop(StopScope::Agent(a), 1);
            x.status_is(&h, a, AgentStatus::Stopped).await;
            x.runtime.inner.fail_next(M::Start, unavailable(), 1);
            x.release(StopScope::Agent(a));
            M::Start
        };
        h.enqueue(key);
        within(FIVE_S, "the call and any held Stop answer", async || {
            !ids(&x, failed).is_empty()
                && (stuck != SandboxPhase::Stopping || x.runtime.waiting(M::Stop) == 1)
        })
        .await;
        let pending_start = if stuck == SandboxPhase::Stopping {
            assert_eq!(phase(&x, a).await, SandboxPhase::Stopped);
            let open = x.open_ops().await;
            Some(assert_unsent_start(&x, &open))
        } else {
            None
        };
        x.runtime.inner.script_phases(&s, vec![(stuck, 1)]).unwrap();
        x.runtime.inner.tick();
        if stuck == SandboxPhase::Stopping {
            x.runtime.hold_stop_answers(false);
        }
        x.passes(&h, key, 5).await;
        assert_eq!(x.status(a).await, AgentStatus::Restarting, "{stuck:?}");
        let open = x.open_ops().await;
        let start = open
            .iter()
            .find(|o| o.kind == OpKind::StartSandbox)
            .unwrap_or_else(|| panic!("missing open Start in {stuck:?}"))
            .id;
        if let Some(expected) = pending_start {
            assert_eq!(start, expected, "retain the same unsent Start");
        }
        x.advance(Duration::from_mins(6));
        x.status_is(&h, a, AgentStatus::Pending).await;
        assert_eq!(state(&x, start).await, OpState::Abandoned, "{stuck:?}");
        assert!(x.kinds(a).iter().any(|k| k == "sandbox_lost"));
        assert_eq!(ids(&x, M::Start).len(), usize::from(failed == M::Start));
    }
}

#[tokio::test]
async fn rtm_006_late_create_found_and_stopped_under_a_fence() {
    // contract: RTM-006
    // A create landed with its answer lost; then the gate load fails, or every `Runtime.info`
    // hangs, and a stop comes: the replay stays held, but the lookup by name links the sandbox
    // within the follow-up pass's budget, and it is stopped.
    for fenced in [true, false] {
        let x = ExecWorld::new();
        let a = x.agent().await.id;
        x.runtime
            .inner
            .fail_after_apply(M::CreateAgent, unavailable(), 1);
        let h = x.spawn();
        h.enqueue(QueueKey::Agent(a));
        open_op(&x, OpKind::CreateSandbox, 1).await;
        if fenced {
            x.gate.set_active(None);
        } else {
            x.runtime.block(M::Info, None);
        }
        x.stop(StopScope::Agent(a), 1);
        // Two 2 s read budgets (the stop's pass and its reload); a governance read waited on
        // first would cut the settlement short and leave it to a later, slower pass.
        within(FIVE_S, "linked and stopped", async || {
            let linked = x.w.store.live_for_agent(a).await.unwrap().is_some();
            linked && phase(&x, a).await == SandboxPhase::Stopped
        })
        .await;
        assert_eq!(ids(&x, M::CreateAgent).len(), 1, "never replayed");
        x.runtime.release(M::Info, None);
    }
}

#[tokio::test]
async fn ungoverned_runtime_stops_beside_an_open_start() {
    // Row 29 is not held back by a Start op stuck in Starting.
    let x = ExecWorld::new();
    let (agents, h) = x.running(&["worker"]).await;
    let (a, key) = (agents[0].id, QueueKey::Agent(agents[0].id));
    let s = sref(&x.live(a).await);
    x.stop(StopScope::Agent(a), 1);
    x.status_is(&h, a, AgentStatus::Stopped).await;
    x.runtime.inner.fail_next(M::Start, unavailable(), 1);
    x.release(StopScope::Agent(a));
    h.enqueue(key);
    within(FIVE_S, "the Start", async || !ids(&x, M::Start).is_empty()).await;
    let starting = vec![(SandboxPhase::Starting, 1)];
    x.runtime.inner.script_phases(&s, starting).unwrap();
    x.runtime.inner.tick();
    x.runtime.inner.oob_set_global_policy(true);
    x.until(&h, key, "the ungoverned Stop", async || {
        ids(&x, M::Stop).len() >= 2
    })
    .await;
}

#[tokio::test]
async fn rtm_006_stop_start_waits_behind_an_open_stop() {
    // contract: RTM-006
    // A released stop's Stop still in flight meets row 28's Stop–Start: the plan is dropped
    // whole, so nothing writes `restarting` or consumes the request; once the Stop completes,
    // the restart runs in place.
    let x = ExecWorld::new();
    let (agents, h) = x.running(&["worker"]).await;
    let a = agents[0].id;
    x.runtime.block(M::Stop, None);
    x.stop(StopScope::Agent(a), 1);
    x.held(M::Stop, 1).await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    x.release(StopScope::Agent(a));
    restart_in_place(&x, a).await;
    x.passes(&h, QueueKey::Agent(a), 10).await;
    let r = x.row(a).await;
    assert_ne!(r.status, AgentStatus::Restarting);
    assert!(r.restart_request.is_some(), "the request is kept");
    x.runtime.release(M::Stop, None);
    restarted_in_place(&x, &h, a).await;
}

#[tokio::test]
async fn rtm_006_removal_passes_an_open_start_with_failing_reads() {
    // contract: RTM-006
    // contract: ENF-011
    // A removal while a Start is open and every sandbox read fails: the hold lets the
    // removal's Stops through. OpenShell deletes by name, so its Delete waits until a read
    // proves the name still holds this sandbox; then it goes and the agent is deleted.
    let x = ExecWorld::new();
    let (agents, h) = x.running(&["worker"]).await;
    let (a, key) = (agents[0].id, QueueKey::Agent(agents[0].id));
    x.stop(StopScope::Agent(a), 1);
    x.status_is(&h, a, AgentStatus::Stopped).await;
    x.runtime.inner.fail_next(M::Start, unavailable(), 1);
    x.release(StopScope::Agent(a));
    h.enqueue(key);
    within(FIVE_S, "the Start", async || !ids(&x, M::Start).is_empty()).await;
    x.runtime.inner.fail_next(M::GetAgent, unavailable(), 1_000);
    let removed = fort_core::ledger::payload::AgentChange::Removed;
    x.apply(2, support::hashes(1, 1), removed, vec![]).await;
    x.until(&h, key, "the removal's Stops", async || {
        x.log
            .write_methods()
            .iter()
            .filter(|m| **m == M::Stop)
            .count()
            >= 2
    })
    .await;
    x.passes(&h, key, 5).await;
    assert!(
        !x.log.write_methods().contains(&M::Delete),
        "nothing deleted while no read proves the name"
    );
    // Reads recover: once its retry wait has passed, the Delete goes.
    x.runtime.inner.fail_next(M::GetAgent, unavailable(), 1);
    x.until(&h, key, "the Delete", async || {
        x.advance(Duration::from_secs(1));
        x.log.write_methods().contains(&M::Delete)
    })
    .await;
    x.status_is(&h, a, AgentStatus::Deleted).await;
}

#[tokio::test]
async fn rtm_006_removal_resends_its_failed_stop() {
    // contract: RTM-006
    // A removal's Stop answered UNAVAILABLE while its Delete keeps failing: the agent is
    // `deleting`, which no planner row stops again, so the Stop is retried with a fresh op.
    let x = ExecWorld::new();
    let (agents, h) = x.running(&["worker"]).await;
    let a = agents[0].id;
    x.runtime.inner.fail_next(M::Stop, unavailable(), 1);
    x.runtime.inner.fail_next(M::Delete, unavailable(), 1_000);
    let removed = fort_core::ledger::payload::AgentChange::Removed;
    x.apply(2, support::hashes(1, 1), removed, vec![]).await;
    x.until(&h, QueueKey::Agent(a), "the Stop retried", async || {
        ids(&x, M::Stop).len() >= 2
    })
    .await;
    assert_eq!(
        cause(&x, a, ids(&x, M::Stop)[1]).as_deref(),
        Some("stop_retry")
    );
    assert_eq!(phase(&x, a).await, SandboxPhase::Stopped);
}

#[tokio::test]
async fn stp_006_stop_reaches_a_sandbox_linked_as_the_budget_ran_out() {
    // contract: STP-006
    // The stop's follow-up pass links a late create by name, then its settlement budget runs
    // out: the key is loaded again, so the linked sandbox is stopped within 5 s.
    let x = ExecWorld::flaky();
    let a = x.agent().await.id;
    x.runtime
        .inner
        .fail_after_apply(M::CreateAgent, unavailable(), 1);
    let h = x.spawn();
    h.enqueue(QueueKey::Agent(a));
    open_op(&x, OpKind::CreateSandbox, 1).await;
    x.faults().stall_after_link();
    x.stop(StopScope::Agent(a), 1);
    within(FIVE_S, "linked and stopped", async || {
        let linked = x.w.store.live_for_agent(a).await.unwrap().is_some();
        linked && phase(&x, a).await == SandboxPhase::Stopped
    })
    .await;
    drop(h);
}

fn assert_unsent_start(x: &ExecWorld, open: &[fort_store::types::RuntimeOp]) -> OpId {
    let pending = open
        .iter()
        .find(|op| op.kind == OpKind::StartSandbox)
        .unwrap();
    assert_eq!(pending.state, OpState::Issued);
    assert_eq!(pending.attempts, 0);
    assert!(ids(x, M::Start).is_empty());
    pending.id
}
