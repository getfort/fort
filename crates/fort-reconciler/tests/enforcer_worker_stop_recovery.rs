//! Interrupted current worker Stops need fresh authority before crash-loop or bind cleanup.
#![cfg(test)]
#[path = "enforcer_worker_stop_recovery/evidence.rs"]
mod evidence;
mod support;
use fort_core::gate::GateError;
use fort_core::ledger::payload::{EntryBody, RuntimeWrite};
use fort_core::runtime::{OpId, Runtime, SandboxPhase};
use fort_reconciler::{Handle, QueueKey};
use fort_store::types::{
    AgentStatus as S, OpKind, OpState, SandboxRecord, StopJournal, WorkerStopPurpose,
};
use fort_testkit::RuntimeMethod as M;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use support::exec::{ExecWorld, FIVE_S};
use support::faults::{Step, at_limit, ids, sref};
use support::ledger_fault::LedgerFault;
use support::reads::Read;
use tokio_util::{sync::CancellationToken, task::TaskTracker};
type Result<T = ()> = std::result::Result<T, Box<dyn std::error::Error + Send + Sync>>;
type Lives = Arc<Mutex<Vec<(CancellationToken, TaskTracker)>>>;
#[derive(Clone, Copy, Debug)]
enum Cut {
    CrashIntent,
    CrashTransition,
    BindAttempt,
    BindClaim,
    CreatingBind,
    BindUnknown,
}
struct Rig {
    cut: Cut,
    x: ExecWorld,
    h: Handle,
    mapped: SandboxRecord,
    old: StopJournal,
    ledger: Arc<LedgerFault>,
}
#[tokio::test]
async fn rtm_011_crash_loop_recovers_failed_first_intent_before_status_transition() {
    // contract: RTM-006
    // contract: RTM-011
    // contract: RTM-015
    cases(Cut::CrashIntent, false).await.unwrap();
}
#[tokio::test]
async fn rtm_011_crash_loop_recovers_io_failure_before_crashed_transition() {
    // contract: RTM-006
    // contract: RTM-011
    // contract: RTM-015
    cases(Cut::CrashTransition, false).await.unwrap();
}
#[tokio::test]
async fn rtm_011_bind_cleanup_recovers_stop_before_held_delete() {
    // contract: RTM-006
    // contract: RTM-011
    cases(Cut::BindAttempt, false).await.unwrap();
}
#[tokio::test]
async fn rtm_003_cleared_crash_loop_cannot_authorize_orphan_stop() {
    // contract: RTM-003
    // contract: RTM-011
    cases(Cut::CrashIntent, true).await.unwrap();
}
#[tokio::test]
async fn rtm_011_bind_cleanup_after_attempt_reboot_uses_fresh_stop() {
    // contract: RTM-006
    // contract: RTM-011
    cases(Cut::BindClaim, false).await.unwrap();
}
#[tokio::test]
async fn rtm_011_initial_creating_bind_cleanup_stops_before_delete() {
    // contract: RTM-006
    // contract: RTM-011
    cases(Cut::CreatingBind, false).await.unwrap();
}
#[tokio::test]
async fn rtm_003_unknown_bind_cleanup_target_holds_stop_and_delete() {
    // contract: RTM-003
    // contract: RTM-011
    cases(Cut::BindUnknown, false).await.unwrap();
}
async fn cases(cut: Cut, clear: bool) -> Result {
    let mut errors = Vec::new();
    let daemons: &[_] = if matches!(cut, Cut::BindClaim) {
        &[true]
    } else {
        &[false, true]
    };
    for &daemon in daemons {
        let lives = Lives::default();
        let tracked = lives.clone();
        let outcome = tokio::task::LocalSet::new()
            .run_until(async move {
                tokio::task::spawn_local(async move { run(cut, daemon, clear, &tracked).await })
                    .await
            })
            .await;
        drain(&lives).await?;
        let result = outcome
            .map_err(|e| e.to_string())
            .and_then(|r| r.map_err(|e| e.to_string()));
        eprintln!("{cut:?} daemon={daemon} clear={clear}, all lifetimes drained: {result:?}");
        if let Err(e) = result {
            errors.push(format!("{cut:?}/daemon={daemon}: {e}"));
        }
    }
    check(
        errors.is_empty(),
        &format!("all drained outcomes: {errors:?}"),
    )
}
fn track(x: &ExecWorld, lives: &Lives) -> Result {
    lives
        .lock()
        .map_err(|_| "poisoned lifetimes")?
        .push((x.w.deps.cancel.clone(), x.w.deps.tasks.clone()));
    Ok(())
}
async fn drain(lives: &Lives) -> Result {
    let all = lives.lock().map_err(|_| "poisoned lifetimes")?.clone();
    for (cancel, tasks) in all {
        cancel.cancel();
        tasks.close();
        tokio::time::timeout(FIVE_S, tasks.wait()).await?;
    }
    Ok(())
}
fn check(ok: bool, why: &str) -> Result {
    if ok {
        Ok(())
    } else {
        Err(why.to_owned().into())
    }
}
async fn wait(why: &str, done: impl AsyncFn() -> bool) -> Result {
    tokio::time::timeout(FIVE_S, async {
        while !done().await {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .map_err(|_| format!("five-second wait: {why}").into())
}
async fn run(cut: Cut, daemon: bool, clear: bool, lives: &Lives) -> Result {
    let mut r = setup(cut, lives).await?;
    prepare_recovery(&mut r, daemon, clear, lives).await?;
    if matches!(cut, Cut::BindUnknown) {
        return unknown(&r).await;
    }
    if clear {
        negative_pass(&r).await?;
        evidence::unchanged(&r).await?;
        eprintln!(
            "cleared cause refused stale Stop; daemon={daemon}; old={:?}",
            r.old.op
        );
        restore_crash_loop(&r).await?;
        r.h.enqueue(QueueKey::Agent(r.mapped.agent_id));
    }
    let result = recover(&r, daemon).await;
    if let Err(error) = result {
        return Err(format!(
            "SEMANTIC {error}; old={:?}; row={:?}; raw={:?}; delete_waiting={}",
            r.old,
            r.x.row(r.mapped.agent_id).await,
            r.x.log.writes(),
            r.x.runtime.waiting(M::Delete)
        )
        .into());
    }
    Ok(())
}
async fn prepare_recovery(r: &mut Rig, daemon: bool, clear: bool, lives: &Lives) -> Result {
    if daemon {
        reboot(r, lives).await?;
    }
    if clear {
        clear_crash_loop(r).await?;
    }
    r.x.runtime.hold_stop_answers(true);
    r.x.runtime.block(M::Delete, None);
    heal(r);
    if matches!(r.cut, Cut::BindUnknown) {
        r.x.runtime
            .inner
            .fail_next(M::GetAgent, support::faults::unavailable(), u32::MAX);
    }
    if daemon {
        r.h = r.x.spawn();
    }
    r.h.enqueue(QueueKey::Agent(r.mapped.agent_id));
    Ok(())
}
async fn setup(cut: Cut, lives: &Lives) -> Result<Rig> {
    let mut x = ExecWorld::flaky();
    track(&x, lives)?;
    let kind = if is_bind(cut) {
        "runtime_write_requested"
    } else {
        "agent_crash_loop"
    };
    let ledger = Arc::new(LedgerFault::new(x.ledger.clone(), kind));
    x.w.deps.ledger = ledger.clone();
    let (h, mapped) = origin(&mut x, &ledger, cut, lives).await?;
    h.enqueue(QueueKey::Agent(mapped.agent_id));
    wait("actual first typed Stop intent", async || {
        evidence::first_stop(&ledger).is_some()
    })
    .await?;
    if matches!(cut, Cut::BindClaim) {
        hold_final_refresh(&x, &ledger, &mapped).await?;
    } else {
        wait("old real worker pass ended", async || {
            h.beat().oldest_idle().is_none()
        })
        .await?;
    }
    let id = evidence::first_stop(&ledger).ok_or("missing first intent")?;
    let old = journal(&x, id).await?;
    let r = Rig {
        cut,
        x,
        h,
        mapped,
        old,
        ledger,
    };
    evidence::initial(&r).await?;
    Ok(r)
}
fn arm_crash_cut(x: &ExecWorld, ledger: &LedgerFault, cut: Cut) {
    if matches!(cut, Cut::CrashIntent) {
        ledger.fail(true);
        ledger.fail_kind("runtime_write_requested", true);
    } else {
        x.faults().fail_at(Step::Transition, u32::MAX);
    }
}
fn heal(r: &Rig) {
    r.ledger.fail(false);
    r.ledger.fail_kind("runtime_write_requested", false);
    r.x.faults().fail_at(Step::Attempt, 0);
    r.x.faults().fail_at(Step::Transition, 0);
}
async fn journal(x: &ExecWorld, id: OpId) -> Result<StopJournal> {
    x.w.deps
        .ops
        .stop_journal(id)
        .await?
        .ok_or_else(|| "Stop journal missing".into())
}
async fn phase(r: &Rig) -> Result<SandboxPhase> {
    Ok(r.x
        .runtime
        .inner
        .get_agent(&sref(&r.mapped))
        .await?
        .ok_or("sandbox absent")?
        .phase)
}
// Only the restart count moves: re-adding the sandbox would also replace its loaded policy
// revision with the fake's stand-in hash, which the planner rightly treats as policy drift.
async fn clear_crash_loop(r: &Rig) -> Result {
    let count = r.x.row(r.mapped.agent_id).await.last_restart_count;
    r.x.runtime
        .inner
        .oob_set_restart_count(&sref(&r.mapped), count)?;
    evidence::current_crash_plan(r, false).await
}
async fn restore_crash_loop(r: &Rig) -> Result {
    let count =
        r.x.row(r.mapped.agent_id)
            .await
            .last_restart_count
            .saturating_add(r.x.w.deps.config.crash_loop_limit);
    r.x.runtime
        .inner
        .oob_set_restart_count(&sref(&r.mapped), count)?;
    evidence::current_crash_plan(r, true).await
}
async fn negative_pass(r: &Rig) -> Result {
    let read = Read::AgentId(r.mapped.agent_id);
    r.x.faults().reads.hold(read, true);
    r.h.enqueue(QueueKey::Agent(r.mapped.agent_id));
    wait("real held negative pass", async || {
        r.x.faults().reads.waiting(read) > 0 && r.h.beat().oldest_idle().is_some()
    })
    .await?;
    r.x.faults().reads.hold(read, false);
    wait(
        "negative pass completed or actual forbidden Delete entered",
        async || r.h.beat().oldest_idle().is_none() || !r.x.runtime.entered(M::Delete).is_empty(),
    )
    .await?;
    check(
        r.x.runtime.entered(M::Delete).is_empty(),
        &format!(
            "SEMANTIC: forbidden Delete entered before safe Stop; old={:?}; raw={:?}",
            r.old.op,
            r.x.log.writes()
        ),
    )?;
    check(
        r.h.beat().oldest_idle().is_none(),
        "real negative worker pass completed",
    )
}
async fn recover(r: &Rig, daemon: bool) -> Result {
    wait("fresh Stop before any Delete", async || {
        (ids(&r.x, M::Stop).len() == 1 && r.x.runtime.waiting(M::Stop) == 1)
            || r.x.runtime.waiting(M::Delete) > 0
    })
    .await?;
    let raw = ids(&r.x, M::Stop);
    let [fresh] = raw.as_slice() else {
        return Err("no fresh raw Stop before held Delete".into());
    };
    check(
        *fresh != r.old.op.id && r.x.runtime.waiting(M::Delete) == 0,
        "new Stop id and no Delete before Stop answer",
    )?;
    let current = journal(&r.x, *fresh).await?;
    evidence::fresh(r, &current, daemon).await?;
    check(
        phase(r).await? == SandboxPhase::Stopped && evidence::durable(r, *fresh),
        "actual raw Stop effect and its bound durable intent",
    )?;
    r.x.runtime.hold_stop_answers(false);
    wait("fresh Stop answer durably retained", async || {
        journal(&r.x, *fresh).await.is_ok_and(|j| {
            j.settlement
                .is_some_and(|s| s.returned == Some(fort_store::types::OpOutcome::Succeeded))
        })
    })
    .await?;
    finish(r, *fresh).await
}
async fn finish(r: &Rig, fresh: OpId) -> Result {
    if is_bind(r.cut) {
        wait("Delete held only after actual Stop", async || {
            r.x.runtime.waiting(M::Delete) == 1
        })
        .await?;
        check(
            ids(&r.x, M::Delete).is_empty() && phase(r).await? == SandboxPhase::Stopped,
            "Delete is held before its effect on a truly Stopped workload",
        )?;
    }
    let after = journal(&r.x, r.old.op.id).await?;
    check(
        after.context == r.old.context
            && after.op.attempts == r.old.op.attempts
            && after
                .settlement
                .as_ref()
                .is_none_or(|s| s.returned.is_none())
            && ids(&r.x, M::Stop) == [fresh],
        "original authority/evidence retained without replay",
    )?;
    r.x.runtime.release(M::Delete, None);
    if is_bind(r.cut) {
        wait(
            "cleanup Delete eventually removes the stopped target",
            async || {
                r.x.w
                    .deps
                    .sandboxes
                    .live_for_agent(r.mapped.agent_id)
                    .await
                    .is_ok_and(|s| s.is_none())
            },
        )
        .await?;
    }
    Ok(())
}
fn is_bind(cut: Cut) -> bool {
    matches!(
        cut,
        Cut::BindAttempt | Cut::BindClaim | Cut::CreatingBind | Cut::BindUnknown
    )
}
async fn origin(
    x: &mut ExecWorld,
    ledger: &LedgerFault,
    cut: Cut,
    lives: &Lives,
) -> Result<(Handle, SandboxRecord)> {
    if matches!(cut, Cut::CreatingBind) {
        return evidence::creating_origin(x).await;
    }
    let (agents, mut h) = x.running(&["worker"]).await;
    let mapped = x.live(agents.first().ok_or("no agent")?.id).await;
    if is_bind(cut) {
        at_limit(x, mapped.agent_id).await;
        x.gate.fail_binds(GateError::Internal, u32::MAX);
        x.prepare_restart(h).await;
        track(x, lives)?;
        if matches!(cut, Cut::BindClaim) {
            ledger.hold(true);
        } else {
            x.faults().fail_at(Step::Attempt, u32::MAX);
        }
        h = x.spawn();
    } else {
        arm_crash_cut(x, ledger, cut);
        for _ in 0..x.w.deps.config.crash_loop_limit {
            x.runtime.inner.oob_crash(&sref(&mapped), 1)?;
        }
        x.runtime.inner.tick();
    }
    Ok((h, mapped))
}
async fn hold_final_refresh(x: &ExecWorld, ledger: &LedgerFault, mapped: &SandboxRecord) -> Result {
    let read = Read::AgentId(mapped.agent_id);
    x.faults().reads.hold(read, true);
    ledger.hold(false);
    let id = evidence::first_stop(ledger).ok_or("missing held original Stop intent")?;
    wait(
        "actual attempted Stop held before raw dispatch",
        async || {
            journal(x, id).await.is_ok_and(|j| j.op.attempts == 1)
                && x.faults().reads.waiting(read) > 0
        },
    )
    .await
}
async fn unknown(r: &Rig) -> Result {
    let offset = r.ledger.attempts().len();
    evidence::unknown_plan(r).await?;
    negative_pass(r).await?;
    evidence::unknown_refused(r, offset).await
}
async fn reboot(r: &mut Rig, lives: &Lives) -> Result {
    r.x.prepare_restart(r.h.clone()).await;
    track(&r.x, lives)?;
    if matches!(r.cut, Cut::BindClaim) {
        check(
            r.x.faults().reads.waiting(Read::AgentId(r.mapped.agent_id)) == 0,
            "old final-purpose read future positively dropped on drain",
        )?;
        r.x.faults()
            .reads
            .hold(Read::AgentId(r.mapped.agent_id), false);
        check(
            journal(&r.x, r.old.op.id).await? == r.old,
            "drained original attempted row unchanged",
        )?;
    }
    r.x.w.deps.control.bootstrap(&r.x.w.deps)?;
    tokio::time::timeout(FIVE_S, r.x.w.deps.control.ready()).await??;
    Ok(())
}
