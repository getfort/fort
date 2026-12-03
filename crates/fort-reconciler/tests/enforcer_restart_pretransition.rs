//! Interrupted `IN_PLACE` restarts retain debt but need fresh live worker authority.
#[path = "enforcer_restart_pretransition/evidence.rs"]
mod evidence;
mod support;
use evidence::{check_intent, check_start_answer, check_start_attempt, check_start_zero};
use fort_core::AgentId;
use fort_core::ledger::payload::{EntryBody, RuntimeWrite, RuntimeWriteRequested};
use fort_core::runtime::{OpId, Runtime, SandboxPhase};
use fort_reconciler::{Handle, QueueKey};
use fort_store::types::{
    AgentStatus as S, OpKind, OpState, RestartMode, RestartRequest, RuntimeOp, SandboxRecord,
    StopJournal, StopOwner, WorkerStopPurpose,
};
use fort_testkit::RuntimeMethod as M;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use support::exec::{ExecWorld, FIVE_S};
use support::faults::{Step, ids, sref};
use support::ledger_fault::LedgerFault;
use support::reads::Read;
use tokio_util::{sync::CancellationToken, task::TaskTracker};
type Result<T = ()> = std::result::Result<T, Box<dyn std::error::Error + Send + Sync>>;
type Lifetimes = Arc<Mutex<Vec<(CancellationToken, TaskTracker)>>>;
#[derive(Clone, Copy, Debug)]
enum Cut {
    StopIntent,
    StartIssue,
    StartIntent,
}
struct Rig {
    x: ExecWorld,
    h: Handle,
    ledger: Arc<LedgerFault>,
    agent: AgentId,
    mapped: SandboxRecord,
    old: StopJournal,
    old_start: Option<RuntimeOp>,
}

#[tokio::test]
async fn rtm_011_in_place_restart_recovers_failed_stop_intent_before_transition() {
    // contract: RTM-006
    // contract: RTM-011
    // contract: RTM-003
    matrix(Cut::StopIntent, false).await.unwrap();
}
#[tokio::test]
async fn rtm_011_in_place_restart_recovers_failed_start_issue_before_transition() {
    // contract: RTM-006
    // contract: RTM-011
    // contract: RTM-003
    matrix(Cut::StartIssue, false).await.unwrap();
}
#[tokio::test]
async fn rtm_011_in_place_restart_reuses_unsent_start_after_failed_intent_before_transition() {
    // contract: RTM-006
    // contract: RTM-011
    // contract: RTM-003
    matrix(Cut::StartIntent, false).await.unwrap();
}
#[tokio::test]
async fn rtm_003_cleared_in_place_request_cannot_authorize_orphan_stop() {
    // contract: RTM-003
    // contract: RTM-011
    matrix(Cut::StopIntent, true).await.unwrap();
}
async fn matrix(cut: Cut, clear: bool) -> Result {
    let mut failures = Vec::new();
    for daemon in [false, true] {
        let lives = Lifetimes::default();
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
        eprintln!("cut={cut:?} daemon={daemon} cleared={clear}: {result:?}");
        if let Err(error) = result {
            failures.push(format!("{cut:?}/daemon={daemon}: {error}"));
        }
    }
    check(
        failures.is_empty(),
        &format!("all drained cases: {failures:?}"),
    )
}
fn track(x: &ExecWorld, lives: &Lifetimes) -> Result {
    lives
        .lock()
        .map_err(|_| "lifetime lock poisoned")?
        .push((x.w.deps.cancel.clone(), x.w.deps.tasks.clone()));
    Ok(())
}
async fn drain(lives: &Lifetimes) -> Result {
    let all = lives.lock().map_err(|_| "lifetime lock poisoned")?.clone();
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
async fn run(cut: Cut, daemon: bool, clear: bool, lives: &Lifetimes) -> Result {
    let mut rig = interrupted(cut, lives).await?;
    rig.ledger.hold(true); // Protect the next lifetime before it can schedule recovery.
    let start = if daemon {
        rig.x.prepare_restart(rig.h).await;
        track(&rig.x, lives)?;
        if clear {
            rig.x.force(rig.agent, S::Running, "", None).await;
        }
        let start = rig.ledger.attempts().len();
        rig.h = rig.x.spawn();
        start
    } else {
        rig.ledger.attempts().len()
    };
    if clear {
        if !daemon {
            rig.x.force(rig.agent, S::Running, "", None).await;
        }
        rig.ledger.hold(false);
        rig.ledger.fail(false);
        completed_pass(&rig).await?;
        return check_unsent(&rig).await;
    }
    rig.ledger.fail(false);
    let result = recovery(&rig, start, daemon).await;
    if let Err(error) = result {
        return Err(format!(
            "SEMANTIC recovery: {error}; old={:?}; current={:?}; raw={:?}",
            rig.old,
            rig.x.row(rig.agent).await,
            rig.x.log.writes()
        )
        .into());
    }
    Ok(())
}
async fn interrupted(cut: Cut, lives: &Lifetimes) -> Result<Rig> {
    let mut x = ExecWorld::flaky();
    track(&x, lives)?;
    let ledger = Arc::new(LedgerFault::new(
        x.ledger.clone(),
        "runtime_write_requested",
    ));
    x.w.deps.ledger = ledger.clone();
    let (agents, h) = x.running(&["worker"]).await;
    let agent = agents.first().ok_or("no running agent")?.id;
    let mapped = x.live(agent).await;
    match cut {
        Cut::StopIntent => ledger.fail(true),
        Cut::StartIssue | Cut::StartIntent => ledger.hold(true),
    }
    x.force(
        agent,
        S::Running,
        "",
        Some(RestartRequest {
            mode: RestartMode::InPlace,
            request_id: OpId::from_random([171; 16]),
        }),
    )
    .await;
    h.enqueue(QueueKey::Agent(agent));
    let first = first_intent(&ledger).await?;
    interrupt_next_stage(&x, &ledger, cut).await?;
    wait("old pass ended before transition", async || {
        h.beat().oldest_idle().is_none()
    })
    .await?;
    let old = journal(&x, first.op_id, "missing original Stop").await?;
    let mut rig = Rig {
        x,
        h,
        ledger,
        agent,
        mapped,
        old,
        old_start: None,
    };
    rig.old_start = check_initial(&rig, cut)
        .await
        .map_err(|e| format!("SETUP {cut:?}: {e}; old={:?}", rig.old))?;
    Ok(rig)
}
async fn interrupt_next_stage(x: &ExecWorld, ledger: &LedgerFault, cut: Cut) -> Result {
    if matches!(cut, Cut::StartIssue) {
        x.faults().fail_at(Step::Issue, 1);
        ledger.hold(false);
        wait("subsequent Start issue actually failed", async || {
            x.faults().pending(Step::Issue) == 0
        })
        .await?;
    } else if matches!(cut, Cut::StartIntent) {
        fail_start_intent(x, ledger).await?;
    }
    Ok(())
}
async fn fail_start_intent(x: &ExecWorld, ledger: &LedgerFault) -> Result {
    let (entered, release) = x.faults().pause_journal(Step::Issue);
    ledger.hold(false);
    tokio::time::timeout(FIVE_S, entered).await??;
    ledger.fail(true);
    release.send(()).map_err(|()| "Start issue gate closed")?;
    wait("actual Start intent failed after row commit", async || {
        intent(ledger, 0, RuntimeWrite::Start).is_some()
    })
    .await
}
async fn journal(x: &ExecWorld, op: OpId, missing: &str) -> Result<StopJournal> {
    x.w.deps
        .ops
        .stop_journal(op)
        .await?
        .ok_or_else(|| missing.to_owned().into())
}
async fn first_intent(ledger: &LedgerFault) -> Result<RuntimeWriteRequested> {
    wait("real first Stop intent", async || {
        intent(ledger, 0, RuntimeWrite::Stop).is_some()
    })
    .await?;
    intent(ledger, 0, RuntimeWrite::Stop).ok_or_else(|| "missing real Stop intent".into())
}
fn intent(
    ledger: &LedgerFault,
    start: usize,
    write: RuntimeWrite,
) -> Option<RuntimeWriteRequested> {
    ledger
        .attempts()
        .into_iter()
        .skip(start)
        .find_map(|r| match r.body() {
            EntryBody::RuntimeWriteRequested(i) if i.write == write => Some(i.clone()),
            _ => None,
        })
}
async fn check_initial(r: &Rig, cut: Cut) -> Result<Option<RuntimeOp>> {
    let row = r.x.row(r.agent).await;
    check(
        row.status == S::Running
            && row
                .restart_request
                .as_ref()
                .is_some_and(|q| q.mode == RestartMode::InPlace),
        "SETUP: real Running IN_PLACE request",
    )?;
    check(
        r.old.op.state == OpState::Issued && r.old.op.attempts == 0,
        "SETUP: issued zero-attempt original Stop",
    )?;
    let context = r.old.context.as_ref().ok_or("SETUP: no original context")?;
    check(
        context.target.sandbox == sref(&r.mapped)
            && context.target.agent == r.agent
            && context.target.generation == r.mapped.generation,
        "SETUP: exact original target",
    )?;
    check(
        matches!(
            context.owner,
            StopOwner::Worker {
                purpose: WorkerStopPurpose::StopBeforeStart,
                predecessor: None
            }
        ),
        "SETUP: actual restart purpose",
    )?;
    check_unsent(r).await?;
    let first = intent(&r.ledger, 0, RuntimeWrite::Stop).ok_or("missing first Stop intent")?;
    check_intent(r, &first, &r.old)?;
    let open = r.x.w.deps.ops.open_ops().await?;
    check(
        open.iter()
            .filter(|o| o.kind == OpKind::StartSandbox)
            .count()
            == usize::from(matches!(cut, Cut::StartIntent)),
        "SETUP: exact absent/persisted Start boundary",
    )?;
    let durable = r.x.ledger.records().iter().any(
        |rec| matches!(rec.body(), EntryBody::RuntimeWriteRequested(i) if i.op_id == r.old.op.id),
    );
    check(
        durable == !matches!(cut, Cut::StopIntent),
        "SETUP: exact failed/durable first intent boundary",
    )?;
    let start = open.into_iter().find(|o| o.kind == OpKind::StartSandbox);
    if let Some(op) = &start {
        check_start(r, op)?;
    }
    Ok(start)
}
fn check_start(r: &Rig, op: &RuntimeOp) -> Result {
    let attempted = intent(&r.ledger, 0, RuntimeWrite::Start).is_some_and(|i| i.op_id == op.id);
    check(
        op.state == OpState::Issued
            && op.attempts == 0
            && attempted
            && op.agent_id == Some(r.agent)
            && op.generation == Some(r.mapped.generation)
            && op.target == r.mapped.name.as_str(),
        "SETUP: legitimate original matching Start0",
    )
}
async fn check_unsent(r: &Rig) -> Result {
    check(
        ids(&r.x, M::Stop).is_empty() && ids(&r.x, M::Start).is_empty(),
        "no raw Stop/Start before new authority",
    )?;
    let obs =
        r.x.runtime
            .inner
            .get_agent(&sref(&r.mapped))
            .await?
            .ok_or("missing original sandbox")?;
    check(
        obs.phase == SandboxPhase::Ready,
        "original exact sandbox remains Ready",
    )?;
    check(
        r.x.w.deps.ops.stop_journal(r.old.op.id).await? == Some(r.old.clone()),
        "original debt is unchanged before a fresh call",
    )
}
async fn completed_pass(r: &Rig) -> Result {
    r.x.faults().reads.hold(Read::AgentId(r.agent), true);
    r.h.enqueue(QueueKey::Agent(r.agent));
    wait("real new lease reached loader", async || {
        r.x.faults().reads.waiting(Read::AgentId(r.agent)) > 0 && r.h.beat().oldest_idle().is_some()
    })
    .await?;
    r.x.faults().reads.hold(Read::AgentId(r.agent), false);
    wait("real new lease ended", async || {
        r.h.beat().oldest_idle().is_none()
    })
    .await
}
async fn recovery(r: &Rig, start: usize, daemon: bool) -> Result {
    wait("fresh retry Stop intent held", async || {
        r.h.enqueue(QueueKey::Agent(r.agent));
        intent(&r.ledger, start, RuntimeWrite::Stop).is_some()
    })
    .await?;
    let requested = intent(&r.ledger, start, RuntimeWrite::Stop).ok_or("missing held retry")?;
    let fresh = requested.op_id;
    check(fresh != r.old.op.id, "new lease must not reuse old Stop ID")?;
    check_unsent(r).await?;
    let pending = journal(&r.x, fresh, "missing fresh owned row").await?;
    check_context(&pending, &r.old, daemon)?;
    check_intent(r, &requested, &pending)?;
    check(!durable(&r.x, &requested), "retry intent is genuinely held")?;
    allow_recovery_calls(r, fresh).await?;
    wait("fresh Stop then legitimate Start and Running", async || {
        r.h.enqueue(QueueKey::Agent(r.agent));
        ids(&r.x, M::Stop) == [fresh]
            && ids(&r.x, M::Start).len() == 1
            && r.x.status(r.agent).await == S::Running
            && r.x.row(r.agent).await.restart_request.is_none()
    })
    .await?;
    check_finished(r, fresh, &requested).await
}
async fn allow_recovery_calls(r: &Rig, fresh: OpId) -> Result {
    let gate = r
        .old_start
        .as_ref()
        .map(|_| r.x.faults().pause_journal(Step::Attempt));
    r.ledger.hold(false);
    if let Some((entered, release)) = gate {
        tokio::time::timeout(FIVE_S, entered).await??;
        let start = r.old_start.as_ref().ok_or("missing retained Start")?;
        check_start_zero(r, start).await?;
        check_unsent(r).await?;
        let (entered, release_start) = r.x.faults().pause_journal(Step::Attempt);
        release
            .send(())
            .map_err(|()| "fresh Stop attempt owner departed")?;
        tokio::time::timeout(FIVE_S, entered).await??;
        check_start_attempt(r, fresh, start).await?;
        release_start
            .send(())
            .map_err(|()| "original Start attempt owner departed")?;
    }
    Ok(())
}
fn check_context(fresh: &StopJournal, old: &StopJournal, daemon: bool) -> Result {
    let a = old.context.as_ref().ok_or("missing original context")?;
    let b = fresh.context.as_ref().ok_or("missing fresh context")?;
    check(
        b.target == a.target && b.evidence == a.evidence,
        "new exact target and evidence",
    )?;
    check(
        (b.lifetime != a.lifetime) == daemon,
        "fresh service lifetime iff daemon restarted",
    )?;
    check(
        matches!(
            b.owner,
            StopOwner::Worker {
                purpose: WorkerStopPurpose::StopBeforeStart,
                ..
            }
        ),
        "fresh actual restart worker purpose",
    )?;
    check(
        fresh.op.attempts == 0 && fresh.settlement.is_none(),
        "no call before held intent",
    )
}
fn durable(x: &ExecWorld, intent: &RuntimeWriteRequested) -> bool {
    x.ledger
        .records()
        .iter()
        .any(|r| r.body() == &EntryBody::RuntimeWriteRequested(intent.clone()))
}
async fn check_finished(r: &Rig, fresh: OpId, intent: &RuntimeWriteRequested) -> Result {
    let writes = r.x.log.writes();
    let stop = writes
        .iter()
        .position(|w| *w == (M::Stop, fresh))
        .ok_or("missing actual fresh Stop")?;
    let start = writes
        .iter()
        .position(|w| w.0 == M::Start)
        .ok_or("missing actual Start")?;
    check(stop < start, "Stop precedes Start")?;
    if let Some(original) = &r.old_start {
        check_start_answer(r, original).await?;
    }
    let mapped = r.x.live(r.agent).await;
    check(
        sref(&mapped) == sref(&r.mapped)
            && mapped.generation == r.mapped.generation
            && mapped.bundle_hash == r.mapped.bundle_hash
            && mapped.hashes == r.mapped.hashes,
        "restart preserves original mapping/generation/evidence",
    )?;
    check(
        durable(&r.x, intent),
        "exact fresh retry intent became durable",
    )?;
    let old = journal(&r.x, r.old.op.id, "old journal erased").await?;
    check(
        old.context == r.old.context && old.op.attempts == 0,
        "old identity/debt retained without old capability replay",
    )?;
    check(
        old.settlement.is_none_or(|s| s.returned.is_none()),
        "unsent original has no invented returned answer",
    )
}
