//! Failed replacement intents cannot let Delete bypass the original workload's owed Stop.
#![cfg(test)]
#[path = "enforcer_replacement_pretransition/cross.rs"]
mod cross;
#[path = "enforcer_replacement_pretransition/statuses.rs"]
mod statuses;
mod support;
use fort_core::ledger::{
    LedgerRecord,
    payload::{AgentChange, AgentSection, EntryBody, RuntimeWrite},
};
use fort_core::runtime::{OpId, Runtime, SandboxPhase};
use fort_reconciler::{Handle, QueueKey};
use fort_store::types::{
    AgentStatus as S, Desired, OpState, RestartMode, RestartRequest, SandboxRecord, StopJournal,
    StopOwner, StopSettlementBasis, WorkerStopPurpose,
};
use fort_testkit::RuntimeMethod as M;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use support::exec::{ExecWorld, FIVE_S};
use support::faults::{ids, sref};
use support::ledger_fault::LedgerFault;
use support::reads::Read;
use tokio::time::Instant;
use tokio_util::{sync::CancellationToken, task::TaskTracker};
type Result<T = ()> = std::result::Result<T, Box<dyn std::error::Error + Send + Sync>>;
type Lives = Arc<Mutex<Vec<(CancellationToken, TaskTracker)>>>;
#[derive(Clone, Copy, Debug)]
enum Entry {
    Recreate,
    Static,
    Leftover,
    InPlaceToRecreate,
    StaticToInPlace,
    PresentStatus(S),
    RemovedStatus(S),
}
struct Rig {
    entry: Entry,
    x: ExecWorld,
    h: Handle,
    mapped: SandboxRecord,
    old: StopJournal,
    ledger: Arc<LedgerFault>,
}

#[tokio::test]
async fn rtm_011_failed_replacement_intent_recovers_stop_before_held_delete() {
    // contract: RTM-003
    // contract: RTM-006
    // contract: RTM-008
    // contract: RTM-011
    matrix(false).await.unwrap();
}
#[tokio::test]
async fn rtm_003_cleared_recreate_request_cannot_resurrect_orphan_stop() {
    // contract: RTM-003
    // contract: RTM-011
    matrix(true).await.unwrap();
}
#[tokio::test]
async fn rtm_011_current_plan_alone_authorizes_cross_purpose_stop_recovery() {
    // contract: RTM-003
    // contract: RTM-006
    // contract: RTM-008
    // contract: RTM-011
    cases(&[Entry::InPlaceToRecreate, Entry::StaticToInPlace], false)
        .await
        .unwrap();
}
async fn matrix(clear: bool) -> Result {
    let entries: &[_] = if clear {
        &[Entry::Recreate]
    } else {
        &[Entry::Recreate, Entry::Static, Entry::Leftover]
    };
    cases(entries, clear).await
}
async fn cases(entries: &[Entry], clear: bool) -> Result {
    let mut errors = Vec::new();
    for &entry in entries {
        for daemon in [false, true] {
            let lives = Lives::default();
            let tracked = lives.clone();
            let outcome = tokio::task::LocalSet::new()
                .run_until(async move {
                    tokio::task::spawn_local(
                        async move { run(entry, daemon, clear, &tracked).await },
                    )
                    .await
                })
                .await;
            drain(&lives).await?;
            let result = outcome
                .map_err(|e| e.to_string())
                .and_then(|r| r.map_err(|e| e.to_string()));
            eprintln!("entry={entry:?} daemon={daemon} cleared={clear} drained: {result:?}");
            if let Err(e) = result {
                errors.push(format!("{entry:?}/daemon={daemon}: {e}"));
            }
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
async fn wait(deadline: Instant, done: impl AsyncFn() -> bool) -> Result {
    tokio::time::timeout_at(deadline, async {
        while !done().await {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await?;
    Ok(())
}
async fn run(entry: Entry, daemon: bool, clear: bool, lives: &Lives) -> Result {
    let mut r = setup(entry, lives).await?;
    if clear {
        r.x.force(r.mapped.agent_id, S::Running, "", None).await;
    }
    cross::change(&r).await?;
    r.x.runtime.hold_stop_answers(true);
    if daemon {
        r.x.prepare_restart(r.h).await;
        track(&r.x, lives)?;
        r.ledger.fail_kind("redeploy_requested", false);
        r.ledger.fail_kind("agent_removal_requested", false);
        r.ledger.fail(false);
        r.h = r.x.spawn();
    }
    tokio::time::timeout(FIVE_S, r.x.w.deps.control.ready()).await??;
    let deadline = Instant::now() + FIVE_S;
    r.ledger.fail_kind("redeploy_requested", false);
    r.ledger.fail_kind("agent_removal_requested", false);
    r.ledger.fail(false);
    r.h.enqueue(QueueKey::Agent(r.mapped.agent_id));
    let result = if clear {
        cleared(&r).await
    } else {
        recover(&r, deadline, daemon).await
    };
    if let Err(error) = result {
        let label = if clear { "COUNTERCONTROL" } else { "SEMANTIC" };
        return Err(format!(
            "{label} {error}; old={:?}; status={:?}; phase={:?}; raw={:?}; Delete_waiting={}",
            r.old,
            r.x.status(r.mapped.agent_id).await,
            phase(&r).await,
            r.x.log.writes(),
            r.x.runtime.waiting(M::Delete)
        )
        .into());
    }
    Ok(())
}
async fn setup(entry: Entry, lives: &Lives) -> Result<Rig> {
    let mut x = ExecWorld::flaky();
    track(&x, lives)?;
    x.w.deps.config.workers = 1;
    let ledger = Arc::new(LedgerFault::new(
        x.ledger.clone(),
        "runtime_write_requested",
    ));
    x.w.deps.ledger = ledger.clone();
    let (agents, h) = x.running(&["worker"]).await;
    let mapped = x.live(agents.first().ok_or("no running agent")?.id).await;
    x.runtime.block(M::Delete, None);
    ledger.fail_kind("redeploy_requested", true);
    ledger.fail_kind("agent_removal_requested", true);
    ledger.fail(true);
    trigger(&x, &h, &mapped, entry).await?;
    wait(Instant::now() + FIVE_S, async || {
        failed(&ledger, entry).is_some() && h.beat().oldest_idle().is_none()
    })
    .await
    .map_err(|e| format!("SETUP {entry:?}: first append/old-pass proof missing: {e}"))?;
    let record = failed(&ledger, entry).ok_or("SETUP: missing actual first failed intent")?;
    let id = requested(record.body()).ok_or("SETUP: intent lacks Stop op")?;
    let old = journal(&x, id, "SETUP: missing typed Stop").await?;
    let r = Rig {
        entry,
        x,
        h,
        mapped,
        old,
        ledger,
    };
    initial(&r, entry, &record)
        .await
        .map_err(|e| format!("SETUP {e}; original={:?}", r.old))?;
    statuses::witness(&r).await?;
    Ok(r)
}
async fn trigger(x: &ExecWorld, h: &Handle, mapped: &SandboxRecord, entry: Entry) -> Result {
    match entry {
        Entry::Recreate => {
            x.force(
                mapped.agent_id,
                S::Running,
                "",
                Some(RestartRequest {
                    mode: RestartMode::Recreate,
                    request_id: OpId::from_random([203; 16]),
                }),
            )
            .await;
        }
        Entry::Static | Entry::StaticToInPlace => {
            x.apply(
                2,
                support::hashes(2, 1),
                AgentChange::Changed,
                vec![AgentSection::Static],
            )
            .await;
        }
        Entry::Leftover => x.force(mapped.agent_id, S::Pending, "", None).await,
        Entry::InPlaceToRecreate => {
            cross::request(x, mapped, RestartMode::InPlace).await?;
        }
        Entry::PresentStatus(_) | Entry::RemovedStatus(_) => {
            statuses::trigger(x, mapped, entry).await?;
        }
    }
    h.enqueue(QueueKey::Agent(mapped.agent_id));
    Ok(())
}
fn requested(body: &EntryBody) -> Option<OpId> {
    match body {
        EntryBody::RedeployRequested(i) => Some(i.op_id),
        EntryBody::AgentRemovalRequested(i) => Some(i.op_id),
        EntryBody::RuntimeWriteRequested(i) if i.write == RuntimeWrite::Stop => Some(i.op_id),
        _ => None,
    }
}
fn failed(ledger: &LedgerFault, entry: Entry) -> Option<LedgerRecord> {
    let kind = statuses::kind(entry);
    ledger
        .attempts()
        .into_iter()
        .find(|r| r.body().kind().as_str() == kind && requested(r.body()).is_some())
}
async fn journal(x: &ExecWorld, id: OpId, why: &str) -> Result<StopJournal> {
    x.w.deps
        .ops
        .stop_journal(id)
        .await?
        .ok_or_else(|| why.to_owned().into())
}
async fn phase(r: &Rig) -> Option<SandboxPhase> {
    r.x.runtime
        .inner
        .get_agent(&sref(&r.mapped))
        .await
        .ok()
        .flatten()
        .map(|o| o.phase)
}
async fn initial(r: &Rig, entry: Entry, record: &LedgerRecord) -> Result {
    let row = r.x.row(r.mapped.agent_id).await;
    statuses::initial(r, entry, &row)?;
    check(
        r.old.op.state == OpState::Issued
            && r.old.op.attempts == 0
            && ids(&r.x, M::Stop).is_empty()
            && ids(&r.x, M::Delete).is_empty(),
        "real unsent original Stop0",
    )?;
    initial_context(r)?;
    check(
        r.x.live(r.mapped.agent_id).await == r.mapped
            && phase(r).await == Some(SandboxPhase::Ready),
        "same live Ready mapping",
    )?;
    check(
        !r.x.ledger.records().contains(record),
        "actual first append failed before transition",
    )?;
    if let EntryBody::RuntimeWriteRequested(i) = record.body() {
        check(
            i.cause
                == if matches!(entry, Entry::Leftover) {
                    "replace_leftover"
                } else {
                    "restart_requested"
                }
                && i.target == r.mapped.name.as_str(),
            "actual first generic Stop intent and cause",
        )?;
    }
    Ok(())
}
fn initial_context(r: &Rig) -> Result {
    let context = r.old.context.as_ref().ok_or("missing original context")?;
    check(
        context.target.sandbox == sref(&r.mapped)
            && context.target.agent == r.mapped.agent_id
            && context.target.generation == r.mapped.generation
            && context.owner
                == StopOwner::Worker {
                    purpose: cross::old_purpose(r.entry),
                    predecessor: None,
                },
        "original exact typed authority",
    )?;
    check(
        context.evidence
            == Some(fort_store::types::StopEvidenceIdentity {
                bundle_hash: r.mapped.bundle_hash,
                intent_hash: fort_core::ledger::Hash32::from_bytes(r.mapped.hashes.intent_hash),
            }),
        "original immutable mapped evidence",
    )?;
    Ok(())
}
async fn cleared(r: &Rig) -> Result {
    let agent = r.mapped.agent_id;
    r.x.faults().reads.hold(Read::AgentId(agent), true);
    r.h.enqueue(QueueKey::Agent(agent));
    wait(Instant::now() + FIVE_S, async || {
        r.x.faults().reads.waiting(Read::AgentId(agent)) > 0 && r.h.beat().oldest_idle().is_some()
    })
    .await?;
    r.x.faults().reads.hold(Read::AgentId(agent), false);
    wait(Instant::now() + FIVE_S, async || {
        r.h.beat().oldest_idle().is_none()
    })
    .await?;
    let row = r.x.row(agent).await;
    check(
        row.status == S::Running
            && row.restart_request.is_none()
            && row.hashes == r.mapped.hashes
            && phase(r).await == Some(SandboxPhase::Ready)
            && ids(&r.x, M::Stop).is_empty()
            && ids(&r.x, M::Delete).is_empty(),
        "cleared purpose cannot resurrect orphan Stop/Delete",
    )
}
async fn recover(r: &Rig, deadline: Instant, daemon: bool) -> Result {
    wait(deadline, async || {
        (!ids(&r.x, M::Stop).is_empty() && r.x.runtime.waiting(M::Stop) > 0)
            || r.x.runtime.waiting(M::Delete) > 0
    })
    .await?;
    let raw = ids(&r.x, M::Stop);
    let [fresh] = raw.as_slice() else {
        return Err("fresh Stop must precede held Delete within five seconds".into());
    };
    check(
        *fresh != r.old.op.id
            && r.x.runtime.waiting(M::Stop) == 1
            && r.x.runtime.waiting(M::Delete) == 0,
        "only fresh actual Stop, before Delete",
    )?;
    let current = journal(&r.x, *fresh, "missing fresh journal").await?;
    fresh_context(r, &current, daemon)?;
    check(
        r.x.status(r.mapped.agent_id).await == cross::status(r.entry)
            && phase(r).await == Some(SandboxPhase::Stopped)
            && durable(r, *fresh),
        "normal current-plan CAS plus bound durable intent before actual Stop",
    )?;
    if matches!(r.entry, Entry::StaticToInPlace) {
        cross::finish_start(r, *fresh).await
    } else {
        finish(r, *fresh).await
    }
}
async fn finish(r: &Rig, fresh: OpId) -> Result {
    r.x.runtime.hold_stop_answers(false);
    wait(Instant::now() + FIVE_S, async || {
        r.x.runtime.waiting(M::Delete) > 0
    })
    .await?;
    cross::settled(r, fresh).await?;
    check(
        ids(&r.x, M::Stop) == [fresh]
            && ids(&r.x, M::Delete).is_empty()
            && phase(r).await == Some(SandboxPhase::Stopped),
        "Stop precedes genuinely held-before-application Delete",
    )
}
fn fresh_context(r: &Rig, current: &StopJournal, daemon: bool) -> Result {
    let old = r.old.context.as_ref().ok_or("missing old context")?;
    let new = current.context.as_ref().ok_or("missing fresh context")?;
    check(
        new.target == old.target
            && new.evidence == old.evidence
            && (new.lifetime != old.lifetime) == daemon
            && current.op.attempts == 1
            && matches!(new.owner, StopOwner::Worker { purpose, predecessor } if purpose == cross::fresh_purpose(r.entry) && (predecessor.is_none() || predecessor == Some(r.old.op.id))),
        "fresh current-plan real-worker purpose, target, evidence and lifetime",
    )
}
fn durable(r: &Rig, op: OpId) -> bool {
    r.x.ledger
        .records()
        .iter()
        .any(|record| match record.body() {
            EntryBody::RedeployRequested(i) => {
                i.op_id == op
                    && i.sandbox_id == r.mapped.sandbox_id
                    && i.generation == r.mapped.generation
            }
            EntryBody::AgentRemovalRequested(i) => {
                i.op_id == op
                    && i.sandbox_id.as_ref() == Some(&r.mapped.sandbox_id)
                    && i.generation == r.mapped.generation
            }
            EntryBody::RuntimeWriteRequested(i) => {
                i.op_id == op
                    && i.write == RuntimeWrite::Stop
                    && i.target == r.mapped.name.as_str()
                    && i.generation == Some(r.mapped.generation)
            }
            _ => false,
        })
}
