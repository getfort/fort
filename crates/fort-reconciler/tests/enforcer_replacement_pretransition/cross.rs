use super::*;
use fort_reconciler::{
    model::{Loader, ProviderCache},
    plan::{self, Action, PlanConfig},
};
use fort_store::types::RestartWrite;

pub(super) async fn request(x: &ExecWorld, mapped: &SandboxRecord, mode: RestartMode) -> Result {
    x.w.deps
        .agents
        .request_restart(RestartWrite {
            agent: mapped.agent_id,
            request: RestartRequest {
                mode,
                request_id: OpId::from_random([204; 16]),
            },
            key: None,
            result_json: "{}".to_owned(),
            at: x.w.deps.clock.now(),
            since: support::at(0),
        })
        .await?;
    Ok(())
}
pub(super) async fn change(r: &Rig) -> Result {
    let mode = match r.entry {
        Entry::InPlaceToRecreate => RestartMode::Recreate,
        Entry::StaticToInPlace => {
            r.x.apply(
                3,
                support::hashes(1, 1),
                AgentChange::Changed,
                vec![AgentSection::Static],
            )
            .await;
            RestartMode::InPlace
        }
        _ => return Ok(()),
    };
    request(&r.x, &r.mapped, mode).await?;
    r.h.enqueue(QueueKey::Agent(r.mapped.agent_id));
    let row = r.x.row(r.mapped.agent_id).await;
    check(
        row.status == S::Running && row.restart_request.as_ref().is_some_and(|q| q.mode == mode),
        "real accepted current restart request",
    )?;
    witness(r).await
}
pub(super) async fn witness(r: &Rig) -> Result {
    let deps = &r.x.w.deps;
    let providers = ProviderCache::new(deps.config.provider_cache_ttl.get());
    let (desired, observed) = Loader {
        deps,
        providers: &providers,
        toolhost_adopted: true,
    }
    .agent(r.mapped.agent_id)
    .await?
    .ok_or("current desired row absent")?;
    let plan = plan::plan(
        &desired,
        &observed,
        deps.clock.now(),
        &PlanConfig::from_config(&deps.config, 0.5),
    );
    let writes: Vec<_> = plan
        .actions
        .iter()
        .filter(|a| a.is_runtime_write())
        .collect();
    let tail = if matches!(r.entry, Entry::StaticToInPlace) {
        Action::Start
    } else {
        Action::Delete
    };
    check(
        writes == [&Action::Stop, &tail] && plan.next.is_some_and(|n| n.status == status(r.entry)),
        "actual current Loader/planner Stop then correct tail and CAS",
    )?;
    check(
        phase(r).await == Some(SandboxPhase::Ready) && ids(&r.x, M::Stop).is_empty(),
        "current plan is witnessed before any Stop",
    )
}
pub(super) fn old_purpose(entry: Entry) -> WorkerStopPurpose {
    if matches!(entry, Entry::InPlaceToRecreate) {
        WorkerStopPurpose::StopBeforeStart
    } else {
        WorkerStopPurpose::Removal
    }
}
pub(super) fn fresh_purpose(entry: Entry) -> WorkerStopPurpose {
    if matches!(entry, Entry::StaticToInPlace) {
        WorkerStopPurpose::StopBeforeStart
    } else {
        WorkerStopPurpose::Removal
    }
}
pub(super) fn status(entry: Entry) -> S {
    if matches!(entry, Entry::StaticToInPlace) {
        S::Restarting
    } else {
        S::Deleting
    }
}
pub(super) async fn settled(r: &Rig, fresh: OpId) -> Result {
    let done = journal(&r.x, fresh, "missing completed fresh Stop").await?;
    check(
        done.op.state == OpState::Succeeded
            && done
                .settlement
                .is_some_and(|s| s.basis == StopSettlementBasis::RpcReturned),
        "actual successful fresh Stop settled",
    )?;
    let old = journal(&r.x, r.old.op.id, "old debt erased").await?;
    check(
        old.context == r.old.context
            && old.op.attempts == 0
            && old.settlement.is_none_or(|s| s.returned.is_none()),
        "old context retained without old capability replay or invented answer",
    )?;
    Ok(())
}
pub(super) async fn finish_start(r: &Rig, fresh: OpId) -> Result {
    check(
        ids(&r.x, M::Start).is_empty(),
        "fresh Stop precedes any Start",
    )?;
    r.x.runtime.hold_stop_answers(false);
    wait(Instant::now() + FIVE_S, async || {
        r.x.status(r.mapped.agent_id).await == S::Running && !ids(&r.x, M::Start).is_empty()
    })
    .await?;
    settled(r, fresh).await?;
    let mapped = r.x.live(r.mapped.agent_id).await;
    check(
        ids(&r.x, M::Start).len() == 1
            && ids(&r.x, M::Stop) == [fresh]
            && ids(&r.x, M::Delete).is_empty()
            && phase(r).await == Some(SandboxPhase::Ready)
            && r.x.row(r.mapped.agent_id).await.restart_request.is_none()
            && mapped.sandbox_id == r.mapped.sandbox_id
            && mapped.agent_id == r.mapped.agent_id
            && mapped.generation == r.mapped.generation
            && sref(&mapped) == sref(&r.mapped),
        "normal current in-place Start, consumed request and unchanged mapping",
    )
}

#[tokio::test]
async fn rtm_011_rebooted_restriction_stop0_is_history_not_replacement_authority() {
    // contract: RTM-003
    // contract: RTM-008
    // contract: RTM-011
    let lives = Lives::default();
    let tracked = lives.clone();
    let outcome = tokio::task::LocalSet::new()
        .run_until(async move {
            tokio::task::spawn_local(async move { restriction_reboot(&tracked).await }).await
        })
        .await;
    drain(&lives).await.unwrap();
    outcome.unwrap().unwrap();
}
async fn restriction_reboot(lives: &Lives) -> Result {
    let mut r = held_restriction(lives).await?;
    r.x.prepare_restart(r.h.clone()).await;
    let after = journal(&r.x, r.old.op.id, "cancelled restriction row erased").await?;
    check(
        after == r.old,
        "held restriction issue remains exactly unchanged after owned drain",
    )?;
    r.x.runtime.inner.oob_set_global_policy(false);
    r.ledger.hold(false); // The old orchestration was cancelled/drained before release.
    track(&r.x, lives)?;
    r.x.w.deps.control.bootstrap(&r.x.w.deps)?;
    tokio::time::timeout(FIVE_S, r.x.w.deps.control.ready()).await??;
    let snapshot = r.x.w.deps.control.snapshot();
    check(
        snapshot.connected
            && snapshot.governed
            && snapshot.inventory_ready
            && snapshot.global_policy_active == Some(false),
        "real healthy paired poll after reboot",
    )?;
    request(&r.x, &r.mapped, RestartMode::Recreate).await?;
    witness(&r).await?;
    r.x.runtime.hold_stop_answers(true);
    r.h = r.x.spawn();
    let result = recover(&r, Instant::now() + FIVE_S, true).await;
    result.map_err(|e| {
        format!(
            "restriction reboot: {e}; old={:?}; raw={:?}",
            r.old,
            r.x.log.writes()
        )
        .into()
    })
}
async fn held_restriction(lives: &Lives) -> Result<Rig> {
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
    ledger.hold(true);
    x.runtime.inner.oob_set_global_policy(true);
    wait(Instant::now() + FIVE_S, async || {
        global_intent(&ledger, &mapped).is_some()
    })
    .await?;
    let record = global_intent(&ledger, &mapped).ok_or("missing real held global Stop intent")?;
    let old = journal(
        &x,
        requested(record.body()).ok_or("no held Stop ID")?,
        "missing restriction issue",
    )
    .await?;
    let r = Rig {
        entry: Entry::Recreate,
        x,
        h,
        mapped,
        old,
        ledger,
    };
    restriction_initial(&r, &record)
        .await
        .map_err(|e| format!("SETUP {e}; original={:?}", r.old))?;
    Ok(r)
}
fn global_intent(ledger: &LedgerFault, mapped: &SandboxRecord) -> Option<LedgerRecord> {
    ledger.attempts().into_iter().find(|r| matches!(r.body(), EntryBody::RuntimeWriteRequested(i)
        if i.write == RuntimeWrite::Stop && i.cause == "global_policy" && i.target == mapped.name.as_str()
        && i.generation == Some(mapped.generation)))
}
async fn restriction_initial(r: &Rig, record: &LedgerRecord) -> Result {
    let c = r
        .old
        .context
        .as_ref()
        .ok_or("missing real restriction context")?;
    check(
        matches!(
            c.owner,
            StopOwner::Restriction {
                cause: fort_store::types::RestrictionStopCause::GlobalPolicy,
                ..
            }
        ) && c.target.sandbox == sref(&r.mapped)
            && c.target.agent == r.mapped.agent_id
            && c.target.generation == r.mapped.generation
            && c.evidence
                == Some(fort_store::types::StopEvidenceIdentity {
                    bundle_hash: r.mapped.bundle_hash,
                    intent_hash: fort_core::ledger::Hash32::from_bytes(r.mapped.hashes.intent_hash),
                }),
        "genuine exact-target mapped GlobalPolicy restriction context",
    )?;
    // The held restriction Stop moves no status. A watcher or adoption pass may already have
    // planned row 29's own ungoverned Stop, which moves the row only after its own intent is
    // durable; nothing else may.
    let row = r.x.row(r.mapped.agent_id).await;
    let planner_stop = row.status == S::Stopping
        && row.status_reason == "runtime_not_governed"
        && r.x
            .ledger
            .records()
            .iter()
            .any(|e| matches!(e.body(), EntryBody::RuntimeUngovernedStop(_)));
    check(
        r.old.op.state == OpState::Issued
            && r.old.op.attempts == 0
            && r.old.settlement.is_none()
            && !r.x.ledger.records().contains(record)
            && ids(&r.x, M::Stop).is_empty()
            && ids(&r.x, M::Delete).is_empty()
            && phase(r).await == Some(SandboxPhase::Ready)
            && (row.status == S::Running || planner_stop),
        "real held intent before attempt, raw Stop and status transition",
    )
}
