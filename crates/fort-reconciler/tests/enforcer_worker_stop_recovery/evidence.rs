//! Typed current-purpose and original-journal proofs for the real worker interruption cases.
use super::*;
use fort_reconciler::{
    model::{Governance, Loader, ProviderCache, Readiness},
    plan::{self, Action, PlanConfig},
};
use fort_store::types::{StopEvidenceIdentity, StopOwner};
pub(super) fn first_stop(ledger: &LedgerFault) -> Option<OpId> {
    ledger.attempts().into_iter().find_map(|r| match r.body() {
        EntryBody::AgentCrashLoop(i) => Some(i.op_id),
        EntryBody::RuntimeWriteRequested(i)
            if i.cause == "bind_failed" && i.write == RuntimeWrite::Stop =>
        {
            Some(i.op_id)
        }
        _ => None,
    })
}
pub(super) async fn initial(r: &Rig) -> Result {
    let row = r.x.row(r.mapped.agent_id).await;
    let (status, reason) = if is_bind(r.cut) {
        (S::Crashed, "bind_failed")
    } else {
        (S::Running, "")
    };
    check(
        row.status == status
            && row.status_reason == reason
            && row.generation == Some(r.mapped.generation),
        "SETUP: actual pre-call row boundary",
    )?;
    check(
        r.old.op.kind == OpKind::StopSandbox
            && r.old.op.state == OpState::Issued
            && r.old.op.attempts == u32::from(matches!(r.cut, Cut::BindClaim))
            && r.old.settlement.is_none()
            && r.old.legacy_observation.is_none(),
        "SETUP: genuine typed unsettled original Stop with exact boundary attempts",
    )?;
    let c = r.old.context.as_ref().ok_or("SETUP: context absent")?;
    check(
        c.target.sandbox == sref(&r.mapped)
            && c.target.agent == r.mapped.agent_id
            && c.target.generation == r.mapped.generation
            && matches!(c.owner, StopOwner::Worker { purpose: p, predecessor: None } if p == purpose(r)),
        "SETUP: original exact typed worker purpose/target",
    )?;
    check(
        c.evidence
            == Some(StopEvidenceIdentity {
                bundle_hash: r.mapped.bundle_hash,
                intent_hash: fort_core::ledger::Hash32::from_bytes(r.mapped.hashes.intent_hash),
            }),
        "SETUP: original mapped evidence",
    )?;
    unchanged(r).await?;
    check(
        durable(r, r.old.op.id) == !matches!(r.cut, Cut::CrashIntent),
        "SETUP: actual failed or durable first mandatory intent",
    )?;
    initial_cut(r).await
}
async fn initial_cut(r: &Rig) -> Result {
    match r.cut {
        Cut::BindClaim => {
            check(
                r.x.faults().reads.waiting(Read::AgentId(r.mapped.agent_id)) > 0
                    && r.h.beat().oldest_idle().is_some(),
                "SETUP: real final-purpose read held after durable attempt, before raw Stop",
            )?;
            initial_delete(r).await
        }
        Cut::CrashIntent => current_crash_plan(r, true).await,
        Cut::CrashTransition => {
            check(
                r.x.faults().pending(Step::Transition) < u32::MAX,
                "SETUP: actual non-Conflict transition I/O fault consumed",
            )?;
            current_crash_plan(r, true).await
        }
        Cut::BindAttempt | Cut::CreatingBind | Cut::BindUnknown => {
            if matches!(r.cut, Cut::CreatingBind) {
                check(
                    r.old
                        .context
                        .as_ref()
                        .is_some_and(|c| c.target.origin == fort_store::types::StopOrigin::Mapped),
                    "real post-link Creating lifecycle promotes context provenance to Mapped",
                )?;
            }
            check(
                r.x.faults().pending(Step::Attempt) < u32::MAX,
                "SETUP: actual attempt I/O fault consumed before raw Stop",
            )?;
            initial_delete(r).await
        }
    }
}
async fn initial_delete(r: &Rig) -> Result {
    let record = r
        .ledger
        .attempts()
        .into_iter()
        .find_map(|rec| match rec.body() {
            EntryBody::RuntimeWriteRequested(i)
                if i.cause == "bind_failed" && i.write == RuntimeWrite::Delete =>
            {
                Some((rec.clone(), i.clone()))
            }
            _ => None,
        })
        .ok_or("SETUP: no real cleanup Delete intent")?;
    let row =
        r.x.w
            .deps
            .ops
            .get(record.1.op_id)
            .await?
            .ok_or("missing Delete row")?;
    check(
        row.id != r.old.op.id
            && row.kind == OpKind::DeleteSandbox
            && row.state == OpState::Issued
            && row.attempts == 0
            && row.agent_id == Some(r.mapped.agent_id)
            && row.generation == Some(r.mapped.generation)
            && row.target == r.mapped.name.as_str()
            && r.x.ledger.records().contains(&record.0),
        "SETUP: separate exact Delete0 and its genuinely durable typed intent",
    )
}
pub(super) async fn unchanged(r: &Rig) -> Result {
    let open = r.x.w.deps.ops.open_ops().await?;
    let stop_ids: Vec<_> = open
        .iter()
        .filter(|op| op.kind == OpKind::StopSandbox && op.agent_id == Some(r.mapped.agent_id))
        .map(|op| op.id)
        .collect();
    check(
        stop_ids == [r.old.op.id],
        "no new persisted open Stop under cleared/failed cause",
    )?;
    check(
        r.x.live(r.mapped.agent_id).await == r.mapped
            && phase(r).await? == SandboxPhase::Ready
            && journal(&r.x, r.old.op.id).await? == r.old
            && ids(&r.x, M::Stop).is_empty()
            && ids(&r.x, M::Delete).is_empty()
            && r.x.runtime.waiting(M::Delete) == 0,
        "old journal is immutable, same Ready mapping, no original raw Stop/Delete",
    )
}
pub(super) async fn current_crash_plan(r: &Rig, active: bool) -> Result {
    let deps = &r.x.w.deps;
    let providers = ProviderCache::new(deps.config.provider_cache_ttl.get());
    let (d, o) = Loader {
        deps,
        providers: &providers,
        toolhost_adopted: true,
    }
    .agent(r.mapped.agent_id)
    .await?
    .ok_or("missing current agent")?;
    check(
        d.present
            && d.record.status == S::Running
            && d.stop.is_none()
            && o.readiness == Readiness::Known
            && o.governance == Governance::Governed
            && o.name_reused.is_none(),
        "SETUP: genuine current healthy Running inputs",
    )?;
    let p = plan::plan(
        &d,
        &o,
        deps.clock.now(),
        &PlanConfig::from_config(&deps.config, 0.5),
    );
    let crash = matches!(
        p.actions.as_slice(),
        [
            Action::Ledger {
                kind: "agent_crash_loop",
                ..
            },
            Action::Stop
        ]
    ) && p
        .next
        .as_ref()
        .is_some_and(|n| n.status == S::Crashed && n.reason == "crash_loop");
    check(
        crash == active && (active || !p.actions.contains(&Action::Stop)),
        "actual current crash-loop plan or genuinely cleared cause",
    )
}
fn purpose(r: &Rig) -> WorkerStopPurpose {
    if is_bind(r.cut) {
        WorkerStopPurpose::BindCleanup
    } else {
        WorkerStopPurpose::PlannerStop
    }
}
pub(super) fn durable(r: &Rig, id: OpId) -> bool {
    r.x.ledger.records().iter().any(|rec| match rec.body() {
        EntryBody::AgentCrashLoop(i) if !is_bind(r.cut) => {
            i.op_id == id
                && i.sandbox_id == r.mapped.sandbox_id
                && i.generation == r.mapped.generation
        }
        EntryBody::RuntimeWriteRequested(i) if is_bind(r.cut) => {
            i.op_id == id
                && i.cause == "bind_failed"
                && i.write == RuntimeWrite::Stop
                && i.target == r.mapped.name.as_str()
                && i.generation == Some(r.mapped.generation)
        }
        _ => false,
    })
}
pub(super) async fn fresh(r: &Rig, row: &StopJournal, daemon: bool) -> Result {
    let old = r.old.context.as_ref().ok_or("old context absent")?;
    let new = row.context.as_ref().ok_or("fresh context absent")?;
    check(
        row.op.id != r.old.op.id
            && row.op.state == OpState::Issued
            && row.op.attempts == 1
            && new.target == old.target
            && new.evidence == old.evidence
            && (new.lifetime != old.lifetime) == daemon,
        "fresh exact current worker authority/evidence and real lifetime",
    )?;
    check(
        matches!(new.owner, StopOwner::Worker { purpose: p, .. } if p == purpose(r)),
        "fresh authority has the actual current worker purpose",
    )?;
    let current = r.x.row(r.mapped.agent_id).await;
    let reason = if is_bind(r.cut) {
        "bind_failed"
    } else {
        "crash_loop"
    };
    check(
        current.status == S::Crashed
            && current.status_reason == reason
            && current.generation == Some(r.mapped.generation)
            && r.x.live(r.mapped.agent_id).await == r.mapped,
        "actual current-purpose status CAS and unchanged physical mapping",
    )
}
pub(super) async fn unknown_plan(r: &Rig) -> Result {
    let deps = &r.x.w.deps;
    let providers = ProviderCache::new(deps.config.provider_cache_ttl.get());
    let (d, o) = Loader {
        deps,
        providers: &providers,
        toolhost_adopted: true,
    }
    .agent(r.mapped.agent_id)
    .await?
    .ok_or("missing unknown cleanup agent")?;
    check(
        d.present
            && d.record.status == S::Crashed
            && d.record.status_reason == "bind_failed"
            && o.sandbox.as_ref() == Some(&r.mapped)
            && o.runtime.is_none()
            && o.readiness == Readiness::Unknown,
        "actual completed GetAgent failure gives unknown current target, not absence",
    )
}
pub(super) async fn unknown_refused(r: &Rig, offset: usize) -> Result {
    let open = r.x.w.deps.ops.open_ops().await?;
    let stop_ids: Vec<_> = open
        .iter()
        .filter(|o| o.kind == OpKind::StopSandbox && o.agent_id == Some(r.mapped.agent_id))
        .map(|o| o.id)
        .collect();
    check(
        stop_ids == [r.old.op.id]
            && !open
                .iter()
                .any(|o| o.agent_id == Some(r.mapped.agent_id) && o.kind == OpKind::StartSandbox)
            && r.ledger.attempts().len() == offset
            && journal(&r.x, r.old.op.id).await? == r.old
            && ids(&r.x, M::Stop).is_empty()
            && ids(&r.x, M::Start).is_empty()
            && r.x.runtime.entered(M::Delete).is_empty()
            && ids(&r.x, M::Delete).is_empty(),
        "completed unknown-target pass persists no fresh Stop/Start and never enters Delete",
    )?;
    let actual =
        r.x.runtime
            .inner
            .sandboxes()
            .into_iter()
            .find(|o| o.sandbox == sref(&r.mapped))
            .ok_or("original runtime sandbox absent")?;
    check(
        actual.phase == SandboxPhase::Ready
            && r.x.row(r.mapped.agent_id).await.status == S::Crashed,
        "unknown is not a fabricated down observation; original workload remains Ready and held",
    )
}
pub(super) async fn creating_origin(x: &ExecWorld) -> Result<(Handle, SandboxRecord)> {
    let agent = x.agent().await;
    at_limit(x, agent.id).await;
    x.gate.fail_binds(GateError::Internal, u32::MAX);
    x.runtime.inner.set_ready_after(1);
    x.runtime.block(M::CreateAgent, None);
    let h = x.spawn();
    h.enqueue(QueueKey::Agent(agent.id));
    let create = held_create(x, agent.id).await?;
    x.faults().fail_at(Step::Attempt, u32::MAX);
    x.runtime.release(M::CreateAgent, None);
    wait(
        "actual initial Link and failed post-link bind completed",
        async || {
            x.w.deps
                .sandboxes
                .live_for_agent(agent.id)
                .await
                .is_ok_and(|s| s.is_some())
                && h.beat().oldest_idle().is_none()
        },
    )
    .await?;
    let mapped = x.live(agent.id).await;
    let row = x.row(agent.id).await;
    let raw_create = ids(x, M::CreateAgent);
    check(
        mapped.last_op_id == create.id
            && raw_create == [create.id]
            && row.status == S::Crashed
            && row.status_reason == "bind_failed",
        &format!(
            "post-bind boundary: status={:?}/{} create={} linked={} raw={raw_create:?}",
            row.status, row.status_reason, create.id, mapped.last_op_id
        ),
    )?;
    x.runtime.inner.tick();
    h.enqueue(QueueKey::Agent(agent.id));
    Ok((h, mapped))
}
async fn held_create(
    x: &ExecWorld,
    agent: fort_core::AgentId,
) -> Result<fort_store::types::RuntimeOp> {
    wait("real initial Create entered before effect", async || {
        x.runtime.waiting(M::CreateAgent) == 1
    })
    .await?;
    let create =
        x.w.deps
            .ops
            .open_ops()
            .await?
            .into_iter()
            .find(|op| op.kind == OpKind::CreateSandbox && op.agent_id == Some(agent))
            .ok_or("actual original Create row absent")?;
    let row = x.row(agent).await;
    check(
        create.state == OpState::Issued
            && create.attempts == 1
            && row.status == S::Creating
            && row.generation == create.generation
            && create.generation.is_some()
            && ids(x, M::CreateAgent).is_empty()
            && x.runtime.inner.sandboxes().is_empty(),
        "genuine initial Creating row and durable Create attempt before backend effect",
    )?;
    Ok(create)
}
