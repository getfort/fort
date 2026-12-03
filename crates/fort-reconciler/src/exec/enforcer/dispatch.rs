//! One exact target/episode's journalled Stop. The actor, other targets and discovery
//! keep running while this future waits on its own mandatory evidence or result.
use std::sync::Arc;
use std::time::Duration;

use fort_core::ledger::StreamRef;
use fort_core::ledger::payload::{
    DriftDetected, DriftKind, EntryBody, RuntimeUngovernedStop, RuntimeWrite,
    StopViolationCorrected, UngovernedCause,
};
use fort_core::runtime::{OpId, RuntimeError, SandboxPhase};
use fort_store::types::{NewRuntimeOp, OpKind, RestrictionStopCause, StopOwner};

use super::Enforcer;
use super::identity::Identity;
use super::registry::{Cause, Owner};
use super::{authority::StopRequest, journal};
use crate::control::stop_call::StopCallCompletion;
use crate::control::{EdgeKind, lock};
use crate::exec::{evidence, ledger_events, ops};
use crate::{QueueKey, ReconcileError};

#[derive(Clone)]
struct Attempt {
    identity: Identity,
    cause: Cause,
    violation: Option<SandboxPhase>,
}

fn snapshot(e: &Enforcer, key: &str, owner: &Owner) -> Option<Attempt> {
    let registry = lock(&e.registry);
    let target = registry.targets.get(key)?;
    if !target.dispatch_ready(owner) {
        return None;
    }
    let cause = target.cause?;
    if e.cause(target.identity.agent) != Some(cause) {
        return None;
    }
    Some(Attempt {
        identity: target.identity.clone(),
        cause,
        violation: target.violation,
    })
}

pub(super) fn start(e: &Arc<Enforcer>, key: String, owner: Owner) {
    let actor = e.clone();
    e.deps.tasks.spawn(async move {
        // Dropping an orchestration future leaves an unsent/open journal row for
        // settlement. Already-issued Stop calls have their own tracked lifetime.
        let result = tokio::select! {
            biased;
            () = actor.control.cancel.cancelled() => return,
            result = attempt(&actor, &key, &owner) => result,
        };
        if result.is_err() {
            let mut registry = lock(&actor.registry);
            if let Some(target) = registry.targets.get_mut(&key)
                && target.dispatching.as_ref() == Some(&owner)
            {
                target.back_off();
                target.release_unsent(&owner);
            }
        }
        actor.control.signal();
    });
}

async fn attempt(e: &Arc<Enforcer>, key: &str, owner: &Owner) -> Result<(), ReconcileError> {
    let Some(a) = snapshot(e, key, owner) else {
        clear_unsent(e, key, owner);
        return Ok(());
    };
    e.queue.cancel(QueueKey::Agent(a.identity.agent));
    // The producer's system detection must be durable for its own cause. A fresh
    // explicit switch Stop, or any other cause, does not wait for an unrelated edge.
    let waits_for = match a.cause {
        Cause::Switch(_) => None,
        Cause::Global => Some(EdgeKind::Global),
        Cause::Ungoverned => Some(EdgeKind::Governance),
    };
    if let Some(kind) = waits_for {
        while e.control.edge_pending(kind) {
            tokio::select! {
                () = e.control.cancel.cancelled() => return Err(RuntimeError::Unavailable { retry_after: Duration::ZERO }.into()),
                () = tokio::time::sleep(Duration::from_millis(25)) => {}
            }
        }
    }
    let op = ops::new_op_id()?;
    detection(e, &a, op).await?;
    let stream = if a.identity.agent_row {
        StreamRef::Agent(a.identity.agent)
    } else {
        StreamRef::System
    };
    let common = if a.identity.agent_row {
        Some(
            a.identity
                .common
                .ok_or(ReconcileError::Runtime(RuntimeError::Protocol {
                    detail: "verified Stop metadata is incomplete".to_owned(),
                }))?,
        )
    } else {
        None
    };
    let job = issue_owned(e, &a, op, owner).await?;
    record_intent(e, &a, op, &job, stream, common).await?;
    let request = StopRequest::restriction(e.clone(), key.to_owned(), owner.clone(), job);
    let invoker = e.control.stop_invoker().ok_or(RuntimeError::Unavailable {
        retry_after: Duration::ZERO,
    })?;
    // The tracked invoker owns the exact capability and result through worker
    // cancellation. Bare Runtime::stop cannot consume this request by knowing op.
    let _ = invoker.start(request).await;
    Ok(())
}

async fn issue_owned(
    e: &Arc<Enforcer>,
    a: &Attempt,
    op: OpId,
    owner: &Owner,
) -> Result<Arc<journal::Job>, ReconcileError> {
    let spec = ops::OpSpec {
        kind: OpKind::StopSandbox,
        agent: a.identity.agent_row.then_some(a.identity.agent),
        project: a.identity.project,
        generation: Some(a.identity.generation),
        target: a.identity.sandbox.name.as_str().to_owned(),
        digest: ops::PayloadDigest::new(
            OpKind::StopSandbox,
            a.identity.sandbox.workspace.as_str(),
            a.identity.sandbox.name.as_str(),
        )
        .finish(),
    };
    let cause = match a.cause {
        Cause::Switch(stop) => RestrictionStopCause::Switch { stop },
        Cause::Global => RestrictionStopCause::GlobalPolicy,
        Cause::Ungoverned => RestrictionStopCause::GovernanceLoss,
    };
    let context = a.identity.context(
        e.control.stop_lifetime()?,
        StopOwner::Restriction {
            episode: owner.key.episode,
            observation: owner.key.observation,
            cause,
        },
    )?;
    let job = journal::reserve(e, op, &context).ok_or(RuntimeError::Unavailable {
        retry_after: Duration::ZERO,
    })?;
    e.deps
        .ops
        .issue_stop(
            NewRuntimeOp {
                id: op,
                kind: spec.kind,
                agent_id: spec.agent,
                project_id: spec.project,
                generation: spec.generation,
                target: spec.target,
                payload_digest: spec.digest,
                now: e.deps.clock.now(),
            },
            context,
        )
        .await?;
    Ok(job)
}

async fn record_intent(
    e: &Arc<Enforcer>,
    a: &Attempt,
    op: OpId,
    job: &journal::Job,
    stream: StreamRef,
    common: Option<ledger_events::Common>,
) -> Result<(), ReconcileError> {
    let body = match (a.cause, common, a.identity.sandbox.id.clone(), a.violation) {
        (Cause::Switch(Some(stop)), Some(common), Some(id), None) => {
            ledger_events::agent_stop_requested(common, op, id, stop)
        }
        _ => ledger_events::write_requested(
            common,
            op,
            RuntimeWrite::Stop,
            a.identity.sandbox.name.as_str(),
            why(a),
        ),
    };
    if let Err(error) = async {
        evidence::durable(&e.deps, stream, body).await?;
        ops::attempt(&e.deps, op).await
    }
    .await
    {
        job.complete(&StopCallCompletion::NotIssued(
            fort_store::types::StopNotIssued::ObsoletePurpose,
        ))
        .await;
        return Err(error);
    }
    Ok(())
}

fn clear_unsent(e: &Enforcer, key: &str, owner: &Owner) {
    let mut registry = lock(&e.registry);
    if let Some(t) = registry.targets.get_mut(key) {
        t.release_unsent(owner);
    }
}

fn why(a: &Attempt) -> &'static str {
    match a.cause {
        Cause::Switch(_) if a.violation.is_some() => "stop_violation",
        Cause::Switch(_) => "stop_switch",
        Cause::Global => "global_policy",
        Cause::Ungoverned => "runtime_not_governed",
    }
}

async fn detection(e: &Enforcer, a: &Attempt, op: OpId) -> Result<(), ReconcileError> {
    let (Some(common), Some(id), true) = (
        a.identity.common,
        a.identity.sandbox.id.clone(),
        a.identity.agent_row,
    ) else {
        return Ok(());
    };
    let stream = StreamRef::Agent(a.identity.agent);
    if let Some((body, kind)) = detection_drift(a, common, &id) {
        evidence::durable(&e.deps, stream, body).await?;
        // Once per detection, after its record is durable (never in the builder, which runs
        // on every attempt): `fort_runtime_drift_total` also counts the enforcer's detections.
        e.deps.status.count_drift(kind.as_str());
    }
    let body = match a.cause {
        Cause::Ungoverned => Some(EntryBody::RuntimeUngovernedStop(RuntimeUngovernedStop {
            generation: common.generation,
            bundle_hash: common.bundle_hash,
            intent_hash: common.intent_hash,
            op_id: op,
            sandbox_id: id.clone(),
            cause: UngovernedCause::RuntimeNotGoverned,
        })),
        Cause::Switch(_) if a.violation.is_some() => {
            Some(EntryBody::StopViolationCorrected(StopViolationCorrected {
                generation: common.generation,
                bundle_hash: common.bundle_hash,
                intent_hash: common.intent_hash,
                op_id: op,
                sandbox_id: id,
                observed_phase: a
                    .violation
                    .map_or("unknown", ledger_events::phase_text)
                    .to_owned(),
            }))
        }
        _ => None,
    };
    if let Some(body) = body {
        evidence::durable(&e.deps, stream, body).await?;
    }
    Ok(())
}

fn detection_drift(
    a: &Attempt,
    common: ledger_events::Common,
    id: &fort_core::SandboxId,
) -> Option<(EntryBody, DriftKind)> {
    if !matches!(a.cause, Cause::Global) && a.violation.is_none() {
        return None;
    }
    let (drift, expected, observed) = if let Some(phase) = a.violation {
        (
            DriftKind::StopViolation,
            "stopped",
            ledger_events::phase_text(phase),
        )
    } else {
        (
            DriftKind::GlobalPolicyActive,
            "no global policy",
            "global policy active",
        )
    };
    let body = EntryBody::DriftDetected(DriftDetected {
        generation: common.generation,
        bundle_hash: common.bundle_hash,
        intent_hash: common.intent_hash,
        sandbox_id: id.clone(),
        drift,
        expected: expected.to_owned(),
        observed: observed.to_owned(),
    });
    Some((body, drift))
}
