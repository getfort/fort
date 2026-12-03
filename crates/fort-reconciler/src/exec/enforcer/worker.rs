//! A real worker's current purpose, not a stored op ID, authorizes its Stop offer.
use std::ops::ControlFlow;
use std::sync::{
    Arc,
    atomic::{AtomicU8, Ordering},
};
use std::time::Duration;

use fort_core::approval::StopScope;
use fort_core::runtime::{OpId, RuntimeError, SandboxPhase};
use fort_store::types::{
    AgentRecord, AgentStatus as S, Desired, NewRuntimeOp, OpKind, SandboxRecord, StopOwner,
    WorkerStopPurpose as Purpose,
};

use super::{Enforcer, journal};
use crate::ReconcileError;
use crate::control::{lock, stop_call::StopCallCompletion};
use crate::exec::{Run, ops};
use crate::queue::StopPass;

#[path = "cleanup.rs"]
mod cleanup;
#[path = "history.rs"]
mod history;
#[path = "replacement.rs"]
mod replacement;
#[path = "restart.rs"]
mod restart;
#[path = "target.rs"]
mod target;
pub(crate) use cleanup::resume_cleanup;
pub(crate) use replacement::{replacement_pending, resume_replacement};
pub(crate) use restart::{resume_interrupted, unsent_replayable};
use target::{recovery_target, removal_stop_owed};

pub(crate) struct WorkerStopOffer {
    pub(super) op: OpId,
    pub(super) context: fort_store::types::StopContextV1,
    expected: AgentRecord,
    confirm_scope: Option<StopScope>,
    mapped: SandboxRecord,
    pub(super) pass: Arc<StopPass>,
    pub(super) state: Arc<AtomicU8>,
    pub(super) serial: u64,
    pub(super) job: Arc<journal::Job>,
}
pub(crate) struct WaitGuard(Arc<AtomicU8>);
impl Drop for WaitGuard {
    fn drop(&mut self) {
        let _ = self
            .0
            .compare_exchange(0, 1, Ordering::AcqRel, Ordering::Acquire);
    }
}
impl WaitGuard {
    /// Revokes the offer behind `state` if it is dropped before the call took it.
    pub(super) fn of(state: &Arc<AtomicU8>) -> Self {
        Self(state.clone())
    }
}
impl WorkerStopOffer {
    pub(super) async fn refresh(&self, e: &Enforcer) -> bool {
        if self.pass.cancelled() || self.state.load(Ordering::Acquire) != 0 {
            return false;
        }
        if self.is(Purpose::StopBeforeStart) && !self.start_still_open(e).await {
            return false;
        }
        if self.confirm_scope.is_some() {
            let observed = tokio::time::timeout(
                super::READ_BUDGET,
                crate::beat::within(e.deps.runtime.get_agent(&self.context.target.sandbox)),
            )
            .await;
            let Ok(Ok(Some(observed))) = observed else {
                return false;
            };
            let Ok(identity) = super::identity::Identity::recover(&self.context, None) else {
                return false;
            };
            if !identity.proves(&observed) || observed.phase != SandboxPhase::Stopped {
                return false;
            }
        }
        if self.is(Purpose::RuntimeUpgrade) && !self.runtime_obsolete(e).await {
            return false;
        }
        let Ok(Some(mapped)) = e
            .deps
            .sandboxes
            .by_sandbox_id(&self.mapped.sandbox_id)
            .await
        else {
            return false;
        };
        // All mapping/observation/journal awaits precede the mutable purpose read.
        let Ok(Some(row)) = e.deps.agents.get(self.expected.agent.id).await else {
            return false;
        };
        row == self.expected && mapped == self.mapped && self.wanted(&row, e)
    }
    fn is(&self, purpose: Purpose) -> bool {
        matches!(self.context.owner, StopOwner::Worker { purpose: p, .. } if p == purpose)
    }
    /// `StopBeforeStart`'s own check: its Start op is still open for this exact mapping.
    async fn start_still_open(&self, e: &Enforcer) -> bool {
        let Ok(open) = e.deps.ops.open_ops().await else {
            return false;
        };
        let digest = ops::PayloadDigest::new(
            OpKind::StartSandbox,
            self.mapped.workspace.as_str(),
            self.mapped.name.as_str(),
        )
        .finish();
        open.iter().any(|op| {
            op.kind == OpKind::StartSandbox
                && op.agent_id == Some(self.mapped.agent_id)
                && op.generation == Some(self.mapped.generation)
                && op.target == self.mapped.name.as_str()
                && op.payload_digest == digest
        })
    }
    /// `RuntimeUpgrade`'s own check, read fresh: the target is still the same sandbox and its
    /// `fort.io/openshell` label is missing or not the pinned version. Never the agent's status,
    /// so this purpose can only stop a sandbox of another OpenShell; a failed or late read, or an
    /// unproven target, refuses.
    async fn runtime_obsolete(&self, e: &Enforcer) -> bool {
        let observed = tokio::time::timeout(
            super::READ_BUDGET,
            crate::beat::within(e.deps.runtime.get_agent(&self.context.target.sandbox)),
        )
        .await;
        let Ok(Ok(Some(observed))) = observed else {
            return false;
        };
        let Ok(identity) = super::identity::Identity::recover(&self.context, None) else {
            return false;
        };
        obsolete(
            identity.proves(&observed),
            &observed,
            &e.deps.expected_runtime_version,
        )
    }
    pub(super) fn restriction_ok(&self, e: &Enforcer) -> bool {
        self.confirm_scope.map_or_else(
            || e.cause(self.expected.agent.id).is_none(),
            |scope| e.deps.stops.is_stopped(self.expected.agent.id) == Some(scope),
        )
    }
    fn wanted(&self, row: &AgentRecord, e: &Enforcer) -> bool {
        let StopOwner::Worker { purpose, .. } = self.context.owner else {
            return false;
        };
        match purpose {
            Purpose::StopBeforeStart => row.status == S::Restarting,
            Purpose::Removal => row.desired == Desired::Absent || row.status == S::Deleting,
            Purpose::BindCleanup => row.status == S::Crashed && row.status_reason == "bind_failed",
            Purpose::ConfirmStopped => self.confirm_scope.is_some() && self.restriction_ok(e),
            // The hold's own row and mapping, no phase read: an unknown phase never releases it.
            Purpose::DriftHold => crate::drift::holds(row, &self.mapped),
            Purpose::PlannerStop => {
                matches!(row.status, S::Stopping | S::Stopped)
                    || (row.status == S::Crashed && row.status_reason == "crash_loop")
            }
            // Proven by `refresh`'s fresh read of the sandbox's own version label, whatever the
            // agent's status (`runtime_obsolete`).
            Purpose::RuntimeUpgrade => true,
        }
    }
    pub(crate) fn wait_guard(&self) -> WaitGuard {
        WaitGuard(self.state.clone())
    }
    /// The waiting worker dropped its guard before the call was transferred.
    pub(super) fn revoked(&self) -> bool {
        self.state.load(Ordering::Acquire) == 1
    }
}

pub(crate) fn purpose(run: &Run<'_>) -> Purpose {
    let status = run.f.plan.next.as_ref().map_or(run.status, |n| n.status);
    if status == S::Restarting
        || run
            .f
            .plan
            .actions
            .windows(2)
            .any(|p| p == [crate::plan::Action::Stop, crate::plan::Action::Start])
    {
        Purpose::StopBeforeStart
    } else if !run.f.d.present || status == S::Deleting {
        Purpose::Removal
    } else if run.status == S::Crashed && run.f.d.record.status_reason == "bind_failed" {
        Purpose::BindCleanup
    } else if status == S::Failed
        && run
            .f
            .plan
            .next
            .as_ref()
            .map_or(run.f.d.record.status_reason.as_str(), |n| n.reason)
            == crate::drift::DRIFT_STOPPED
    {
        Purpose::DriftHold
    } else if run.f.o.runtime_stale {
        // A sandbox of another OpenShell, stopped with the agent's status unchanged (M26a).
        Purpose::RuntimeUpgrade
    } else {
        Purpose::PlannerStop
    }
}

pub(crate) async fn issue(
    run: &Run<'_>,
    sbx: &SandboxRecord,
    purpose: Purpose,
    predecessor: Option<OpId>,
) -> Result<OpId, ReconcileError> {
    let e = run.deps().control.enforcer().ok_or_else(held)?;
    let id = ops::new_op_id()?;
    let identity = {
        let registry = lock(&e.registry);
        let target = registry
            .targets
            .get(&format!("{}/{}", sbx.workspace.as_str(), sbx.name.as_str()))
            .ok_or_else(held)?;
        if target.identity.agent != sbx.agent_id
            || target.identity.generation != sbx.generation
            || target.identity.sandbox != Run::sandbox_ref(sbx)
        {
            return Err(held().into());
        }
        target.identity.clone()
    };
    let context = identity.context(
        e.control.stop_lifetime()?,
        StopOwner::Worker {
            purpose,
            predecessor,
        },
    )?;
    let job = journal::reserve(&e, id, &context).ok_or_else(held)?;
    let spec = ops::OpSpec::sandbox(OpKind::StopSandbox, sbx, run.f.d.record.agent.project_id);
    run.deps()
        .ops
        .issue_stop(
            NewRuntimeOp {
                id,
                kind: spec.kind,
                agent_id: spec.agent,
                project_id: spec.project,
                generation: spec.generation,
                target: spec.target,
                payload_digest: spec.digest,
                now: run.deps().clock.now(),
            },
            context,
        )
        .await?;
    lock(&run.pending_stops).insert(id, job);
    Ok(id)
}

impl Run<'_> {
    pub(crate) async fn stop_offer(
        &self,
        sbx: &SandboxRecord,
        op: OpId,
    ) -> Result<WorkerStopOffer, ReconcileError> {
        let e = self.deps().control.enforcer().ok_or_else(held)?;
        let row = self.deps().ops.stop_journal(op).await?.ok_or_else(held)?;
        let context = row.context.ok_or_else(held)?;
        if !matches!(context.owner, StopOwner::Worker { .. })
            || context.target.sandbox != Self::sandbox_ref(sbx)
        {
            return Err(held().into());
        }
        let pass = self.x.stop_pass.clone().ok_or_else(held)?;
        let serial = pass.next_offer().ok_or_else(held)?;
        let expected = self
            .after_transition
            .as_ref()
            .unwrap_or(&self.f.d.record)
            .clone();
        let job = lock(&self.pending_stops)
            .remove(&op)
            .or_else(|| journal::reserve(&e, op, &context))
            .ok_or_else(held)?;
        let confirm_scope = matches!(
            context.owner,
            StopOwner::Worker {
                purpose: Purpose::ConfirmStopped,
                ..
            }
        )
        .then(|| self.deps().stops.is_stopped(self.agent()))
        .flatten();
        let offer = WorkerStopOffer {
            op,
            context,
            expected,
            confirm_scope,
            mapped: sbx.clone(),
            pass,
            state: Arc::new(AtomicU8::new(0)),
            serial,
            job,
        };
        Ok(offer)
    }
}

impl Enforcer {
    pub(crate) fn worker_debt(&self, agent: fort_core::AgentId) -> bool {
        lock(&self.debt)
            .values()
            .any(|c| c.target.agent_row && c.target.agent == agent)
    }

    pub(crate) async fn submit_worker_stop(
        self: &Arc<Self>,
        offer: WorkerStopOffer,
    ) -> Result<StopCallCompletion, ReconcileError> {
        let agent = offer.context.target.agent;
        let guard = offer.wait_guard();
        let request = super::authority::StopRequest::worker(self.clone(), offer);
        let call = self.control.stop_invoker().ok_or_else(held)?.start(request);
        let result = call.await.map_err(|_| held())?;
        drop(guard);
        self.follow_up(agent);
        Ok(result)
    }
}

fn held() -> RuntimeError {
    RuntimeError::Unavailable {
        retry_after: Duration::ZERO,
    }
}

/// A pending in-place restart derives new authority from THIS real pass, never
/// from the old Stop row. Its original/other debts remain until observation.
pub(crate) async fn resume_start(
    run: &Run<'_>,
    sbx: &SandboxRecord,
) -> Result<Option<crate::exec::Step>, ReconcileError> {
    if run.status != S::Restarting
        || !crate::exec::settle::start_wanted(run.f.d, sbx)
        || run.f.o.name_reused.is_some()
    {
        return Ok(None);
    }
    let e = run.deps().control.enforcer().ok_or_else(held)?;
    if e.cause(run.agent()).is_some() {
        return Ok(None);
    }
    let key = format!("{}/{}", sbx.workspace.as_str(), sbx.name.as_str());
    {
        let registry = lock(&e.registry);
        let Some(t) = registry.targets.get(&key) else {
            return Ok(None);
        };
        if t.identity.sandbox != Run::sandbox_ref(sbx)
            || t.replaced
            || run
                .f
                .o
                .runtime
                .as_ref()
                .is_some_and(|o| !t.identity.proves(o) || o.phase == SandboxPhase::Stopped)
            || tokio::time::Instant::now() < t.next_stop
            || t.receipt
                .as_ref()
                .is_some_and(|r| r.owner.key == t.verification_key() && e.stops.live(r.op))
        {
            return Ok(None);
        }
    }
    let predecessor = run
        .deps()
        .ops
        .open_ops()
        .await?
        .into_iter()
        .find(|op| {
            op.kind == OpKind::StopSandbox
                && op.agent_id == Some(sbx.agent_id)
                && op.generation == Some(sbx.generation)
                && op.target == sbx.name.as_str()
        })
        .map(|op| op.id);
    let op = issue(run, sbx, Purpose::StopBeforeStart, predecessor).await?;
    run.write_requested(
        op,
        fort_core::ledger::payload::RuntimeWrite::Stop,
        sbx.name.as_str(),
        "stop_recovery",
    )
    .await?;
    Ok(Some(
        crate::exec::settle_observe::send_stop(run, sbx, op, false).await?,
    ))
}

/// Whether current restrictive recovery must leave the worker lease available.
pub(crate) enum RecoveryStop {
    NotNeeded,
    Waiting,
    Issued(crate::exec::Step),
}

/// Current crash-loop/removal intent survives a prior Stop's failure or restart.
/// Historical debt is provenance only; this real pass supplies entirely new authority.
pub(crate) async fn resume_recovery_stop(
    run: &Run<'_>,
    sbx: &SandboxRecord,
) -> Result<RecoveryStop, ReconcileError> {
    let Some(purpose) = recovery_purpose(run) else {
        return Ok(RecoveryStop::NotNeeded);
    };
    if run.f.d.record.generation != Some(sbx.generation)
        || sbx.ended_at.is_some()
        || run.f.o.name_reused.is_some()
    {
        return Ok(RecoveryStop::NotNeeded);
    }
    let e = run.deps().control.enforcer().ok_or_else(held)?;
    if e.cause(run.agent()).is_some() {
        return Ok(RecoveryStop::NotNeeded);
    }
    let removal = matches!(purpose, Purpose::Removal);
    let owed = removal && removal_stop_owed(run, &e, sbx).await?;
    if removal && (run.status == S::Running || run.f.d.present) && !owed {
        // A pristine first removal is row 24: `agent_removal_requested` → Stop → Delete.
        // A present `deleting` agent retries only an owed Stop (row 18a never had one).
        return Ok(RecoveryStop::NotNeeded);
    }
    let predecessor = match recovery_target(run, &e, sbx, removal, removal && owed) {
        ControlFlow::Continue(predecessor) => predecessor,
        ControlFlow::Break(stop) => return Ok(stop),
    };
    let op = issue(run, sbx, purpose, predecessor).await?;
    run.write_requested(
        op,
        fort_core::ledger::payload::RuntimeWrite::Stop,
        sbx.name.as_str(),
        "stop_retry",
    )
    .await?;
    Ok(RecoveryStop::Issued(
        crate::exec::settle_observe::send_stop(run, sbx, op, false).await?,
    ))
}

/// `RuntimeUpgrade`'s decision on a fresh read: the read proved the target (`proven`), and that
/// sandbox's own version label is missing or not `expected`. Status plays no part.
pub(super) fn obsolete(
    proven: bool,
    observed: &fort_core::runtime::SandboxObservation,
    expected: &str,
) -> bool {
    proven && !crate::model::runtime_current(observed, expected)
}

/// A removal Stop may be owed: any `deleting` agent (removed, recreated or replaced), or a
/// removed one still `running` after its first Stop failed before `ensure_next`. The one
/// rule for settlement's early recovery, its budget fallback and the recovery purpose.
pub(crate) fn removal_recovery(present: bool, status: S) -> bool {
    status == S::Deleting || (!present && status == S::Running)
}

fn recovery_purpose(run: &Run<'_>) -> Option<Purpose> {
    let purpose = if removal_recovery(run.f.d.present, run.status) {
        Purpose::Removal
    } else if run.f.d.present
        && run.status == S::Crashed
        && run.f.d.record.status_reason == "crash_loop"
    {
        Purpose::PlannerStop
    } else if run.f.d.present
        && run.status == S::Failed
        && run.f.d.record.status_reason == crate::drift::DRIFT_STOPPED
    {
        Purpose::DriftHold
    } else if run.f.d.present && run.f.o.runtime_stale {
        Purpose::RuntimeUpgrade
    } else {
        return None;
    };
    Some(purpose)
}

#[cfg(test)]
#[path = "worker_test_offer.rs"]
mod test_offer;
