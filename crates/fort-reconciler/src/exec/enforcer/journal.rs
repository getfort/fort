//! One live result owner per durable Stop; a row/operation ID never grants a call.
use super::stopped::{self, Entry};
use super::{Enforcer, identity::Identity};
use crate::control::{lock, stop_call::StopCallCompletion};
use crate::exec::classify;
use fort_core::runtime::{OpId, RuntimeError, SandboxRef};
use fort_store::types::{
    OpOutcome, RestrictionStopCause, StopContextV1, StopOwner, StopSettlementBasis as Basis,
    StopSettlementV1 as Settlement,
};
use std::sync::{Arc, Weak};
use std::time::Duration;

const PERSIST_RETRY: Duration = Duration::from_millis(100);
const PERSIST_RETRY_MAX: Duration = Duration::from_secs(2);
/// The wait after a failed drift-hold correction: 1 s, doubling, at most ten minutes, so a
/// ledger that stays unreadable is asked a bounded number of times.
const HOLD_RETRY: Duration = Duration::from_secs(1);
const HOLD_RETRY_MAX: Duration = Duration::from_mins(10);

pub(crate) struct Job {
    actor: Weak<Enforcer>,
    pub(super) op: OpId,
    pub(super) context: StopContextV1,
    wake_on_release: bool,
}
impl Drop for Job {
    fn drop(&mut self) {
        if let Some(e) = self.actor.upgrade() {
            lock(&e.jobs).remove(&self.op);
            if self.wake_on_release {
                e.control.signal();
            }
        }
    }
}
pub(super) fn reserve(e: &Arc<Enforcer>, op: OpId, context: &StopContextV1) -> Option<Arc<Job>> {
    reserve_with_wake(e, op, context, true)
}

fn reserve_with_wake(
    e: &Arc<Enforcer>,
    op: OpId,
    context: &StopContextV1,
    wake_on_release: bool,
) -> Option<Arc<Job>> {
    if !lock(&e.jobs).insert(op) {
        return None;
    }
    lock(&e.debt).insert(op, context.clone());
    Some(Arc::new(Job {
        actor: Arc::downgrade(e),
        op,
        context: context.clone(),
        wake_on_release,
    }))
}

/// Exact physical scope: a different ID/probe does not make a name-only call disjoint.
pub(crate) fn held(e: &Enforcer, sandbox: &SandboxRef) -> bool {
    super::legacy::held(e, sandbox)
        || lock(&e.debt).values().any(|c| {
            c.target.sandbox.workspace == sandbox.workspace && c.target.sandbox.name == sandbox.name
        })
}

impl Job {
    pub(crate) async fn complete(&self, completion: &StopCallCompletion) {
        let Some(e) = self.actor.upgrade() else {
            return;
        };
        let (outcome, basis, returned) = match completion {
            StopCallCompletion::NotIssued(reason) => (
                OpOutcome::Abandoned,
                Basis::NotIssued { reason: *reason },
                None,
            ),
            StopCallCompletion::Interrupted => (
                OpOutcome::Failed("answer_lost".into()),
                Basis::CallInterrupted,
                None,
            ),
            StopCallCompletion::Returned(result) => {
                let outcome = result.as_ref().map_or_else(
                    |error| OpOutcome::Failed(code(error).into()),
                    |()| OpOutcome::Succeeded,
                );
                if let Err(error @ RuntimeError::Denied { .. }) = result {
                    let denied = classify::Failed {
                        op: self.op,
                        kind: fort_store::types::OpKind::StopSandbox,
                        target: self.context.target.sandbox.name.as_str(),
                        replay: false,
                    };
                    loop {
                        let result = tokio::select! {
                            () = e.control.cancel.cancelled() => return,
                            result = classify::denied_entry(&e.deps, &e.stops.ops, denied, error) => result,
                        };
                        if result.is_ok() {
                            break;
                        }
                        tokio::select! {
                            () = e.control.cancel.cancelled() => return,
                            () = tokio::time::sleep(Duration::from_millis(100)) => {}
                        }
                    }
                }
                (outcome.clone(), Basis::RpcReturned, Some(outcome))
            }
        };
        self.persist(
            &e,
            Settlement {
                outcome,
                basis,
                returned,
                return_pending: false,
            },
            Entry::Unclassified,
        )
        .await;
    }

    async fn persist(&self, e: &Arc<Enforcer>, mut update: Settlement, mut entry: Entry) {
        // Frozen evidence/time and the classified result entry are retained across
        // unknown-commit retries: a retry only persists the settlement.
        let mut wait = PERSIST_RETRY;
        loop {
            let result = tokio::select! {
                biased;
                () = e.control.cancel.cancelled() => return,
                result = self.finish_once(e, &mut update, &mut entry) => result,
            };
            if result.is_ok() {
                return;
            }
            tokio::select! {
                () = e.control.cancel.cancelled() => return,
                () = tokio::time::sleep(wait) => {}
            }
            wait = (wait * 2).min(PERSIST_RETRY_MAX);
        }
    }

    async fn finish_once(
        &self,
        e: &Arc<Enforcer>,
        update: &mut Settlement,
        entry: &mut Entry,
    ) -> Result<(), crate::ReconcileError> {
        let row = e
            .deps
            .ops
            .stop_journal(self.op)
            .await?
            .ok_or(fort_store::StoreError::NotFound)?;
        let stored = row
            .context
            .clone()
            .or_else(|| row.unnamed.as_ref().map(super::unnamed::shadow));
        if stored.as_ref() != Some(&self.context) {
            return Err(fort_store::StoreError::Conflict.into());
        }
        // This op's stored success was only committed after its result entry settled.
        let committed = row
            .settlement
            .as_ref()
            .is_some_and(|s| s.outcome == OpOutcome::Succeeded);
        if !self.refine_update(e, row.settlement.as_ref(), update)? {
            return Ok(());
        }
        // An exact `Stopped` owes the stop-switch result kind before final success,
        // including recovery. Another phase finishes the actual answer without it.
        if update.outcome == OpOutcome::Succeeded && self.needs_stopped_entry() && !committed {
            let identity = Identity::recover(&self.context, row.op.project_id)?;
            stopped::settle(e, &identity, self.op, entry).await?;
        }
        // A drift hold's Stop owes `drift_corrected {stop}` before it ends, on this path for the
        // live completion and for restart recovery alike (decision 5).
        if update.outcome == OpOutcome::Succeeded
            && self.is_drift_hold()
            && !committed
            && let Err(error) = crate::drift::correct_hold(
                &e.deps,
                &self.context,
                self.op,
                row.op.created_at,
                &update.basis,
            )
            .await
        {
            // Not yet seen gone: re-read the exact target on each retry, keeping any returned
            // answer (the settlement is not stored yet), so the §9.7 waiver applies once the
            // held sandbox is gone (a removal while the lookup stays undecidable no longer
            // leaves this Stop pending until a restart).
            if !matches!(update.basis, Basis::ObservedAbsent { .. }) {
                let identity = Identity::recover(&self.context, row.op.project_id);
                let seen = observe_row(e, &self.context, row.unnamed.as_ref(), &identity).await;
                if let Some(basis) = seen.basis() {
                    update.basis = basis;
                }
            }
            self.wait_after_failed_correction(e).await;
            return Err(error);
        }
        let stored = e
            .deps
            .ops
            .finish_stop(self.op, row.settlement, update.clone(), e.deps.clock.now())
            .await?;
        lock(&e.hold_waits).remove(&self.op);
        if let Some(settlement) = &stored.settlement {
            self.retire(e, settlement);
        }
        Ok(())
    }
    fn refine_update(
        &self,
        e: &Enforcer,
        old: Option<&Settlement>,
        update: &mut Settlement,
    ) -> Result<bool, crate::ReconcileError> {
        if let Some(old) = old {
            if old == update || (terminal(old) && update.returned.is_none()) {
                // A stale recovery read may race a completed result. Acknowledge
                // its terminal evidence; never replace it with a new observation.
                self.retire(e, old);
                return Ok(false);
            }
            if matches!(
                old.basis,
                Basis::ObservedStopped { .. } | Basis::ObservedAbsent { .. }
            ) {
                // Observation's basis and actual answer are independent monotonic evidence.
                if old.returned.is_some() && old.returned != update.returned {
                    return Err(fort_store::StoreError::Conflict.into());
                }
                let returned = update.returned.clone().or_else(|| old.returned.clone());
                *update = Settlement {
                    returned,
                    return_pending: false,
                    ..old.clone()
                };
            } else if update.returned.is_none() {
                update.returned.clone_from(&old.returned);
            }
        }
        Ok(true)
    }
    /// Sleeps the Stop's next hold-correction wait and doubles it up to the maximum: kept per
    /// Stop, so a recovery that builds a new job does not start the wait over.
    async fn wait_after_failed_correction(&self, e: &Enforcer) {
        let wait = {
            let mut waits = lock(&e.hold_waits);
            let next = waits.entry(self.op).or_insert(HOLD_RETRY);
            let wait = *next;
            *next = (wait * 2).min(HOLD_RETRY_MAX);
            wait
        };
        tokio::time::sleep(wait).await;
    }
    fn is_drift_hold(&self) -> bool {
        matches!(
            self.context.owner,
            StopOwner::Worker {
                purpose: fort_store::types::WorkerStopPurpose::DriftHold,
                ..
            }
        )
    }
    fn needs_stopped_entry(&self) -> bool {
        self.context.target.agent_row
            && matches!(
                self.context.owner,
                StopOwner::Restriction {
                    cause: RestrictionStopCause::Switch { .. },
                    ..
                }
            )
    }
    fn retire(&self, e: &Enforcer, s: &Settlement) {
        if terminal(s) {
            lock(&e.debt).remove(&self.op);
        }
        e.control.signal();
    }
}

/// A current actor's result belongs to that actor, even after its journal ends.
/// This is only evidence bookkeeping, never permission to send or start anything.
pub(crate) fn actor_reported(
    e: &Enforcer,
    mapped: &fort_store::types::SandboxRecord,
) -> Result<bool, crate::ReconcileError> {
    let registry = lock(&e.registry);
    let identity = Identity::mapped(mapped);
    let Some(target) = registry.targets.get(&identity.key()) else {
        return Ok(false);
    };
    if target.identity.agent != identity.agent
        || target.identity.generation != identity.generation
        || target.identity.sandbox != identity.sandbox
        || target.identity.common != identity.common
        || target.replaced
        || !matches!(target.cause, Some(super::registry::Cause::Switch(_)))
        || e.cause(identity.agent) != target.cause
    {
        return Ok(false);
    }
    let Some(receipt) = target.result_receipt() else {
        return Ok(false);
    };
    if receipt.reported {
        return Ok(true);
    }
    if lock(&e.jobs).contains(&receipt.op) {
        return Err(RuntimeError::Unavailable {
            retry_after: Duration::ZERO,
        }
        .into());
    }
    Ok(false)
}

/// Publish the debt before its inventory source may announce readiness. Reads
/// remain independent of result/identity recovery, which runs in tracked jobs.
pub(super) async fn publish(e: &Arc<Enforcer>, op: OpId) -> bool {
    let Ok(Some(row)) = e.deps.ops.stop_journal(op).await else {
        return false;
    };
    if row.legacy_observation.is_some() {
        lock(&e.legacy).remove(&op);
        return true;
    }
    if let Some(context) = row
        .context
        .or_else(|| row.unnamed.as_ref().map(super::unnamed::shadow))
    {
        if row.settlement.as_ref().is_none_or(|s| !terminal(s)) {
            lock(&e.debt).insert(op, context);
        }
    } else {
        lock(&e.legacy).insert(op, (row.op.target, None));
    }
    recover(e, op);
    true
}

/// Inventory only schedules independent original-row observation, never raw replay.
pub(crate) fn recover(e: &Arc<Enforcer>, op: OpId) {
    if lock(&e.jobs).contains(&op) || !lock(&e.recovering).insert(op) {
        return;
    }
    let actor = e.clone();
    e.deps.tasks.spawn(async move {
        let _guard = RecoveryGuard(Arc::downgrade(&actor), op);
        tokio::select! {
            () = actor.control.cancel.cancelled() => {},
            () = recover_one(&actor, op) => {},
        }
    });
}
/// One exact observation of the row's target, the basis a restart settles by: a named identity's,
/// or an unnamed target's id, workspace, name and label digest. Never infers `NotIssued` from a
/// persisted attempt count or adopts an old capability.
async fn observe_row(
    e: &Enforcer,
    context: &StopContextV1,
    unnamed: Option<&fort_store::types::StopContextV2>,
    identity: &Result<Identity, RuntimeError>,
) -> stopped::Seen {
    let replaced_is_absent = matches!(
        context.owner,
        StopOwner::NonWorker { .. }
            | StopOwner::Worker {
                purpose: fort_store::types::WorkerStopPurpose::DriftHold,
                ..
            }
    );
    match (unnamed, identity) {
        (Some(v2), _) => {
            let digest = v2.target.labels_digest;
            let proves = |o: &fort_core::runtime::SandboxObservation| {
                o.sandbox.id == v2.target.sandbox.id
                    && o.sandbox.workspace == v2.target.sandbox.workspace
                    && o.sandbox.name == v2.target.sandbox.name
                    && o.labels.get("fort.io/managed-by").map(String::as_str) == Some("fortd")
                    && super::unnamed::labels_digest(&o.labels) == digest
            };
            stopped::observe(e, &v2.target.sandbox, &proves, replaced_is_absent).await
        }
        (None, Ok(identity)) => {
            stopped::observe(
                e,
                &identity.sandbox,
                &|o| identity.proves(o),
                replaced_is_absent,
            )
            .await
        }
        (None, Err(_)) => stopped::Seen::Other,
    }
}

async fn recover_one(e: &Arc<Enforcer>, op: OpId) {
    let row = match e.deps.ops.stop_journal(op).await {
        Ok(Some(row)) => row,
        Ok(None) => {
            lock(&e.debt).remove(&op);
            lock(&e.legacy).remove(&op);
            return;
        }
        Err(_) => return,
    };
    if row.legacy_observation.is_some() {
        lock(&e.legacy).remove(&op);
        return;
    }
    let unnamed_ctx = row.unnamed.clone();
    let Some(context) = row
        .context
        .or_else(|| unnamed_ctx.as_ref().map(super::unnamed::shadow))
    else {
        super::legacy::recover(e, row.op).await;
        return;
    };
    if row.settlement.as_ref().is_some_and(terminal) {
        lock(&e.debt).remove(&op);
        return;
    }
    // No progress must wait for TICK or a relevant event, not wake itself forever.
    // Actual settlement still signals through retire; live owners keep release wakes.
    let Some(job) = reserve_with_wake(e, op, &context, false) else {
        return;
    };
    // The exact target the row names, and what proves it: a named identity, or, for an unnamed
    // row, its id, workspace, name and label digest.
    let identity = Identity::recover(&context, row.op.project_id);
    if unnamed_ctx.is_none() && identity.is_err() {
        return;
    }
    // Never infer NotIssued from a persisted attempt count or adopt an old capability.
    // This one exact observation is both the frozen basis and the result entry's.
    let seen = observe_row(e, &context, unnamed_ctx.as_ref(), &identity).await;
    let Some(basis) = seen.basis() else {
        return;
    };
    let settlement = Settlement {
        outcome: OpOutcome::Succeeded,
        basis,
        returned: row.settlement.and_then(|s| s.returned),
        return_pending: false,
    };
    job.persist(e, settlement, seen.entry()).await;
}
fn code(error: &RuntimeError) -> &'static str {
    match error {
        RuntimeError::Timeout => "timeout",
        RuntimeError::Unavailable { .. } => "unavailable",
        RuntimeError::Denied { .. } => "denied",
        RuntimeError::NotFound => "not_found",
        _ => "runtime_failed",
    }
}

fn terminal(s: &Settlement) -> bool {
    !(s.return_pending
        || matches!(s.basis, Basis::CallInterrupted)
        || (matches!(s.basis, Basis::RpcReturned)
            && matches!(&s.outcome,
            OpOutcome::Failed(code) if !matches!(code.as_str(), "denied" | "not_found"))))
}

struct RecoveryGuard(Weak<Enforcer>, OpId);
impl Drop for RecoveryGuard {
    fn drop(&mut self) {
        if let Some(e) = self.0.upgrade() {
            lock(&e.recovering).remove(&self.1);
        }
    }
}
