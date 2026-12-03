//! The stop switch (design/03 §3.13, STP-*): the in-memory [`StopSet`] the gate reads before
//! anything else (ENF-003), and the stop and release orchestration around `StopRepo`.
//!
//! A stop takes effect in memory first and stays in effect whatever the store does (STP-001,
//! STP-007); a release is written first and leaves memory only after it commits. Lock order:
//! the agents' open barriers (sorted), then `writes`; the stop set's lock is never held across
//! an await, so it nests under neither (pending.rs `agent_barrier`).

mod kick;
mod ledger;
mod release;
mod startup;

pub use kick::{AgentDirectory, RepoAgents};

use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError, RwLock};
use std::time::Duration;

use async_trait::async_trait;
use fort_core::approval::{
    RefusalReason, StopChange, StopCode, StopError, StopOutcome, StopReason, StopScope, StopSet,
    StopSwitch, StopTarget, StopVia,
};
use fort_core::notify::ApprovalEvent;
use fort_core::runtime::ReconcileTrigger;
use fort_core::{ActorRef, AgentId, Clock, StopId, TimestampMs};
use fort_store::error::StoreError;
use fort_store::repos::StopRepo;
use fort_store::types::{EngageRow, StopUnit};
use tokio::sync::{OwnedMutexGuard, broadcast, oneshot};

use crate::book::ApprovalBook;
use crate::model::ApprovalStep;

/// How often a stop the store refused is written again (design/03 §3.13 step 4).
#[cfg(not(test))]
const RETRY_EVERY: Duration = Duration::from_secs(1);
#[cfg(test)]
const RETRY_EVERY: Duration = Duration::from_millis(20);

/// What the stop switch is built from.
#[derive(Clone)]
pub struct StopsDeps {
    /// The book whose pending approvals and grants a stop refuses and revokes.
    pub book: Arc<ApprovalBook>,
    /// `stops`: the stop row, refusals, revocations and failed challenges in one transaction
    /// (STP-005).
    pub stop_repo: Arc<dyn StopRepo>,
    /// Kicks the reconciler for covered agents (step 6; R78).
    pub reconcile: Arc<dyn ReconcileTrigger>,
    /// Every agent, for the kick after a global stop or release.
    pub agents: Arc<dyn AgentDirectory>,
    /// The clock.
    pub clock: Arc<dyn Clock>,
}

/// Warden's [`StopSwitch`]: owns the in-memory [`StopSet`] the gate reads before anything else
/// (ENF-003). Until [`Stops::load`] has run, every agent counts as stopped (STP-002).
pub struct Stops {
    inner: Arc<Inner>,
}

struct Inner {
    deps: StopsDeps,
    set: RwLock<Option<Arc<StopSet>>>,
    changes: broadcast::Sender<StopChange>,
    /// Stops in effect whose row is not committed yet, with the unit that writes them (STP-007).
    unpersisted: Mutex<HashMap<StopId, StopUnit>>,
    /// Serialises the writes of stop rows: engage, its retries and release.
    writes: tokio::sync::Mutex<()>,
}

impl Stops {
    /// Not loaded yet: [`Stops::load`] fills the set before the gate binds (STP-002); until
    /// then [`Stops::snapshot`] is `None` and every agent counts as stopped.
    pub fn new(deps: StopsDeps) -> Self {
        Self {
            inner: Arc::new(Inner {
                deps,
                set: RwLock::new(None),
                changes: broadcast::channel(256).0,
                unpersisted: Mutex::new(HashMap::new()),
                writes: tokio::sync::Mutex::new(()),
            }),
        }
    }

    /// The current set, as the gate reads it on every decision; `None` until loaded, which
    /// the gate treats as a global stop (fail closed).
    pub fn snapshot(&self) -> Option<Arc<StopSet>> {
        self.inner.snapshot()
    }

    /// True once [`Stops::load`] has filled the set: fortd binds the gate only after (STP-002).
    pub fn ready(&self) -> bool {
        self.snapshot().is_some()
    }

    /// Stops in effect whose row is not committed yet; health is degraded while non-zero
    /// (STP-007).
    pub fn unpersisted(&self) -> usize {
        self.inner.unpersisted_ids().len()
    }

    /// Startup (STP-002): loads the active stops into the set, then refuses the pending
    /// approvals and revokes the active grants they still cover (design/03 §3.13 asks for this
    /// "during rebuild"; it lives here so the book needs no stop repo). The set is published
    /// only after that pass, so `ready()` means both; on error nothing changes (unloaded,
    /// every agent counts as stopped) and fortd calls again. Adds to a set already loaded,
    /// never drops a stop from it.
    pub async fn load(&self) -> Result<usize, StoreError> {
        let inner = &self.inner;
        let rows = inner.deps.stop_repo.load_active().await?;
        let add = |set: &mut StopSet| {
            for r in &rows {
                match r.scope {
                    StopScope::Agent(a) => {
                        set.agents.entry(a).or_insert(r.id);
                    }
                    StopScope::All => {
                        set.global.get_or_insert(r.id);
                    }
                }
            }
        };
        let mut next = inner.snapshot().as_deref().cloned().unwrap_or_default();
        add(&mut next);
        inner.refuse_covered(&next).await?;
        inner.update(add);
        Ok(rows.len())
    }
}

impl Inner {
    fn snapshot(&self) -> Option<Arc<StopSet>> {
        self.set
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// Replaces the loaded set (or an empty one) with `f` applied to a copy.
    fn update(&self, f: impl FnOnce(&mut StopSet)) {
        let mut slot = self.set.write().unwrap_or_else(PoisonError::into_inner);
        let mut next = slot.as_deref().cloned().unwrap_or_default();
        f(&mut next);
        *slot = Some(Arc::new(next));
    }

    fn unpersisted(&self) -> std::sync::MutexGuard<'_, HashMap<StopId, StopUnit>> {
        self.unpersisted
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    fn unpersisted_ids(&self) -> Vec<StopId> {
        self.unpersisted().keys().copied().collect()
    }

    /// The stop in effect on exactly `t`; `Err` before the set is loaded.
    fn current(&self, t: StopTarget) -> Result<Option<StopId>, StopError> {
        let set = self.snapshot().ok_or(StopError::Internal)?;
        Ok(match t {
            StopTarget::Agent(a) => set.agents.get(&a).copied(),
            StopTarget::All => set.global,
        })
    }

    /// Step 2: puts `unit`'s stop in the set unless `t` is already stopped, in which case that
    /// stop's id is returned and nothing changes. `Err` before the set is loaded.
    fn engage(&self, t: StopTarget, unit: StopUnit) -> Result<Option<StopId>, StopError> {
        let mut slot = self.set.write().unwrap_or_else(PoisonError::into_inner);
        let set = slot.as_deref().ok_or(StopError::Internal)?;
        let existing = match t {
            StopTarget::Agent(a) => set.agents.get(&a).copied(),
            StopTarget::All => set.global,
        };
        if existing.is_some() {
            return Ok(existing);
        }
        let mut next = set.clone();
        let id = unit.stop.id;
        match t {
            StopTarget::Agent(a) => {
                next.agents.insert(a, id);
            }
            StopTarget::All => next.global = Some(id),
        }
        // Recorded before the set changes, so no reader sees the stop without its unit.
        self.unpersisted().insert(id, unit);
        *slot = Some(Arc::new(next));
        Ok(None)
    }

    /// Takes stop `id` out of the set after its release committed.
    fn remove(&self, t: StopTarget, id: StopId) {
        self.update(|set| match t {
            StopTarget::Agent(a) => {
                if set.agents.get(&a) == Some(&id) {
                    set.agents.remove(&a);
                }
            }
            StopTarget::All => {
                if set.global == Some(id) {
                    set.global = None;
                }
            }
        });
    }

    /// Writes stop `id` if not committed yet: `Some` names the stop in effect (`id`, or the
    /// store's own) and what it ended; `None` when committed or never engaged. Holds `writes`.
    async fn persist(&self, id: StopId) -> Result<Option<(StopId, EngageRow)>, StoreError> {
        let Some(mut unit) = self.unpersisted().get(&id).cloned() else {
            return Ok(None);
        };
        if unit.outbox.is_empty() {
            // Its entry could not be built when it engaged (see `ledger::stop_unit`).
            unit = ledger::restamp(&unit, self.deps.clock.now()).ok_or(StoreError::Corrupt)?;
            self.unpersisted().insert(id, unit.clone());
        }
        let row = match self.deps.stop_repo.engage(&unit).await {
            Ok(row) => row,
            // An earlier attempt committed although it reported a failure (`stops_pkey`), or the
            // store already holds an active stop for this target: the target is stopped there.
            Err(StoreError::Constraint(c @ ("stops_pkey" | "stops_one_active"))) => {
                tracing::warn!(stop = %id, constraint = c, "stop row already present");
                let theirs = self.adopt(&unit).await?;
                // Only now, with nothing left to fail and `writes` held: a release cannot see
                // the store's id while this stop is still waiting to be written.
                self.unpersisted().remove(&id);
                if let Some(theirs) = theirs {
                    self.swap(unit.stop.scope, id, theirs);
                }
                return Ok(Some((theirs.unwrap_or(id), EngageRow::default())));
            }
            Err(e) => return Err(e),
        };
        self.unpersisted().remove(&id);
        self.settle(unit.stop.scope, &row);
        Ok(Some((id, row)))
    }

    /// After the engage committed: the refused approvals leave the pending index and are
    /// announced, the revoked grants leave the grant index.
    fn settle(&self, scope: StopScope, row: &EngageRow) {
        let book = &self.deps.book;
        let reason = refusal(scope);
        for id in &row.refused {
            if let Some(a) = book.settle(*id, ApprovalStep::Refuse) {
                book.publish_for(a.project_id, ApprovalEvent::Refused { id: *id, reason });
            }
        }
        book.grants.remove(&row.revoked);
    }

    /// Writes stop `id` every [`RETRY_EVERY`] until it commits or is no longer waiting.
    fn retry(self: &Arc<Self>, id: StopId) {
        let inner = Arc::clone(self);
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(RETRY_EVERY).await;
                let _writes = inner.writes.lock().await;
                match inner.persist(id).await {
                    Ok(_) => break,
                    Err(e) => tracing::warn!(stop = %id, error = %e, "stop not persisted yet"),
                }
            }
        });
    }

    /// Step 3 onwards of a new stop `id` on `t`, under the covered agents' open barriers: the
    /// engage (the reconciler was kicked at step 2). `None` when the write failed and a retry
    /// runs.
    async fn write_new(
        self: &Arc<Self>,
        t: StopTarget,
        id: StopId,
        agents: &[AgentId],
    ) -> Option<(StopId, EngageRow)> {
        let barriers = self.barriers(agents).await;
        // Again: a decision that held a barrier may have indexed a grant after step 3.
        self.drop_grants(t.into());
        let written = {
            let _writes = self.writes.lock().await;
            self.persist(id).await
        };
        drop(barriers);
        match written {
            Ok(written) => Some(written.unwrap_or((id, EngageRow::default()))),
            Err(e) => {
                tracing::error!(stop = %id, error = %e, "stop in effect but not persisted; retrying");
                self.retry(id);
                None
            }
        }
    }

    /// Step 3: covered grants leave the index; a removed grant is simply not found (fail
    /// closed). Pending approvals leave it once the store has refused them.
    fn drop_grants(&self, scope: StopScope) {
        match scope {
            StopScope::Agent(a) => self.deps.book.grants.remove_agent(a, None),
            StopScope::All => self.deps.book.grants.clear(),
        }
    }

    /// A stop of `t`, already stopped by `id`: that stop, or `NotPersisted` while its first
    /// write has not committed (failed and retrying, or still waiting for the covered agents'
    /// barriers). `None` when, by the time `writes` is free, `id` no longer stops `t` (its
    /// release committed, or the store's own stop replaced it): the caller engages again, so a
    /// stop is never answered by a stop no longer in effect.
    async fn existing(&self, t: StopTarget, id: StopId) -> Option<Result<StopOutcome, StopError>> {
        let _writes = self.writes.lock().await;
        if self.current(t).ok().flatten() != Some(id) {
            return None;
        }
        if self.unpersisted().contains_key(&id) {
            return Some(Err(StopError::NotPersisted { stop_id: id }));
        }
        Some(Ok(outcome(id, effective_at(id), &EngageRow::default())))
    }

    /// The open barriers of `agents` (sorted, so two holders cannot deadlock). An open that
    /// passed its stop check before step 2 holds its agent's barrier until its approval is
    /// indexed; waiting for it lets the engage refuse that approval too.
    async fn barriers(&self, agents: &[AgentId]) -> Vec<OwnedMutexGuard<()>> {
        let mut held = Vec::with_capacity(agents.len());
        for a in agents {
            held.push(self.deps.book.agent_barrier(*a).await);
        }
        held
    }
}

/// The refusal cause a stop on `scope` gives the rows it ends.
const fn refusal(scope: StopScope) -> RefusalReason {
    match scope {
        StopScope::Agent(_) => RefusalReason::AgentStopped,
        StopScope::All => RefusalReason::GlobalStop,
    }
}

/// The stop scope behind a covering code for agent `a`; the reserved tree code cannot occur
/// without ancestors and fails closed as the wider scope.
const fn covering_scope(code: StopCode, a: AgentId) -> StopScope {
    match code {
        StopCode::AgentStopped => StopScope::Agent(a),
        StopCode::AllStopped | StopCode::TreeStopped => StopScope::All,
    }
}

/// When a stop took effect: its id is stamped with the clock at that moment.
fn effective_at(id: StopId) -> TimestampMs {
    TimestampMs::from_millis(i64::try_from(id.ulid().timestamp_ms()).unwrap_or(i64::MAX))
}

/// A persisted stop's answer.
fn outcome(id: StopId, at: TimestampMs, row: &EngageRow) -> StopOutcome {
    StopOutcome {
        stop_id: id,
        effective_at: at,
        persisted: true,
        approvals_refused: u32::try_from(row.refused.len()).unwrap_or(u32::MAX),
        grants_revoked: u32::try_from(row.revoked.len()).unwrap_or(u32::MAX),
    }
}

#[async_trait]
impl StopSwitch for Stops {
    /// Design/03 §3.13: in effect for every later gate decision before anything is written
    /// (STP-001); then, under the covered agents' open barriers, the stop row with the refusals,
    /// revocations, failed challenges and `stop_applied` in one transaction (STP-003, STP-005,
    /// STP-009). If that write fails the stop stays in effect, is retried every second, and
    /// the call answers `NotPersisted` (STP-007). Stopping a stopped target returns its stop,
    /// unless that stop's release commits meanwhile: then this stop engages after all.
    /// `Internal`, with nothing changed, before [`Stops::load`]. An actor the ledger cannot name
    /// (a plugin, or a principal on the signal channel) still stops, recorded as `system`; so
    /// does a stop whose entry the clock cannot stamp yet (written once it can).
    async fn stop(
        &self,
        t: StopTarget,
        by: &ActorRef,
        via: StopVia,
        reason: Option<&StopReason>,
    ) -> Result<StopOutcome, StopError> {
        let inner = &self.inner;
        let (id, now, agents) = loop {
            let now = inner.deps.clock.now();
            let unit = ledger::stop_unit(t, by, via, reason, now);
            let id = unit.stop.id;
            let engaged = inner.engage(t, unit)?;
            // After step 2: an agent's first open from now on sees the stop under its barrier.
            // The reconciler reads the set, so it can act now, before anything is written.
            let agents = inner.covered(t);
            inner.kick(t, &agents);
            let Some(existing) = engaged else {
                break (id, now, agents);
            };
            // `None`: that stop's release committed while this call waited; engage again.
            if let Some(answer) = inner.existing(t, existing).await {
                return answer;
            }
        };
        // No subscriber is not an error.
        let _ = inner.changes.send(StopChange::Stopped {
            target: t,
            stop_id: id,
        });
        inner.drop_grants(t.into());
        // Steps 3–7 run in their own task, so a caller that goes away (a client disconnect, a
        // timeout) cannot leave the stop in effect but never written.
        let (answer, answered) = oneshot::channel();
        let task = Arc::clone(inner);
        tokio::spawn(async move {
            let _ = answer.send(task.write_new(t, id, &agents).await);
        });
        match answered.await {
            // Resolved under `writes` (see `persist`), not reread: a release may follow.
            Ok(Some((stop_id, row))) => {
                let at = if stop_id == id {
                    now
                } else {
                    effective_at(stop_id)
                };
                Ok(outcome(stop_id, at, &row))
            }
            Ok(None) => Err(StopError::NotPersisted { stop_id: id }),
            // The task panicked before answering.
            Err(_) => {
                inner.retry(id);
                Err(StopError::NotPersisted { stop_id: id })
            }
        }
    }

    /// Design/03 §3.13 "Release": written first; the stop leaves the set only after the release
    /// commits, so a failed release (`Internal`) leaves the target stopped. A stop not yet
    /// persisted is written before it is released, so the ledger has both. Refused approvals
    /// and revoked grants stay so (STP-008). `ReleaseAll` releases the global stop only;
    /// agents' own stops stay. Returns 0 when `t` is not stopped.
    async fn release(
        &self,
        t: StopTarget,
        by: &ActorRef,
        reason: Option<&StopReason>,
    ) -> Result<u32, StopError> {
        // Its own task, as in `stop`: a caller that goes away (a client disconnect, a timeout)
        // cannot leave a committed release still in the set, where a later stop would report
        // the released row as its own.
        let (answer, answered) = oneshot::channel();
        let (task, by, reason) = (Arc::clone(&self.inner), by.clone(), reason.cloned());
        tokio::spawn(async move {
            let _ = answer.send(task.release(t, &by, reason.as_ref()).await);
        });
        // The task panicked before answering: the target may still be stopped.
        answered.await.unwrap_or(Err(StopError::Internal))
    }

    fn is_stopped(&self, a: AgentId) -> Option<StopScope> {
        let Some(set) = self.snapshot() else {
            return Some(StopScope::All);
        };
        set.covering(&a, &[]).map(|code| covering_scope(code, a))
    }

    fn subscribe(&self) -> broadcast::Receiver<StopChange> {
        self.inner.changes.subscribe()
    }
}

#[cfg(test)]
mod release_tests;
#[cfg(test)]
mod runtime_tests;
#[cfg(test)]
pub(crate) mod test_store;
#[cfg(test)]
mod tests;
