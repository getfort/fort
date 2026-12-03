//! The pending index (design/03 §3.2, §3.11): one pending approval per
//! `(agent, generation, grant_hash)` (ENF-008), per-agent counts for the cap (APR-007), the
//! total count (APR-009) and the per-agent open rate (APR-010). `open.rs` opens through it.

use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, RwLock};

use fort_core::approval::{Approval, ApprovalState};
use fort_core::mcp::GrantHash;
use fort_core::{AgentId, ApprovalId, Generation, TimestampMs};
use fort_store::types::ApprovalFilter;
use tokio::sync::OwnedMutexGuard;

use super::ApprovalBook;
use crate::model::{ApprovalStep, approval_next};

/// One token, in token-milliseconds per minute: a bucket refilling `r` tokens a minute gains
/// `r` units per millisecond, so integer arithmetic is exact.
const TOKEN: u64 = 60_000;

/// APR-010: refills `per_min` tokens a minute, burst `per_min`. Starts full.
#[derive(Debug, Default)]
pub(super) struct TokenBucket {
    /// `None` until first used (full).
    state: Option<(u64, TimestampMs)>,
}

impl TokenBucket {
    pub(super) fn try_take(&mut self, now: TimestampMs, per_min: u32) -> bool {
        let cap = u64::from(per_min) * TOKEN;
        let (level, last) = self.state.unwrap_or((cap, now));
        // A wall clock that went backwards refills nothing (APR-018 handles the regression).
        let elapsed = u64::try_from(now.as_millis().saturating_sub(last.as_millis())).unwrap_or(0);
        let level = level
            .saturating_add(elapsed.saturating_mul(u64::from(per_min)))
            .min(cap);
        let last = if now > last { now } else { last };
        let (level, took) = match level.checked_sub(TOKEN) {
            Some(left) => (left, true),
            None => (level, false),
        };
        self.state = Some((level, last));
        took
    }

    /// Gives back a token taken for an open that opened nothing.
    pub(super) fn refund(&mut self, per_min: u32) {
        let cap = u64::from(per_min) * TOKEN;
        if let Some((level, last)) = self.state {
            self.state = Some((level.saturating_add(TOKEN).min(cap), last));
        }
    }
}

/// One agent's pending approvals and open rate.
#[derive(Debug, Default)]
pub(super) struct AgentPending {
    pub by_key: HashMap<(Generation, GrantHash), ApprovalId>,
    pub bucket: TokenBucket,
}

/// One agent's slot: `open` serialises its opens across the store write and is the barrier
/// removals take when they must not interleave with an open; `state` is held only for short
/// reads and updates.
#[derive(Debug, Default)]
pub(super) struct AgentSlot {
    pub open: Arc<tokio::sync::Mutex<()>>,
    state: Mutex<AgentPending>,
}

impl AgentSlot {
    pub(super) fn state(&self) -> MutexGuard<'_, AgentPending> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// Every pending approval the book knows.
#[derive(Default)]
pub(crate) struct PendingIndex {
    agents: Mutex<HashMap<AgentId, Arc<AgentSlot>>>,
    by_id: RwLock<HashMap<ApprovalId, Arc<Approval>>>,
    /// Indexed approvals plus opens in flight (APR-009).
    pub(super) total: AtomicU32,
    /// Bumped by `clear`: a place taken before a rebuild reset `total` is not given back to the
    /// new count (it would undercount what the rebuild loaded).
    epoch: AtomicU64,
    /// Approvals refused in memory whose store refusal has not committed yet: the store still
    /// holds them pending, so nothing may index them again (an open's repair, a rebuild) until
    /// the refusal lands. Kept across `clear`.
    refusing: Mutex<HashSet<ApprovalId>>,
}

impl PendingIndex {
    pub(super) fn slot(&self, agent: AgentId) -> Arc<AgentSlot> {
        let mut agents = self.agents.lock().unwrap_or_else(PoisonError::into_inner);
        Arc::clone(agents.entry(agent).or_default())
    }

    /// Every agent with a slot, sorted: M05d's global stop and M05b's rebase and clock
    /// refusal take each one's barrier (an open in flight has a slot before it checks the stop
    /// set or the policy epoch).
    pub(crate) fn agents(&self) -> Vec<AgentId> {
        let agents = self.agents.lock().unwrap_or_else(PoisonError::into_inner);
        let mut out: Vec<AgentId> = agents.keys().copied().collect();
        out.sort();
        out
    }

    /// Takes one place under the total cap, given back on drop unless kept.
    pub(super) fn reserve(self: &Arc<Self>, max: u32) -> Option<TotalSlot> {
        self.total
            .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |t| {
                (t < max).then_some(t + 1)
            })
            .ok()
            .map(|_| TotalSlot {
                index: Arc::clone(self),
                epoch: self.epoch.load(Ordering::SeqCst),
                kept: false,
            })
    }

    fn release(&self) {
        // Saturating: a rebuild that reset the count while an open was in flight must not wrap
        // it to `u32::MAX` (every later open would be capped).
        let _ = self
            .total
            .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |t| {
                Some(t.saturating_sub(1))
            });
    }

    /// Indexes a pending approval the store holds; `slot` is its place under the total cap, or
    /// `None` to take one now (rebuild). An approval already indexed is left as it is.
    pub(super) fn insert(&self, a: Arc<Approval>, slot: Option<TotalSlot>) {
        if a.state != ApprovalState::Pending || self.is_refusing(a.id) {
            return;
        }
        let agent = self.slot(a.agent_id);
        let mut st = agent.state();
        let mut by_id = self.by_id.write().unwrap_or_else(PoisonError::into_inner);
        if by_id.contains_key(&a.id) {
            return;
        }
        st.by_key.insert((a.generation, a.grant_hash), a.id);
        by_id.insert(a.id, a);
        match slot {
            Some(s) if s.current() => s.keep(),
            stale => {
                if let Some(s) = stale {
                    s.keep();
                }
                self.total.fetch_add(1, Ordering::SeqCst);
            }
        }
    }

    /// Takes an approval out of the index.
    fn remove(&self, id: ApprovalId) -> Option<Arc<Approval>> {
        let a = self
            .by_id
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&id)
            .cloned()?;
        let agent = self.slot(a.agent_id);
        let mut st = agent.state();
        let removed = self
            .by_id
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&id)?;
        st.by_key.retain(|_, v| *v != id);
        self.release();
        Some(removed)
    }

    pub(crate) fn get(&self, id: ApprovalId) -> Option<Arc<Approval>> {
        let by_id = self.by_id.read().unwrap_or_else(PoisonError::into_inner);
        by_id.get(&id).cloned()
    }

    /// Indexed approvals past their expiry at `now`.
    pub(super) fn due(&self, now: TimestampMs) -> Vec<ApprovalId> {
        let by_id = self.by_id.read().unwrap_or_else(PoisonError::into_inner);
        by_id
            .values()
            .filter(|a| a.expires_at <= now)
            .map(|a| a.id)
            .collect()
    }

    pub(crate) fn snapshot(&self, f: &ApprovalFilter) -> Vec<Arc<Approval>> {
        let by_id = self.by_id.read().unwrap_or_else(PoisonError::into_inner);
        let mut out: Vec<Arc<Approval>> = by_id
            .values()
            .filter(|a| a.org_id == f.org)
            .filter(|a| f.project.is_none_or(|p| a.project_id == p))
            .filter(|a| f.agent.is_none_or(|g| a.agent_id == g))
            .filter(|a| f.state.is_none_or(|s| a.state == s))
            .cloned()
            .collect();
        out.sort_by_key(|a| a.id);
        out
    }

    /// A memory-first refusal (stop, rebase, clock, supersede): marks `id` as being refused,
    /// then takes it out of the index. [`PendingIndex::refused`] lifts the mark once the store
    /// refusal commits.
    pub(crate) fn refuse(&self, id: ApprovalId) -> Option<Arc<Approval>> {
        self.refusing
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(id);
        self.settle(id, ApprovalStep::Refuse)
    }

    /// The store committed the refusal of `ids` (or found them final): they may be indexed
    /// again, which only a pending row would be.
    pub(crate) fn refused(&self, ids: impl IntoIterator<Item = ApprovalId>) {
        let mut refusing = self.refusing.lock().unwrap_or_else(PoisonError::into_inner);
        for id in ids {
            refusing.remove(&id);
        }
    }

    /// Refused in memory, not yet in the store.
    pub(crate) fn is_refusing(&self, id: ApprovalId) -> bool {
        self.refusing
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .contains(&id)
    }

    /// [`ApprovalBook::settle`] on the index alone, for tasks that hold the index but not the book.
    pub(crate) fn settle(&self, id: ApprovalId, step: ApprovalStep) -> Option<Arc<Approval>> {
        match approval_next(ApprovalState::Pending, step)? {
            ApprovalState::Pending => None,
            _ => self.remove(id),
        }
    }

    /// Forgets every pending approval; open rates stay.
    pub(crate) fn clear(&self) {
        // Agent state before `by_id`, never both held in the other order (see `insert`).
        let agents = self.agents.lock().unwrap_or_else(PoisonError::into_inner);
        for slot in agents.values() {
            slot.state().by_key.clear();
        }
        drop(agents);
        let mut by_id = self.by_id.write().unwrap_or_else(PoisonError::into_inner);
        by_id.clear();
        self.epoch.fetch_add(1, Ordering::SeqCst);
        self.total.store(0, Ordering::SeqCst);
    }

    /// Indexes a pending approval loaded from the store (rebuild).
    pub(crate) fn insert_loaded(&self, a: Arc<Approval>) {
        self.insert(a, None);
    }
}

/// A place under the total cap for an open in flight.
pub(super) struct TotalSlot {
    index: Arc<PendingIndex>,
    epoch: u64,
    kept: bool,
}

impl TotalSlot {
    fn keep(mut self) {
        self.kept = true;
    }

    /// Taken since the last `clear`.
    fn current(&self) -> bool {
        self.index.epoch.load(Ordering::SeqCst) == self.epoch
    }
}

impl Drop for TotalSlot {
    fn drop(&mut self) {
        if !self.kept && self.current() {
            self.index.release();
        }
    }
}

impl ApprovalBook {
    /// Every pending approval matching `f`, oldest first.
    pub fn pending_snapshot(&self, f: &ApprovalFilter) -> Vec<Arc<Approval>> {
        self.pending.snapshot(f)
    }

    /// Applies `step` to an indexed pending approval after the store committed it (M05b's
    /// decide, sweep and rebase, M05d's stop); returns the approval when it left `pending`.
    pub(crate) fn settle(&self, id: ApprovalId, step: ApprovalStep) -> Option<Arc<Approval>> {
        self.pending.settle(id, step)
    }

    /// The agent's open barrier as a lock a spawned task can take (M05b's background writes).
    pub(crate) fn agent_lock(&self, agent: AgentId) -> Arc<tokio::sync::Mutex<()>> {
        Arc::clone(&self.pending.slot(agent).open)
    }

    /// The agent's open barrier. M05b's decide and supersede and M05d's stop hold it around
    /// their store write and index update, so no open of the agent commits in between (an
    /// approval opened after a stop's refusal pass would otherwise outlive the stop). Lock
    /// order: this barrier before the stop set's lock; never hold the stop set's write lock
    /// while waiting for it (an open holds the barrier while it reads the stop set).
    pub(crate) async fn agent_barrier(&self, agent: AgentId) -> OwnedMutexGuard<()> {
        Arc::clone(&self.pending.slot(agent).open)
            .lock_owned()
            .await
    }
}

#[cfg(test)]
#[path = "pending_tests.rs"]
mod tests;
