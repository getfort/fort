//! The grant index (design/03 §3.4): 16 shards keyed by the grant hash's first byte, `lookup`
//! and the all-or-none `consume_all` (ENF-007, ENF-017, APR-004). Authoritative in memory and
//! written through: a consume decrements provisionally, hides the grant from other lookups while
//! the store writes, and commits, drops or restores it once the store answers. The write and
//! that index update run in their own task, so a caller cancelled by the gate's `store_timeout`
//! cannot leave the index disagreeing with a committed write.

use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use fort_core::approval::{Approval, Grant, GrantKey, GrantScope, GrantState};
use fort_core::notify::ApprovalEvent;
use fort_core::policy_ir::StepUpRequirement;
use fort_core::{AgentId, ApprovalId, DecisionId, Generation, GrantId, ProjectId, TimestampMs};
use fort_store::StoreError;
use fort_store::types::ConsumeRow;
use tokio::sync::oneshot;

use super::{ApprovalBook, BookError, ConsumeOutcome, GrantRef};
use crate::model::{GrantStep, grant_next};

const SHARDS: usize = 16;

/// One active grant in the index. Exhausted, expired and revoked grants are removed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct GrantEntry {
    pub id: GrantId,
    pub approval_id: ApprovalId,
    pub scope: GrantScope,
    /// Its approval's `step_up`, so the gate can refuse an `any` grant once the current ask
    /// requires OIDC (R83).
    pub step_up: StepUpRequirement,
    /// Its approval's `required_approvals`, so the gate can refuse it once the current ask
    /// needs more approvers (ENF-023).
    pub required_approvals: u8,
    /// Its approval's project: probe grants are never sent to the notifier (R84).
    pub project_id: ProjectId,
    pub remaining_uses: u32,
    pub expires_at: TimestampMs,
    /// When the store created it: the sweeper's first tick compares it with the wall clock
    /// (APR-018).
    pub created_at: TimestampMs,
    /// A consume is being written; invisible to lookups until it commits or is restored.
    pub pending_write: bool,
}

impl GrantEntry {
    fn usable(&self, now: TimestampMs) -> bool {
        !self.pending_write && self.remaining_uses > 0 && self.expires_at > now
    }

    fn as_ref(&self, key: GrantKey) -> GrantRef {
        GrantRef {
            id: self.id,
            key,
            scope: self.scope,
            step_up: self.step_up,
            required_approvals: self.required_approvals,
        }
    }
}

type Shard = HashMap<GrantKey, Vec<GrantEntry>>;

/// The sharded index.
pub(crate) struct GrantIndex {
    shards: [Mutex<Shard>; SHARDS],
}

impl Default for GrantIndex {
    fn default() -> Self {
        Self {
            shards: std::array::from_fn(|_| Mutex::new(HashMap::new())),
        }
    }
}

fn shard_of(key: &GrantKey) -> usize {
    usize::from(key.grant_hash.as_bytes()[0]) % SHARDS
}

impl GrantIndex {
    fn lock(&self, i: usize) -> MutexGuard<'_, Shard> {
        // `i` is always `< SHARDS` (`shard_of`, or a loop over `0..SHARDS`).
        let [first, ..] = &self.shards;
        self.shards
            .get(i)
            .unwrap_or(first)
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// The first usable grant for `key` that `keep` accepts, with a use left after the uses
    /// `taken` already holds from it (design/03 §3.4); `taken` may name a grant once per use.
    pub(crate) fn lookup(
        &self,
        key: &GrantKey,
        now: TimestampMs,
        taken: &[GrantId],
        keep: impl Fn(&GrantRef) -> bool,
    ) -> Option<GrantRef> {
        let shard = self.lock(shard_of(key));
        let entries = shard.get(key)?;
        let held = |id: GrantId| taken.iter().filter(|t| **t == id).count();
        entries
            .iter()
            .filter(|e| {
                e.usable(now) && usize::try_from(e.remaining_uses).is_ok_and(|n| n > held(e.id))
            })
            .map(|e| e.as_ref(*key))
            .find(|g| keep(g))
    }

    /// Adds a grant of approval `a` the store committed (rebuild, or M05b's decide after
    /// `Approved`). Only an active grant with uses left is indexed; a grant already indexed is
    /// left as it is.
    pub(crate) fn insert(&self, g: &Grant, a: &Approval) {
        if g.state != GrantState::Active || g.remaining_uses == 0 || g.approval_id != a.id {
            return;
        }
        let key = GrantKey {
            agent_id: g.agent_id,
            generation: g.generation,
            grant_hash: g.grant_hash,
        };
        let mut shard = self.lock(shard_of(&key));
        let entries = shard.entry(key).or_default();
        if entries.iter().all(|e| e.id != g.id) {
            entries.push(GrantEntry {
                id: g.id,
                approval_id: g.approval_id,
                scope: g.scope,
                step_up: a.step_up,
                required_approvals: a.required_approvals,
                project_id: a.project_id,
                remaining_uses: g.remaining_uses,
                expires_at: g.expires_at,
                created_at: g.created_at,
                pending_write: false,
            });
        }
    }

    /// Removes grants the store expired or revoked (sweeper, stop, supersede, rebase). Removing
    /// first and writing second is also safe: a removed grant is simply not found (fail closed).
    pub(crate) fn remove(&self, ids: &[GrantId]) {
        self.retain(|_, e| !ids.contains(&e.id));
    }

    /// Removes the grants of `agent` of generations before `before` (every generation when
    /// `None`); for M05b's supersede and agent removal and M05d's stop.
    pub(crate) fn remove_agent(&self, agent: AgentId, before: Option<Generation>) {
        self.retain(|k, _| k.agent_id != agent || before.is_some_and(|g| k.generation >= g));
    }

    /// Every indexed grant (rebuild comparisons, rebase).
    pub(crate) fn snapshot(&self) -> Vec<(GrantKey, GrantEntry)> {
        let mut out = Vec::new();
        for i in 0..SHARDS {
            let shard = self.lock(i);
            for (k, entries) in shard.iter() {
                out.extend(entries.iter().map(|e| (*k, *e)));
            }
        }
        out.sort_by_key(|(_, e)| e.id);
        out
    }

    pub(crate) fn clear(&self) {
        self.retain(|_, _| false);
    }

    fn retain(&self, keep: impl Fn(&GrantKey, &GrantEntry) -> bool) {
        for i in 0..SHARDS {
            let mut shard = self.lock(i);
            shard.retain(|k, entries| {
                entries.retain(|e| keep(k, e));
                !entries.is_empty()
            });
        }
    }

    /// Re-checks and provisionally decrements every grant, all or none; `None` when any is no
    /// longer usable for its number of uses (a concurrent retry consumed it, or it expired).
    /// Shards are locked in ascending index, so concurrent consumes cannot deadlock.
    fn reserve(&self, grants: &[GrantRef], now: TimestampMs) -> Option<Reservation> {
        let mut uses: BTreeMap<GrantId, (GrantKey, u32)> = BTreeMap::new();
        for g in grants {
            uses.entry(g.id).or_insert((g.key, 0)).1 += 1;
        }
        let mut order: Vec<usize> = uses.values().map(|(k, _)| shard_of(k)).collect();
        order.sort_unstable();
        order.dedup();
        let mut locked: BTreeMap<usize, MutexGuard<'_, Shard>> =
            order.into_iter().map(|i| (i, self.lock(i))).collect();
        let usable = uses.iter().all(|(id, (key, n))| {
            let entry = locked
                .get(&shard_of(key))
                .and_then(|s| s.get(key))
                .and_then(|es| es.iter().find(|e| e.id == *id));
            entry.is_some_and(|e| e.usable(now) && e.remaining_uses >= *n)
        });
        if !usable {
            return None;
        }
        let mut items = Vec::with_capacity(grants.len());
        for (id, (key, n)) in &uses {
            let entries = locked.get_mut(&shard_of(key)).and_then(|s| s.get_mut(key));
            if let Some(e) = entries.and_then(|es| es.iter_mut().find(|e| e.id == *id)) {
                for _ in 0..*n {
                    items.push((*id, e.remaining_uses));
                    let next = grant_next(GrantState::Active, e.remaining_uses, GrantStep::Consume);
                    e.remaining_uses = next.map_or(0, |(_, left)| left);
                }
                e.pending_write = true;
            }
        }
        Some(Reservation {
            uses: uses.into_iter().map(|(id, (k, n))| (id, k, n)).collect(),
            items,
        })
    }

    /// The store committed: clears `pending_write` and drops exhausted grants. Only the
    /// reservation's own entries (still `pending_write`) change; an entry indexed again by a
    /// rebuild meanwhile is left alone. The flag is false when one of the reservation's grants
    /// left the index while its write was in flight (revoked by a sweep, rebase, stop or
    /// supersede): the call must not use it.
    fn commit(&self, r: &Reservation) -> (Vec<Consumed>, bool) {
        let mut out = Vec::with_capacity(r.uses.len());
        let mut whole = true;
        for (id, key, _) in &r.uses {
            let mut shard = self.lock(shard_of(key));
            let mut found = false;
            if let Some(entries) = shard.get_mut(key) {
                let mine = entries
                    .iter_mut()
                    .filter(|e| e.id == *id && e.pending_write);
                for e in mine {
                    found = true;
                    e.pending_write = false;
                    out.push(Consumed {
                        grant: e.id,
                        approval: e.approval_id,
                        remaining: e.remaining_uses,
                        project: e.project_id,
                    });
                }
                // A sibling another consume has reserved to 0 stays until that consume ends.
                entries.retain(|e| e.remaining_uses > 0 || e.pending_write);
                if entries.is_empty() {
                    shard.remove(key);
                }
            }
            whole &= found;
        }
        (out, whole)
    }

    /// The store failed: gives back the uses and makes the grants visible again.
    fn restore(&self, r: &Reservation) {
        for (id, key, n) in &r.uses {
            let mut shard = self.lock(shard_of(key));
            let entries = shard.get_mut(key);
            let mine =
                entries.and_then(|es| es.iter_mut().find(|e| e.id == *id && e.pending_write));
            if let Some(e) = mine {
                e.remaining_uses = e.remaining_uses.saturating_add(*n);
                e.pending_write = false;
            }
        }
    }

    /// The store answered `Conflict`: the index disagrees with it (concurrent consumes never
    /// conflict, `pending_write` keeps them apart), so the reserved grants are dropped rather than
    /// restored; a stale grant must not hide a newer one for the same call.
    fn forget(&self, r: &Reservation) {
        self.retain(|_, e| !(e.pending_write && r.uses.iter().any(|(id, _, _)| *id == e.id)));
    }

    /// Applies the store's answer to a reservation: the uses the store took, and whether the
    /// store committed them with every grant still indexed (`Some(true)`, the call may go
    /// ahead), committed them while a grant left the index (`Some(false)`, spent and unusable),
    /// or refused them (`None`, nothing consumed).
    fn settle(
        &self,
        r: &Reservation,
        row: Result<ConsumeRow, StoreError>,
    ) -> Result<(Vec<Consumed>, Option<bool>), StoreError> {
        match row {
            Ok(ConsumeRow::Ok) => {
                let (consumed, whole) = self.commit(r);
                Ok((consumed, Some(whole)))
            }
            Ok(ConsumeRow::Conflict) => {
                self.forget(r);
                Ok((Vec::new(), None))
            }
            Err(e) => {
                self.restore(r);
                Err(e)
            }
        }
    }
}

/// The uses taken from the index: per grant its key and count, and the store's items (one per
/// use, each with the remaining uses the store must find before that decrement).
struct Reservation {
    uses: Vec<(GrantId, GrantKey, u32)>,
    items: Vec<(GrantId, u32)>,
}

/// One committed use, for `GrantConsumed`.
struct Consumed {
    grant: GrantId,
    approval: ApprovalId,
    remaining: u32,
    project: ProjectId,
}

impl Consumed {
    fn event(&self) -> ApprovalEvent {
        ApprovalEvent::GrantConsumed {
            grant: self.grant,
            approval: self.approval,
            remaining: self.remaining,
        }
    }
}

impl ApprovalBook {
    /// The first active, unexpired, unspent grant for `key` (design/03 §3.4).
    pub fn lookup_grant(&self, key: &GrantKey, now: TimestampMs) -> Option<GrantRef> {
        self.grants.lookup(key, now, &[], |_| true)
    }

    /// As [`Self::lookup_grant`], skipping the uses `taken` already holds: one per entry, so a
    /// batch with two identical calls finds a distinct single-use grant for each (ENF-012),
    /// while a run grant with uses left can serve both. Only grants `keep` accepts are found,
    /// so a grant the caller may not use never hides one it may (R72, R83).
    pub fn lookup_grant_excluding(
        &self,
        key: &GrantKey,
        now: TimestampMs,
        taken: &[GrantId],
        keep: impl Fn(&GrantRef) -> bool,
    ) -> Option<GrantRef> {
        self.grants.lookup(key, now, taken, keep)
    }

    /// Consumes every grant atomically, all or none (ENF-007, ENF-017): `LostRace` when another
    /// call used one first, one expired, or the store disagrees, and nothing is consumed;
    /// `Revoked` when the store committed every use but one grant was revoked while the consume
    /// was written (the uses are spent, and the call must not use them, which fails closed);
    /// `Err` (the gate answers `arc_fail_store`) when the store fails or the book is not rebuilt
    /// yet, and nothing is consumed either.
    pub async fn consume_all(
        &self,
        grants: &[GrantRef],
        by: DecisionId,
        now: TimestampMs,
    ) -> Result<ConsumeOutcome, BookError> {
        if grants.is_empty() || !self.is_ready() {
            return Err(BookError::Internal);
        }
        let Some(reservation) = self.grants.reserve(grants, now) else {
            return Ok(ConsumeOutcome::LostRace);
        };
        let index = Arc::clone(&self.grants);
        let repo = Arc::clone(&self.deps.grant_repo);
        let publisher = self.publisher.clone();
        let probe = self.probe_project();
        let (answer, answered) = oneshot::channel();
        tokio::spawn(async move {
            let row = repo.consume_many(&reservation.items, by, now).await;
            let settled = index.settle(&reservation, row);
            let consumed = match &settled {
                Ok((c, _)) => c.iter().map(|c| (c.event(), c.project)).collect(),
                Err(_) => Vec::new(),
            };
            // Answer first: the notifier is never on the gate's hot path (design/02 §4.4).
            let _ = answer.send(settled.map(|(_, whole)| whole));
            for (ev, project) in consumed {
                publisher.publish(ev, probe != Some(project));
            }
        });
        let ids = || grants.iter().map(|g| g.id).collect();
        match answered.await {
            Ok(Ok(Some(true))) => Ok(ConsumeOutcome::Consumed(ids())),
            Ok(Ok(Some(false))) => Ok(ConsumeOutcome::Revoked(ids())),
            Ok(Ok(None)) => Ok(ConsumeOutcome::LostRace),
            Ok(Err(e)) => Err(e.into()),
            // The task panicked: its grants stay hidden (`pending_write`), which fails closed.
            Err(_) => Err(BookError::Internal),
        }
    }
}

#[cfg(test)]
#[path = "grants_tests.rs"]
mod tests;
