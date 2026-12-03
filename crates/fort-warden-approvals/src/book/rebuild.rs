//! Startup rebuild (design/03 §3.4, APR-014): the indices are derived from the store, so a crash
//! between a commit and its index update loses nothing. Runs before the gate binds.

use std::sync::Arc;

use fort_core::TimestampMs;
use fort_core::notify::ApprovalEvent;

use super::{ApprovalBook, BookError, RebuildReport, SweepReport};
use crate::model::ApprovalStep;

/// Rows per `expire_due` call (design/03 §3.10).
const EXPIRE_BATCH: u32 = 500;

impl ApprovalBook {
    /// Startup: loads active grants, pending approvals and declined cooldowns, abandons waiting
    /// step-up challenges, then expires what came due while fortd was down, so nothing stale is
    /// evaluated (APR-014). The indices are replaced, not merged. Until it succeeds, and while
    /// it runs, the book is not ready: opens and consumes fail and no grant is found (fail
    /// closed); on error the indices are left empty and the book stays not ready.
    pub async fn rebuild(&self, now: TimestampMs) -> Result<RebuildReport, BookError> {
        let _one_at_a_time = self.rebuilding.lock().await;
        self.set_ready(false);
        self.clear_indices();
        let rebuilt = self.rebuild_from_store(now).await;
        if rebuilt.is_ok() {
            self.set_ready(true);
        } else {
            self.clear_indices();
        }
        rebuilt
    }

    async fn rebuild_from_store(&self, now: TimestampMs) -> Result<RebuildReport, BookError> {
        let mut report = self.load(now).await?;
        let legacy = self.refuse_legacy(now).await;
        report.pending = report.pending.saturating_sub(legacy);
        self.deps.step_up_repo.abandon_waiting(now).await?;
        // `load_active` already left out expired grants; `load_pending` did not.
        let expired = self.expire_due(now).await?;
        report.pending = report
            .pending
            .saturating_sub(u32::try_from(expired.expired.len()).unwrap_or(u32::MAX));
        Ok(report)
    }

    async fn load(&self, now: TimestampMs) -> Result<RebuildReport, BookError> {
        let repo = &self.deps.approval_repo;
        let mut grants = 0u32;
        for g in self.deps.grant_repo.load_active(now).await? {
            // R83: the gate compares the grant's approval's `step_up` with the current ask.
            let Some((a, _)) = repo.get(g.approval_id).await? else {
                tracing::warn!(grant = %g.id, "active grant without its approval: not indexed");
                continue;
            };
            self.grants.insert(&g, &a);
            grants = grants.saturating_add(1);
        }
        let pending = repo.load_pending().await?;
        let pending_n = u32::try_from(pending.len()).unwrap_or(u32::MAX);
        for a in pending {
            self.pending.insert_loaded(Arc::new(a));
        }
        let cooldown = self.deps.config.declined_cooldown.get();
        let since = now.saturating_sub(cooldown);
        let declined = repo.load_declined_since(since).await?;
        let declined_n = u32::try_from(declined.len()).unwrap_or(u32::MAX);
        for (key, id, at) in declined {
            self.declined.insert(key, id, at, cooldown);
        }
        Ok(RebuildReport {
            pending: pending_n,
            grants,
            declined: declined_n,
        })
    }

    /// The store-side half of a sweep (design/03 §3.10): pending approvals past `expires_at` →
    /// `expired` and active grants past theirs → `expired`, in batches, each removed from the
    /// index after its batch commits; ended cooldowns forgotten. M05b's `sweep` adds the clock
    /// check, notifications and challenge expiry around it.
    pub(crate) async fn expire_due(&self, now: TimestampMs) -> Result<SweepReport, BookError> {
        let mut report = SweepReport::default();
        loop {
            let ids = self
                .deps
                .approval_repo
                .expire_due(now, EXPIRE_BATCH)
                .await?;
            for id in &ids {
                if let Some(a) = self.settle(*id, ApprovalStep::Expire) {
                    self.publish_for(a.project_id, ApprovalEvent::Expired(*id));
                }
            }
            let done = ids.len() < EXPIRE_BATCH as usize;
            report.expired.extend(ids);
            if done {
                break;
            }
        }
        loop {
            let ids = self.deps.grant_repo.expire_due(now, EXPIRE_BATCH).await?;
            self.grants.remove(&ids);
            let done = ids.len() < EXPIRE_BATCH as usize;
            report.grants_expired.extend(ids);
            if done {
                break;
            }
        }
        loop {
            let ids = self.deps.step_up_repo.expire_due(now, EXPIRE_BATCH).await?;
            let done = ids.len() < EXPIRE_BATCH as usize;
            report.step_ups_expired.extend(ids);
            if done {
                break;
            }
        }
        // Anything still indexed past its expiry is no longer pending in the store (the loop
        // above expired every due pending row): an index entry a race left behind. Drop it.
        for id in self.pending.due(now) {
            self.settle(id, ApprovalStep::Expire);
        }
        self.declined.retain_live(now);
        Ok(report)
    }

    fn clear_indices(&self) {
        self.pending.clear();
        self.grants.clear();
        self.declined.clear();
    }

    /// What the indices hold (APR-014 rebuild comparisons): pending approval ids, grants with
    /// their remaining uses, and declined keys, each sorted.
    #[cfg(test)]
    pub(crate) fn index_snapshot(
        &self,
    ) -> (
        Vec<fort_core::ApprovalId>,
        Vec<(fort_core::GrantId, u32)>,
        usize,
    ) {
        let filter = fort_store::types::ApprovalFilter {
            org: fort_core::OrgId::default(),
            project: None,
            agent: None,
            state: None,
        };
        let pending = self
            .pending
            .snapshot(&filter)
            .iter()
            .map(|a| a.id)
            .collect();
        let grants = self
            .grants
            .snapshot()
            .into_iter()
            .map(|(_, e)| (e.id, e.remaining_uses))
            .collect();
        (pending, grants, self.declined.len())
    }
}

#[cfg(test)]
#[path = "rebuild_tests.rs"]
mod tests;
