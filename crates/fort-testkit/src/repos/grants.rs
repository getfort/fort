//! `GrantRepo` and `StepUpRepo`.

use async_trait::async_trait;
use fort_core::approval::{ChallengeState, Grant, GrantState, StepUpChallenge, StepUpFailure};
use fort_core::ledger::payload::StepUpCause;
use fort_core::{ApprovalId, ChallengeId, DecisionId, GrantId};
use fort_store::StoreError;
use fort_store::repos::{GrantRepo, StepUpRepo};
use fort_store::types::{
    Challenger, ConsumeRow, TimestampMs, step_up_cause, step_up_failed, step_up_started,
};

use super::drafts::grant_expired;
use super::{FakeStore, State};

impl State {
    /// A waiting challenge → `state` (with `failure`), with its `step_up_failed{cause}`; `false`
    /// (nothing written) when it was not waiting.
    pub(crate) fn end_challenge(
        &mut self,
        id: ChallengeId,
        state: ChallengeState,
        failure: Option<StepUpFailure>,
        cause: StepUpCause,
        now: TimestampMs,
    ) -> Result<bool, StoreError> {
        let Some(c) = self.challenges.get_mut(&id) else {
            return Ok(false);
        };
        if c.state != ChallengeState::Waiting {
            return Ok(false);
        }
        c.state = state;
        c.failure = failure;
        let (approval, who) = (c.approval_id, Challenger::of(c));
        let agent = self
            .approvals
            .get(&approval)
            .ok_or(StoreError::Corrupt)?
            .agent_id;
        let draft = step_up_failed(id, approval, agent, who, cause, now)?;
        self.outbox([draft]);
        Ok(true)
    }

    /// All or none: `None` (nothing changed) when any grant is not active, not at its expected
    /// uses or expired (design/02, the stale-grant backstop).
    fn consume(&mut self, items: &[(GrantId, u32)], now: TimestampMs) -> Option<()> {
        let mut next = self.grants.clone();
        for (id, expected) in items {
            let g = next.get_mut(id)?;
            if g.state != GrantState::Active || g.remaining_uses != *expected || g.expires_at <= now
            {
                return None;
            }
            g.remaining_uses = g.remaining_uses.checked_sub(1)?;
            if g.remaining_uses == 0 {
                g.state = GrantState::Exhausted;
            }
            g.last_used_at = Some(now);
        }
        self.grants = next;
        Some(())
    }

    fn expire_grants(&mut self, now: TimestampMs, limit: u32) -> Result<Vec<GrantId>, StoreError> {
        let due: Vec<GrantId> = self
            .grants
            .values()
            .filter(|g| g.state == GrantState::Active && g.expires_at <= now)
            .map(|g| g.id)
            .take(usize::try_from(limit).unwrap_or(usize::MAX))
            .collect();
        for id in &due {
            if let Some(g) = self.grants.get_mut(id) {
                g.state = GrantState::Expired;
                let draft = grant_expired(g, now)?;
                self.outbox([draft]);
            }
        }
        Ok(due)
    }
}

#[async_trait]
impl GrantRepo for FakeStore {
    async fn consume_many(
        &self,
        items: &[(GrantId, u32)],
        _by: DecisionId,
        now: TimestampMs,
    ) -> Result<ConsumeRow, StoreError> {
        self.write(|s| {
            Ok(match s.consume(items, now) {
                Some(()) => ConsumeRow::Ok,
                None => ConsumeRow::Conflict,
            })
        })
    }

    async fn expire_due(&self, now: TimestampMs, limit: u32) -> Result<Vec<GrantId>, StoreError> {
        self.write(|s| s.expire_grants(now, limit))
    }

    async fn load_active(&self, now: TimestampMs) -> Result<Vec<Grant>, StoreError> {
        self.read(|s| {
            Ok(s.grants
                .values()
                .filter(|g| g.state == GrantState::Active && g.expires_at > now)
                .cloned()
                .collect())
        })
    }

    async fn for_approval(&self, id: ApprovalId) -> Result<Option<Grant>, StoreError> {
        self.read(|s| Ok(s.grants.values().find(|g| g.approval_id == id).cloned()))
    }
}

#[async_trait]
impl StepUpRepo for FakeStore {
    async fn create(&self, c: &StepUpChallenge, max_open: u32) -> Result<(), StoreError> {
        self.write(|s| {
            s.local_challenge(c)?;
            let open = s
                .challenges
                .values()
                .filter(|x| {
                    x.principal_id == c.principal_id
                        && x.state == ChallengeState::Waiting
                        && x.expires_at > c.created_at
                })
                .count();
            if open >= usize::try_from(max_open).unwrap_or(usize::MAX) {
                return Err(StoreError::Constraint("step_up_open"));
            }
            if s.challenges.contains_key(&c.id) {
                return Err(StoreError::Constraint("step_up_challenges_pkey"));
            }
            if !s.approvals.contains_key(&c.approval_id) {
                return Err(StoreError::Constraint("step_up_challenges_approval"));
            }
            if !s.principals.contains_key(&c.principal_id) {
                return Err(StoreError::Constraint("step_up_challenges_principal"));
            }
            if c.expires_at <= c.created_at {
                return Err(StoreError::Constraint("step_up_challenges_expiry"));
            }
            let agent = s
                .approvals
                .get(&c.approval_id)
                .ok_or(StoreError::Corrupt)?
                .agent_id;
            let draft = step_up_started(c, agent)?;
            s.challenges.insert(c.id, c.clone());
            s.outbox([draft]);
            Ok(())
        })
    }

    async fn get(&self, id: ChallengeId) -> Result<Option<StepUpChallenge>, StoreError> {
        self.read(|s| Ok(s.challenges.get(&id).cloned()))
    }

    async fn fail(
        &self,
        id: ChallengeId,
        f: StepUpFailure,
        now: TimestampMs,
    ) -> Result<(), StoreError> {
        self.write(|s| {
            if !s.challenges.contains_key(&id) {
                return Err(StoreError::NotFound);
            }
            let state = ChallengeState::Failed;
            if s.end_challenge(id, state, Some(f), step_up_cause(f), now)? {
                Ok(())
            } else {
                Err(StoreError::Conflict)
            }
        })
    }

    async fn cancel(
        &self,
        id: ChallengeId,
        now: TimestampMs,
    ) -> Result<ChallengeState, StoreError> {
        self.write(|s| {
            let state = ChallengeState::Cancelled;
            if s.end_challenge(id, state, None, StepUpCause::Cancelled, now)? {
                return Ok(state);
            }
            s.challenges
                .get(&id)
                .map(|c| c.state)
                .ok_or(StoreError::NotFound)
        })
    }

    async fn abandon_waiting(&self, now: TimestampMs) -> Result<u32, StoreError> {
        self.write(|s| {
            let waiting: Vec<ChallengeId> = s
                .challenges
                .values()
                .filter(|c| c.state == ChallengeState::Waiting)
                .map(|c| c.id)
                .collect();
            let mut n = 0u32;
            for id in waiting {
                let state = ChallengeState::Abandoned;
                if s.end_challenge(id, state, None, StepUpCause::Abandoned, now)? {
                    n = n.saturating_add(1);
                }
            }
            Ok(n)
        })
    }

    async fn expire_due(
        &self,
        now: TimestampMs,
        limit: u32,
    ) -> Result<Vec<ChallengeId>, StoreError> {
        self.write(|s| {
            let mut due: Vec<(TimestampMs, ChallengeId)> = s
                .challenges
                .values()
                .filter(|c| c.state == ChallengeState::Waiting && c.expires_at <= now)
                .map(|c| (c.expires_at, c.id))
                .collect();
            due.sort();
            let mut ended = Vec::new();
            for (_, id) in due.into_iter().take(limit as usize) {
                let (state, failed) = (ChallengeState::Failed, Some(StepUpFailure::Expired));
                if s.end_challenge(id, state, failed, StepUpCause::Expired, now)? {
                    ended.push(id);
                }
            }
            Ok(ended)
        })
    }

    async fn purge_finished_before(
        &self,
        before: TimestampMs,
        limit: u32,
    ) -> Result<u64, StoreError> {
        self.write(|s| {
            let doomed: Vec<ChallengeId> = s
                .challenges
                .values()
                .filter(|c| c.state != ChallengeState::Waiting && c.created_at < before)
                .map(|c| c.id)
                .take(usize::try_from(limit).unwrap_or(usize::MAX))
                .collect();
            s.challenges.retain(|id, _| !doomed.contains(id));
            Ok(u64::try_from(doomed.len()).unwrap_or(u64::MAX))
        })
    }
}
