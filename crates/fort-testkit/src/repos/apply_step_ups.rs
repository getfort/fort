//! `ApplyStepUpRepo` over the fake state: the rules are `fort_store::types::ApplyStepUp`'s, as in
//! the SQLite repo; this file only keeps the rows.

use std::time::Duration;

use async_trait::async_trait;
use fort_core::approval::{ChallengeState, StepUpFailure};
use fort_core::identity::PrincipalKind;
use fort_core::runtime::ApplyId;
use fort_core::stepup::{ApplyPurpose, StepUpProof};
use fort_core::{ActorRef, ChallengeId};
use fort_store::StoreError;
use fort_store::repos::ApplyStepUpRepo;
use fort_store::types::{ApplyKey, ApplyStepUp, LocalAccountState, TimestampMs};

use super::{FakeStore, State};

impl State {
    /// What a row's own method needs to still hold, as the SQLite repo reads it in the
    /// transaction: the method and epoch agree; a local row needs its approver enabled and
    /// active at its epoch (else `refusal`); any other row's approver is not a local user.
    pub(super) fn apply_local_holds(
        &self,
        row: &ApplyStepUp,
        refusal: StoreError,
    ) -> Result<(), StoreError> {
        row.verify_local()?;
        let principal = self.principals.get(&row.principal_id);
        let Some(epoch) = row.local_credential_epoch else {
            return if principal.is_some_and(|p| p.kind == PrincipalKind::LocalUser) {
                Err(StoreError::Constraint("local_method_required"))
            } else {
                Ok(())
            };
        };
        let ok = principal.is_some_and(|p| {
            p.kind == PrincipalKind::LocalUser
                && p.disabled_at.is_none()
                && self.local_accounts.get(&row.principal_id).is_some_and(|a| {
                    a.credential_epoch == epoch
                        && a.state == LocalAccountState::Active
                        && a.person.is_some()
                })
        });
        if ok { Ok(()) } else { Err(refusal) }
    }

    /// A waiting row → `state`; `false` when it was not waiting.
    fn end_apply_step_up(
        &mut self,
        id: ChallengeId,
        state: ChallengeState,
        failure: Option<StepUpFailure>,
    ) -> bool {
        match self.apply_step_ups.get_mut(&id) {
            Some(r) if r.state == ChallengeState::Waiting => {
                r.state = state;
                r.failure = failure;
                true
            }
            _ => false,
        }
    }
}

impl FakeStore {
    /// Test hook: changes a stored apply step-up row in place, as raw SQL would, so a test can
    /// tamper with a bound column or the snapshot (AUTH-019). `false` when `id` is unknown.
    pub fn tamper_apply_step_up(&self, id: ChallengeId, f: impl FnOnce(&mut ApplyStepUp)) -> bool {
        self.write_unfaulted(|s| Ok(s.apply_step_ups.get_mut(&id).map(f).is_some()))
            .unwrap_or(false)
    }
}

#[async_trait]
impl ApplyStepUpRepo for FakeStore {
    async fn create(&self, c: &ApplyStepUp, max_open: u32) -> Result<(), StoreError> {
        self.write(|s| {
            let open = s
                .apply_step_ups
                .values()
                .filter(|x| {
                    x.challenger == c.challenger
                        && x.state == ChallengeState::Waiting
                        && x.expires_at > c.created_at
                })
                .count();
            let waiting = c.state == ChallengeState::Waiting
                && c.failure.is_none()
                && c.evidence.is_none()
                && c.completed_at.is_none()
                && c.consumed_at.is_none();
            let checks: [(bool, &'static str); 7] = [
                (
                    open < usize::try_from(max_open).unwrap_or(usize::MAX),
                    "step_up_open",
                ),
                (!s.apply_step_ups.contains_key(&c.id), "apply_step_ups_pkey"),
                (
                    s.principals.contains_key(&c.principal_id),
                    "apply_step_ups_principal",
                ),
                (c.expires_at > c.created_at, "apply_step_ups_expiry"),
                (waiting, "apply_step_ups_state"),
                (c.verify_binding().is_ok(), "binding_mismatch"),
                (c.verify_local().is_ok(), "local_apply_epoch"),
            ];
            if let Some((_, name)) = checks.into_iter().find(|(ok, _)| !ok) {
                return Err(StoreError::Constraint(name));
            }
            s.apply_local_holds(c, StoreError::Conflict)?;
            s.apply_step_ups.insert(c.id, c.clone());
            Ok(())
        })
    }

    async fn open_count(&self, challenger: &ActorRef, now: TimestampMs) -> Result<u32, StoreError> {
        self.read(|s| {
            let n = s
                .apply_step_ups
                .values()
                .filter(|x| {
                    &x.challenger == challenger
                        && x.state == ChallengeState::Waiting
                        && x.expires_at > now
                })
                .count();
            u32::try_from(n).map_err(|_| StoreError::Corrupt)
        })
    }

    async fn get(&self, id: ChallengeId) -> Result<Option<ApplyStepUp>, StoreError> {
        self.read(|s| Ok(s.apply_step_ups.get(&id).cloned()))
    }

    async fn fail(
        &self,
        id: ChallengeId,
        f: StepUpFailure,
        _now: TimestampMs,
    ) -> Result<(), StoreError> {
        self.write(|s| {
            if !s.apply_step_ups.contains_key(&id) {
                return Err(StoreError::NotFound);
            }
            if s.end_apply_step_up(id, ChallengeState::Failed, Some(f)) {
                Ok(())
            } else {
                Err(StoreError::Conflict)
            }
        })
    }

    async fn cancel(
        &self,
        id: ChallengeId,
        _now: TimestampMs,
    ) -> Result<ChallengeState, StoreError> {
        self.write(|s| {
            if s.end_apply_step_up(id, ChallengeState::Cancelled, None) {
                return Ok(ChallengeState::Cancelled);
            }
            s.apply_step_ups
                .get(&id)
                .map(|c| c.state)
                .ok_or(StoreError::NotFound)
        })
    }

    async fn abandon_waiting(&self, _now: TimestampMs) -> Result<u32, StoreError> {
        self.write(|s| {
            let mut n = 0u32;
            for r in s.apply_step_ups.values_mut() {
                if r.state == ChallengeState::Waiting {
                    r.state = ChallengeState::Abandoned;
                    r.failure = Some(StepUpFailure::Abandoned);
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
                .apply_step_ups
                .values()
                .filter(|c| c.state == ChallengeState::Waiting && c.expires_at <= now)
                .map(|c| (c.expires_at, c.id))
                .collect();
            due.sort();
            let mut ended = Vec::new();
            for (_, id) in due.into_iter().take(limit as usize) {
                if s.end_apply_step_up(id, ChallengeState::Failed, Some(StepUpFailure::Expired)) {
                    ended.push(id);
                }
            }
            Ok(ended)
        })
    }

    async fn complete(
        &self,
        id: ChallengeId,
        proof: &StepUpProof,
        ttl: Duration,
        now: TimestampMs,
    ) -> Result<ApplyStepUp, StoreError> {
        self.write(|s| {
            let row = s.apply_step_ups.get(&id).ok_or(StoreError::NotFound)?;
            let done = row.completed(proof, ttl, now)?;
            s.apply_local_holds(row, StoreError::Conflict)?;
            if done.purpose == ApplyPurpose::Preapprove {
                s.outbox([done.preapproved_draft()?]);
            }
            s.apply_step_ups.insert(id, done.clone());
            Ok(done)
        })
    }

    async fn find_valid(
        &self,
        key: &ApplyKey,
        now: TimestampMs,
    ) -> Result<Option<ApplyStepUp>, StoreError> {
        self.read(|s| {
            let mut found: Vec<&ApplyStepUp> = s
                .apply_step_ups
                .values()
                .filter(|r| {
                    r.is_valid_at(now)
                        && r.matches(key)
                        && r.verify_binding().is_ok()
                        && s.apply_local_holds(r, StoreError::Conflict).is_ok()
                })
                .collect();
            found.sort_by_key(|r| (r.completed_at, r.id));
            Ok(found.last().map(|r| (*r).clone()))
        })
    }

    async fn consume(
        &self,
        id: ChallengeId,
        key: &ApplyKey,
        by: ApplyId,
        now: TimestampMs,
    ) -> Result<ApplyStepUp, StoreError> {
        self.write(|s| {
            let row = s.apply_step_ups.get(&id).ok_or(StoreError::NotFound)?;
            let done = row.consumed(key, by, now)?;
            s.apply_local_holds(row, StoreError::Constraint("local_epoch"))?;
            s.apply_step_ups.insert(id, done.clone());
            Ok(done)
        })
    }

    async fn purge_finished_before(
        &self,
        before: TimestampMs,
        limit: u32,
    ) -> Result<u64, StoreError> {
        self.write(|s| {
            let mut doomed: Vec<(TimestampMs, ChallengeId)> = s
                .apply_step_ups
                .values()
                .filter(|c| {
                    c.state != ChallengeState::Waiting
                        && c.created_at < before
                        && c.valid_until.unwrap_or(c.expires_at) < before
                })
                .map(|c| (c.created_at, c.id))
                .collect();
            doomed.sort();
            doomed.truncate(usize::try_from(limit).unwrap_or(usize::MAX));
            for (_, id) in &doomed {
                s.apply_step_ups.remove(id);
            }
            Ok(u64::try_from(doomed.len()).unwrap_or(u64::MAX))
        })
    }
}
