//! `apply_step_ups` (design/03 §3.18, AUTH-019): the human step-up for an apply that widens.

use std::time::Duration;

use async_trait::async_trait;
use fort_core::approval::{ChallengeState, StepUpFailure};
use fort_core::runtime::ApplyId;
use fort_core::stepup::StepUpProof;
use fort_core::{ActorRef, ChallengeId};

use crate::error::StoreError;
use crate::types::{ApplyKey, ApplyStepUp, TimestampMs};

/// Apply step-up challenges and the pre-approvals they become. A refused write writes nothing.
/// No method records a ledger row except `complete` of a pre-approval (`bundle_preapproved`,
/// ✉): an unfinished challenge is not evidence. A row is trusted only after
/// [`ApplyStepUp::verify_binding`].
#[async_trait]
pub trait ApplyStepUpRepo: Send + Sync {
    /// Inserts a waiting challenge; `max_open` already waiting and unexpired for the same
    /// challenger is `Constraint("step_up_open")`. Expired waiting rows do not count.
    async fn create(&self, c: &ApplyStepUp, max_open: u32) -> Result<(), StoreError>;
    /// The challenger's waiting, unexpired challenges at `now`.
    async fn open_count(&self, challenger: &ActorRef, now: TimestampMs) -> Result<u32, StoreError>;
    /// One challenge.
    async fn get(&self, id: ChallengeId) -> Result<Option<ApplyStepUp>, StoreError>;
    /// A waiting challenge → `failed(f)` (else `Conflict`; unknown is `NotFound`).
    async fn fail(
        &self,
        id: ChallengeId,
        f: StepUpFailure,
        now: TimestampMs,
    ) -> Result<(), StoreError>;
    /// A waiting challenge → `cancelled`, returning `Cancelled`; any other state is returned
    /// unchanged and nothing is written. An unknown id is `NotFound`.
    async fn cancel(&self, id: ChallengeId, now: TimestampMs)
    -> Result<ChallengeState, StoreError>;
    /// Every waiting challenge → `abandoned` (start-up); returns how many.
    async fn abandon_waiting(&self, now: TimestampMs) -> Result<u32, StoreError>;
    /// Up to `limit` waiting challenges with `expires_at <= now` → `failed(expired)`, earliest
    /// first (the sweeper).
    async fn expire_due(
        &self,
        now: TimestampMs,
        limit: u32,
    ) -> Result<Vec<ChallengeId>, StoreError>;
    /// ✉ One transaction: a waiting, unexpired, intact challenge → `completed` with the evidence
    /// of `proof`, `completed_at = now` and `valid_until = now + ttl`; for a pre-approval it
    /// also inserts `bundle_preapproved`. Not waiting or expired is `Conflict`; a proof or row
    /// that does not match the binding is `Constraint("binding_mismatch")`.
    async fn complete(
        &self,
        id: ChallengeId,
        proof: &StepUpProof,
        ttl: Duration,
        now: TimestampMs,
    ) -> Result<ApplyStepUp, StoreError>;
    /// The completed, unspent, unexpired, intact row with these bound values (the latest
    /// completed); a row that fails its binding check, or whose local approver is no longer
    /// enabled and active at the row's epoch, is skipped. Used by M08h4.
    ///
    /// The store cannot see an approver's permissions, so a newer row from an approver who
    /// lost a permission can still be returned ahead of an older valid one. The caller's
    /// use-time check then refuses it (`approver_revoked`): the apply is denied, never allowed
    /// by the wrong row, so this costs availability only and fails closed.
    async fn find_valid(
        &self,
        key: &ApplyKey,
        now: TimestampMs,
    ) -> Result<Option<ApplyStepUp>, StoreError>;
    /// Spends row `id` for apply `by`: a conditional update (completed, unspent, unexpired,
    /// intact, bound values equal to `key`). Spent, expired or not completed is `Conflict`;
    /// another binding is `Constraint("binding_mismatch")`; unknown is `NotFound`. Used by M08h4.
    async fn consume(
        &self,
        id: ChallengeId,
        key: &ApplyKey,
        by: ApplyId,
        now: TimestampMs,
    ) -> Result<ApplyStepUp, StoreError>;
    /// Retention: deletes up to `limit` finished rows created before `before` whose proof is
    /// also over (`valid_until`, or `expires_at`, before it); a still-valid proof is never
    /// purged. Returns how many.
    async fn purge_finished_before(
        &self,
        before: TimestampMs,
        limit: u32,
    ) -> Result<u64, StoreError>;
}
