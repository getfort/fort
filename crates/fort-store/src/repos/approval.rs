//! Approvals, grants, step-up challenges and stops (design/03 §2.3).

use async_trait::async_trait;
use fort_core::approval::{
    Approval, ApprovalDecisionRecord, ChallengeState, Grant, GrantKey, RefusalReason, SlackRef,
    StepUpChallenge, StepUpFailure, StopRecord,
};
use fort_core::ledger::LedgerDraft;
use fort_core::{
    AgentId, ApprovalId, ChallengeId, DecisionId, Generation, GrantId, ProjectId, StopId,
};

use crate::error::StoreError;
use crate::types::{
    ApprovalFilter, ConsumeRow, DecideRow, DecisionUnit, EngageRow, OpenRow, Page, PageOf,
    ReleaseUnit, StopUnit, TimestampMs,
};

/// `approvals`, `approval_decisions` (design/03 §2.3).
#[async_trait]
pub trait ApprovalRepo: Send + Sync {
    /// ✉ Inserts a pending approval with `outbox`; a pending one for the same
    /// `(agent, generation, grant_hash)` is `Existing` and nothing is written (ENF-008). It does
    /// not check stops (the gate does; `decide_and_grant` refuses a stopped agent's approval).
    async fn open(&self, a: &Approval, outbox: &[LedgerDraft]) -> Result<OpenRow, StoreError>;
    /// ✉ One decision (APR-006), checked in this order; every refusal writes nothing, and a
    /// missing approval is `NotFound`:
    /// 1. The unit agrees with itself, else `Constraint`: `challenge_id` and `binding_digest`
    ///    both `Some` or both `None` (`decision_binding_digest`, R98); `via = Oidc` iff a
    ///    challenge (`decision_via_challenge`); `decided_by` is `principal:<principal_id>`, or
    ///    `system` with no principal for `via = Probe` (`decision_actor`); an approve carries a
    ///    grant whose approval, agent, generation and `grant_hash` are the approval row's and
    ///    whose scope is `u.scope`, a deny none (`decision_grant`); `u.void` is empty unless
    ///    an approve, distinct and never the decider (`decision_void`).
    /// 2. R71: `via = Probe` only on an approval of project `fort-probe` and only as approve,
    ///    run, no challenge, on `required_approvals = 1` (R113) (else `NotProbe`); any other
    ///    `via` never on one (else `ProbeOnly`).
    /// 3. The approval is `pending` (`NotPending`), `expires_at > now` (`Expired`), no active
    ///    stop covers its agent (`Stopped`), and the agent's `policy_apply_id` is still
    ///    `u.expected_policy_apply`, for a deny too (`PolicyApplyMoved`, APR-003 rule a).
    /// 4. On the OIDC path the challenge → `completed`, `consumed_at = now`, where its id,
    ///    `approval_id`, `principal_id`, `decision` and `grant_scope` match `u`, it is
    ///    `waiting`, unconsumed, `binding_digest = u.binding_digest` and `expires_at > now`;
    ///    0 rows is `ChallengeMismatch` (R103).
    /// 5. A second decision by the same decider, voided or not, is `AlreadyDecided`; a reused
    ///    `step_up_ref` is `Constraint("approval_decisions_step_up")`.
    /// 6. R111: an approve whose scope differs from an earlier approve's, voided or not, is
    ///    `ScopeMismatch` (the first approve fixes the scope).
    ///
    /// Then it inserts the decision with the `policy_apply_id` step 3 verified. A deny closes
    /// the approval `denied` (APR-024). An approve counts the approves not voided; when they
    /// reach `required_approvals` it first voids (R116, APR-022) each approve `u.void` lists
    /// (a listed principal with no approve is `Constraint("decision_void")`) and each other
    /// approve whose stored `policy_apply_id` is not the agent's current one (identities, never
    /// timestamps; reason `policy_changed`), then counts again. Still at quorum: it inserts
    /// `u.grant` and closes the approval `approved`; else `Recorded { have, need }`, no grant.
    /// It writes from `u.outbox` only `approval_decision_recorded` below the quorum, and every
    /// other draft otherwise (`grant_created` only with a grant) (R112, LED-006), then one
    /// `approval_decision_voided` (actor System, the agent's stream) per voided approve.
    async fn decide_and_grant(&self, u: &DecisionUnit) -> Result<DecideRow, StoreError>;
    /// ✉ Up to `limit` pending approvals past `expires_at` → `expired`.
    async fn expire_due(&self, now: TimestampMs, limit: u32)
    -> Result<Vec<ApprovalId>, StoreError>;
    /// ✉ The agent's pending approvals (of generations before `before_gen`, or all) →
    /// `refused(r)`; their active grants → revoked; their waiting challenges → failed.
    async fn refuse_for_agent(
        &self,
        a: AgentId,
        before_gen: Option<Generation>,
        r: RefusalReason,
        now: TimestampMs,
    ) -> Result<Vec<ApprovalId>, StoreError>;
    /// ✉ The listed pending approvals → `refused(r)`; the listed active grants, and the active
    /// grants of the listed approvals (one approved meanwhile), → revoked; each conditional on
    /// its state; rows already final are skipped and not returned (R72).
    async fn refuse_and_revoke(
        &self,
        approvals: &[ApprovalId],
        grants: &[GrantId],
        r: RefusalReason,
        now: TimestampMs,
    ) -> Result<(Vec<ApprovalId>, Vec<GrantId>), StoreError>;
    /// Records the posted Slack card.
    async fn set_slack_ref(&self, id: ApprovalId, r: &SlackRef) -> Result<(), StoreError>;
    /// Every pending approval (the book's rebuild at start).
    async fn load_pending(&self) -> Result<Vec<Approval>, StoreError>;
    /// Calls denied by a human since `since`, with the approval and decision time.
    async fn load_declined_since(
        &self,
        since: TimestampMs,
    ) -> Result<Vec<(GrantKey, ApprovalId, TimestampMs)>, StoreError>;
    /// One approval with its decisions, in the order they were recorded (never by their
    /// wall-clock `at`, which can step back and tie; M23d).
    async fn get(
        &self,
        id: ApprovalId,
    ) -> Result<Option<(Approval, Vec<ApprovalDecisionRecord>)>, StoreError>;
    /// The project of approval `id`, read alone: a metadata-only lookup for authority checks
    /// (M25c, AUTH-017), so no path reads the stored call before the caller's permission is
    /// known. `None` for an unknown approval. A store that cannot answer says `Busy`, and a
    /// caller denies.
    async fn project_of(&self, id: ApprovalId) -> Result<Option<ProjectId>, StoreError> {
        let _ = id;
        Err(StoreError::Busy)
    }
    /// Approvals matching the filter, newest first.
    async fn list(&self, f: &ApprovalFilter, page: Page) -> Result<PageOf<Approval>, StoreError>;
    /// Retention (design/15 §3.2): deletes up to `limit` terminal approvals whose `decided_at`,
    /// or else `expires_at`, is before `before`, each with its step-up challenges, grant and
    /// decisions, in one transaction; returns how many. An approval whose grant is still
    /// `active` is kept, so a purge never revokes a live grant.
    async fn purge_terminal_before(
        &self,
        before: TimestampMs,
        limit: u32,
    ) -> Result<u64, StoreError>;
}

/// `grants` (design/03 §2.3).
#[async_trait]
pub trait GrantRepo: Send + Sync {
    /// No outbox (the gate's `tool_call_decided` entry records the grants, LED-005). Decrements
    /// each grant `WHERE state = active AND remaining_uses = expected AND expires_at > now`,
    /// all or none; `remaining_uses = 0` → `exhausted`; records `last_used_at` and `by`.
    async fn consume_many(
        &self,
        items: &[(GrantId, u32)],
        by: DecisionId,
        now: TimestampMs,
    ) -> Result<ConsumeRow, StoreError>;
    /// ✉ Up to `limit` active grants past `expires_at` → `expired`.
    async fn expire_due(&self, now: TimestampMs, limit: u32) -> Result<Vec<GrantId>, StoreError>;
    /// Every active, unexpired grant.
    async fn load_active(&self, now: TimestampMs) -> Result<Vec<Grant>, StoreError>;
    /// The grant an approval created, in any state (at most one, `grants_approval`).
    async fn for_approval(&self, id: ApprovalId) -> Result<Option<Grant>, StoreError>;
}

/// `step_up_challenges` (design/03 §2.3, design/05 §2.9). Consumption is part of
/// `ApprovalRepo::decide_and_grant`.
///
/// Evidence (design/03 §6.2, LED-017): each state change of a challenge writes exactly one
/// outbox entry in the same transaction, on its approval's agent stream with the challenger as
/// actor ([`crate::types::step_up_started`], [`crate::types::step_up_failed`]): `create` writes
/// `step_up_started`; `fail`, `cancel`, `abandon_waiting` and the stop and refusal paths write
/// `step_up_failed` with their cause. A refused write writes nothing; completion inside
/// `decide_and_grant` is recorded by its `approval_decided`.
#[async_trait]
pub trait StepUpRepo: Send + Sync {
    /// ✉ Inserts a waiting challenge; with `max_open` (`approvals.max_open_challenges_per_principal`)
    /// already waiting for the principal and unexpired at `c.created_at` it is
    /// `Constraint("step_up_open")`. Expired waiting challenges do not count (APR-019; until a
    /// sweep marks them `failed(expired)`, they would otherwise lock the principal out).
    async fn create(&self, c: &StepUpChallenge, max_open: u32) -> Result<(), StoreError>;
    /// One challenge.
    async fn get(&self, id: ChallengeId) -> Result<Option<StepUpChallenge>, StoreError>;
    /// ✉ A waiting challenge → `failed(f)` (else `Conflict`).
    async fn fail(
        &self,
        id: ChallengeId,
        f: StepUpFailure,
        now: TimestampMs,
    ) -> Result<(), StoreError>;
    /// ✉ A waiting challenge → `cancelled`, returning `Cancelled`; any other state is returned
    /// unchanged and nothing is written. An unknown id is `NotFound`.
    async fn cancel(&self, id: ChallengeId, now: TimestampMs)
    -> Result<ChallengeState, StoreError>;
    /// ✉ Every waiting challenge → `abandoned` (start-up); returns how many.
    async fn abandon_waiting(&self, now: TimestampMs) -> Result<u32, StoreError>;
    /// ✉ Up to `limit` waiting challenges with `expires_at <= now` → `failed(expired)`, each
    /// with its `step_up_failed { cause: expired }`, all in one transaction; returns their ids,
    /// earliest expiry first (the sweeper, design/03 §3.10).
    async fn expire_due(
        &self,
        now: TimestampMs,
        limit: u32,
    ) -> Result<Vec<ChallengeId>, StoreError>;
    /// Retention: deletes up to `limit` challenges that are not `waiting` and were created
    /// before `before`; returns how many.
    async fn purge_finished_before(
        &self,
        before: TimestampMs,
        limit: u32,
    ) -> Result<u64, StoreError>;
}

/// `stops` (design/03 §2.3).
#[async_trait]
pub trait StopRepo: Send + Sync {
    /// ✉ Engages a stop (see [`StopUnit`]).
    async fn engage(&self, u: &StopUnit) -> Result<EngageRow, StoreError>;
    /// ✉ Releases a stop (see [`ReleaseUnit`]).
    async fn release(&self, u: &ReleaseUnit) -> Result<(), StoreError>;
    /// Every active stop.
    async fn load_active(&self) -> Result<Vec<StopRecord>, StoreError>;
    /// Whether stop `id` was ever written (active or released): a stop taken in memory whose row
    /// never committed, then lost to a restart, is `false` (M08h2, gate 3 round 3). A store that
    /// keeps no stop history answers `Busy`, so a caller treats the answer as unknown.
    async fn exists(&self, id: StopId) -> Result<bool, StoreError> {
        let _ = id;
        Err(StoreError::Busy)
    }
}
