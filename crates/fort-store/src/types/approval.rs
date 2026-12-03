//! Approval, grant and stop units of work (design/03 §2.3, design/15 §2.5.4).

use fort_core::approval::{
    ApprovalState, BindingDigest, Decision, Grant, GrantScope, StepUpVia, StopRecord, VoidReason,
};
use fort_core::ledger::LedgerDraft;
use fort_core::runtime::ApplyId;
use fort_core::{AgentId, ApprovalId, ChallengeId, GrantId, PrincipalId, ProjectId, StopId};

use super::{ActorRef, OrgId, TimestampMs};

/// The result of `ApprovalRepo::open`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[must_use]
pub enum OpenRow {
    /// Inserted, with its outbox rows.
    Created,
    /// A pending approval for the same `(agent, generation, grant_hash)` exists
    /// (`approvals_one_pending`, ENF-008); nothing was written.
    Existing(ApprovalId),
}

/// One decision, written by `ApprovalRepo::decide_and_grant` in one transaction (design/03
/// §2.3, APR-006). The book computes `grant` before the call, so its in-memory insert after the
/// commit uses the same values.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DecisionUnit {
    /// Credential incarnation, present exactly for a local-password decision.
    pub local_credential_epoch: Option<fort_core::local_auth::CredentialEpoch>,
    /// The approval.
    pub approval_id: ApprovalId,
    /// `principal:<id>`, or `system` for the probe (R71).
    pub decided_by: ActorRef,
    /// `None` only for `via = Probe`.
    pub principal_id: Option<PrincipalId>,
    /// How the decision was confirmed.
    pub via: StepUpVia,
    /// Unique per decision (`approval_decisions_step_up`, no proof replay).
    pub step_up_ref: String,
    /// The decision.
    pub decision: Decision,
    /// `Once` for a deny.
    pub scope: GrantScope,
    /// At most 512 characters.
    pub comment: Option<String>,
    /// The challenge consumed on the OIDC path.
    pub challenge_id: Option<ChallengeId>,
    /// `Some` iff `challenge_id` is `Some`; compared with the challenge row in the same
    /// transaction (APR-011, R98). A Some/None mismatch is
    /// `StoreError::Constraint("decision_binding_digest")` and writes nothing.
    pub binding_digest: Option<BindingDigest>,
    /// The grant to insert when the decision approves; `None` for a deny.
    pub grant: Option<Grant>,
    /// The agent's `policy_apply_id` when the book checked APR-003 rule (a); the store
    /// re-checks it in the transaction for an approve (`DecideRow::PolicyApplyMoved`).
    pub expected_policy_apply: Option<ApplyId>,
    /// Earlier approves the book found ineligible as of now (design/03 checks 7–9, APR-022,
    /// R116), each with its reason. Applied only when this approve would reach the quorum, in the
    /// same transaction; empty for a deny. A listed principal without an approve on this approval
    /// is `Constraint("decision_void")`.
    pub void: Vec<(PrincipalId, VoidReason)>,
    /// The decision's facts, written only when it commits and filtered by its outcome (R112):
    /// `approval_decided` (+ `grant_created` with a grant) when it ends the approval,
    /// `approval_decision_recorded` when it is an approve below the quorum. The store adds an
    /// `approval_decision_voided` for each approve it voids.
    pub outbox: Vec<LedgerDraft>,
    /// Now.
    pub now: TimestampMs,
}

/// The result of `ApprovalRepo::decide_and_grant`. Every variant but `Approved`, `Recorded` and
/// `Denied` wrote nothing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[must_use]
pub enum DecideRow {
    /// Local credentials changed or are not active; nothing was written.
    CredentialChanged,
    /// Approved; the grant was inserted.
    Approved {
        /// The new grant.
        grant: GrantId,
    },
    /// An approve recorded below the approval's `required_approvals`; the approval stays pending
    /// and no grant was inserted (APR-023).
    Recorded {
        /// Approves that count, this one included (voided ones excluded, R116).
        have: u8,
        /// The approval's `required_approvals`.
        need: u8,
    },
    /// Denied.
    Denied,
    /// The approval is no longer pending.
    NotPending(ApprovalState),
    /// `expires_at` has passed.
    Expired,
    /// An active stop covers the agent.
    Stopped,
    /// This principal (or the probe) already decided it.
    AlreadyDecided,
    /// The challenge's binding digest differs, or it was consumed or expired (R103).
    ChallengeMismatch,
    /// `via = Probe` on an approval outside project `fort-probe`, or a probe unit that is not
    /// approve and run (R71).
    NotProbe,
    /// Any other `via` on an approval of project `fort-probe` (R71).
    ProbeOnly,
    /// An approve whose agent's `policy_apply_id` moved since the book checked it (APR-003
    /// rule a).
    PolicyApplyMoved,
    /// An approve whose scope differs from the approval's first approve (R111, design/03 §3.15
    /// check 11); the challenge was not consumed.
    ScopeMismatch,
}

/// `ApprovalRepo::list`, newest first.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ApprovalFilter {
    /// The org.
    pub org: OrgId,
    /// Only this project.
    pub project: Option<ProjectId>,
    /// Only this agent.
    pub agent: Option<AgentId>,
    /// Only this state.
    pub state: Option<ApprovalState>,
}

/// The result of `GrantRepo::consume_many`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[must_use]
pub enum ConsumeRow {
    /// Every listed grant was decremented.
    Ok,
    /// At least one grant was not active, not at the expected remaining uses, or expired;
    /// nothing was decremented.
    Conflict,
}

/// `StopRepo::engage`, one transaction (design/03 §2.3): insert the stop (an active stop for the
/// same target is `Constraint("stops_one_active")`, STP-002); `agents.stopped = 1` for every
/// covered agent; covered pending approvals → refused, covered active grants → revoked, covered
/// waiting challenges → failed; `outbox` on the system and agent streams.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StopUnit {
    /// The stop; `released_*` must be `None`.
    pub stop: StopRecord,
    /// The org.
    pub org_id: OrgId,
    /// `stop_applied` on the system and agent streams; the store adds the refusal and
    /// revocation entries of the rows it changes.
    pub outbox: Vec<LedgerDraft>,
}

/// What `StopRepo::engage` refused and revoked.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct EngageRow {
    /// Approvals refused.
    pub refused: Vec<ApprovalId>,
    /// Grants revoked.
    pub revoked: Vec<GrantId>,
}

/// `StopRepo::release`: sets `released_*` on an active stop (else `Conflict`), clears
/// `agents.stopped` where no other active stop covers the agent, writes `outbox`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReleaseUnit {
    /// The stop.
    pub stop_id: StopId,
    /// Who released it.
    pub released_by: ActorRef,
    /// When.
    pub released_at: TimestampMs,
    /// `stop_released`.
    pub outbox: Vec<LedgerDraft>,
}
