//! The step-up evidence every `StepUpRepo` writes with a challenge's state change (design/03
//! §6.2, design/04 §2.3): on the approval's agent stream, with the challenger as actor.

use fort_core::approval::{StepUpChallenge, StepUpFailure, StepUpMethod};
use fort_core::ledger::payload::{
    EntryBody, StepUpCause, StepUpFailed, StepUpMethodName, StepUpStarted,
};
use fort_core::ledger::{Actor, LedgerDraft, StreamRef, Via};
use fort_core::{AgentId, ApprovalId, ChallengeId, PrincipalId};

use super::TimestampMs;
use crate::error::StoreError;

/// The ledger cause of a challenge failure.
pub const fn step_up_cause(f: StepUpFailure) -> StepUpCause {
    match f {
        StepUpFailure::StaleAuth => StepUpCause::StaleAuth,
        StepUpFailure::SubjectMismatch => StepUpCause::SubjectMismatch,
        StepUpFailure::NonceMismatch => StepUpCause::NonceMismatch,
        StepUpFailure::NonceMissing => StepUpCause::NonceMissing,
        StepUpFailure::InvalidToken => StepUpCause::InvalidToken,
        StepUpFailure::AccessDenied => StepUpCause::AccessDenied,
        StepUpFailure::Expired => StepUpCause::Expired,
        StepUpFailure::IdpUnavailable => StepUpCause::IdpUnavailable,
        StepUpFailure::AgentStopped => StepUpCause::AgentStopped,
        StepUpFailure::NotPending => StepUpCause::NotPending,
        StepUpFailure::Ineligible => StepUpCause::Ineligible,
        StepUpFailure::Abandoned => StepUpCause::Abandoned,
    }
}

/// Who a challenge's entries name: the challenger, through the challenge's method.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Challenger {
    /// The challenger.
    pub principal: PrincipalId,
    /// How they step up.
    pub via: Via,
}

impl Challenger {
    /// The challenger of `c`.
    pub const fn of(c: &StepUpChallenge) -> Self {
        let via = match c.method {
            StepUpMethod::OidcDevice { .. } => Via::Oidc,
            StepUpMethod::Slack => Via::Slack,
            StepUpMethod::LocalPassword => Via::LocalPassword,
        };
        Self {
            principal: c.principal_id,
            via,
        }
    }

    /// The challenger from a stored row's `principal_id` and `method` text.
    pub fn from_row(principal: PrincipalId, method: &str) -> Result<Self, StoreError> {
        let via = match method {
            "oidc_device" => Via::Oidc,
            "slack" => Via::Slack,
            "local_password" => Via::LocalPassword,
            _ => return Err(StoreError::Corrupt),
        };
        Ok(Self { principal, via })
    }
}

fn on_agent(
    agent: AgentId,
    who: Challenger,
    ts: TimestampMs,
    body: EntryBody,
) -> Result<LedgerDraft, StoreError> {
    let actor = Actor::Principal {
        principal_id: who.principal,
        via: who.via,
        display: None,
    };
    LedgerDraft::new(StreamRef::Agent(agent).id(), ts, actor, None, body)
        .map_err(|_| StoreError::Corrupt)
}

/// `step_up_started` for `c`, a challenge on an approval of `agent`, at `c.created_at`.
pub fn step_up_started(c: &StepUpChallenge, agent: AgentId) -> Result<LedgerDraft, StoreError> {
    let method = match c.method {
        StepUpMethod::OidcDevice { .. } => StepUpMethodName::OidcDevice,
        StepUpMethod::Slack => StepUpMethodName::Slack,
        StepUpMethod::LocalPassword => StepUpMethodName::LocalPassword,
    };
    let body = EntryBody::StepUpStarted(StepUpStarted {
        approval_id: c.approval_id,
        challenge_id: c.id,
        requested: c.decision,
        widen_scope: c.scope,
        method,
        expires_at: c.expires_at,
    });
    on_agent(agent, Challenger::of(c), c.created_at, body)
}

/// `step_up_failed` for challenge `id` on `approval` (of `agent`) by `who`, at `now`.
pub fn step_up_failed(
    id: ChallengeId,
    approval: ApprovalId,
    agent: AgentId,
    who: Challenger,
    cause: StepUpCause,
    now: TimestampMs,
) -> Result<LedgerDraft, StoreError> {
    let body = EntryBody::StepUpFailed(StepUpFailed {
        approval_id: approval,
        challenge_id: id,
        cause,
    });
    on_agent(agent, who, now, body)
}
