//! `LedgerDraft` builders for the entry kinds the book writes (design/03 §6.2, design/04 §2.3):
//! `approval_decided` and `grant_created` go into the decision's unit of work (APR-006, LED-017),
//! with `approval_decision_recorded` for an approve that stays below the quorum (R112),
//! `clock_anomaly` to the `system` stream through the durable sink (APR-018). `approval_opened`
//! is built by `book/open.rs`; the store builds the `approval_expired`, `approval_refused`,
//! `grant_expired`, `grant_revoked` and `approval_decision_voided` entries of the rows it changes; `step_up_started` and
//! `step_up_failed` belong to the step-up orchestration (M05e).

use fort_core::approval::{Approval, ApprovalDecisionRecord, Decision, Grant, StepUpVia};
use fort_core::ledger::payload::{
    ApprovalDecided, ApprovalDecisionRecorded, ClockAnomaly, ClockDirection, EntryBody,
    GrantCreated, StepUpRecord, StepUpRecordMethod,
};
use fort_core::ledger::{
    Actor, DecisionLayer, DecisionRecord, DecisionVerdict, I53, LedgerDraft, LedgerRecord,
    StreamRef, Via,
};
use fort_core::stepup::{StepUpEvidence, StepUpProof};
use fort_core::{EngineId, ReasonCode, TimestampMs};

use crate::book::BookError;

/// `approval_decided` on the agent's stream: actor the deciding principal (System for the
/// probe), a `fort_approvals` allow on approve, a deny `arc_deny_declined_<approval>` on deny.
/// `proof` is `None` only for the probe; `engine_id` is the engine of the approval's bundle.
pub(crate) fn decided_draft(
    a: &Approval,
    engine_id: EngineId,
    rec: &ApprovalDecisionRecord,
    proof: Option<&StepUpProof>,
    grant: Option<&Grant>,
) -> Result<LedgerDraft, BookError> {
    let approved = rec.decision == Decision::Approve;
    let mut rule_ids: Vec<String> = a.rule_ids.iter().map(|r| r.as_str().to_owned()).collect();
    rule_ids.sort();
    rule_ids.dedup();
    let decision = DecisionRecord {
        layer: DecisionLayer::FortApprovals,
        verdict: if approved {
            DecisionVerdict::Allow
        } else {
            DecisionVerdict::Deny
        },
        reason_code: (!approved).then(|| ReasonCode::declined(a.id)),
        rule_ids,
        bundle_hash: a.bundle_hash,
        engine_id,
        // The call hash is `fort-warden-inspect`'s and the approval row does not keep it; the
        // `approval_opened` entry of the same approval records it.
        call_hash: None,
        grant_hash: Some(a.grant_hash),
        approval_ids: vec![a.id],
        grant_ids: grant.map(|g| g.id).into_iter().collect(),
        signals: Vec::new(),
    };
    let body = EntryBody::ApprovalDecided(ApprovalDecided {
        approval_id: a.id,
        decision: rec.decision,
        scope: approved.then_some(rec.scope),
        grant_id: grant.map(|g| g.id),
        grant_expires_at: grant.map(|g| g.expires_at),
        comment: rec.comment.clone(),
        step_up: step_up_record(proof),
    });
    let actor = actor_of(rec, proof)?;
    let stream = StreamRef::Agent(a.agent_id).id();
    LedgerDraft::new(stream, rec.at, actor, Some(decision), body).map_err(|_| BookError::Internal)
}

/// `grant_created` on the agent's stream, in the same unit as its `approval_decided`.
pub(crate) fn grant_draft(
    a: &Approval,
    rec: &ApprovalDecisionRecord,
    proof: Option<&StepUpProof>,
    g: &Grant,
) -> Result<LedgerDraft, BookError> {
    let body = EntryBody::GrantCreated(GrantCreated {
        grant_id: g.id,
        approval_id: a.id,
        scope: g.scope,
        max_uses: g.max_uses,
        expires_at: g.expires_at,
    });
    let actor = actor_of(rec, proof)?;
    let stream = StreamRef::Agent(a.agent_id).id();
    LedgerDraft::new(stream, rec.at, actor, None, body).map_err(|_| BookError::Internal)
}

/// `approval_decision_recorded` on the agent's stream: actor the approving principal, no
/// decision record (design/04 §2.3); the approval stays pending and no grant exists.
pub(crate) fn recorded_draft(
    a: &Approval,
    rec: &ApprovalDecisionRecord,
    proof: &StepUpProof,
) -> Result<LedgerDraft, BookError> {
    let body = EntryBody::ApprovalDecisionRecorded(ApprovalDecisionRecorded {
        approval_id: a.id,
        decision: rec.decision,
        scope: rec.scope,
        required_approvals: a.required_approvals,
        comment: rec.comment.clone(),
        step_up: step_up_record(Some(proof)),
    });
    let actor = actor_of(rec, Some(proof))?;
    let stream = StreamRef::Agent(a.agent_id).id();
    LedgerDraft::new(stream, rec.at, actor, None, body).map_err(|_| BookError::Internal)
}

/// `clock_anomaly` on `system`, actor System (design/04 §2.3).
pub(crate) fn clock_record(
    anomaly: ClockAnomaly,
    at: TimestampMs,
) -> Result<LedgerRecord, BookError> {
    LedgerRecord::new(
        StreamRef::System,
        at,
        Actor::System {},
        None,
        EntryBody::ClockAnomaly(anomaly),
        None,
    )
    .map_err(|_| BookError::Internal)
}

/// The `clock_anomaly` payload for a drift of `drift_ms`.
pub(crate) fn clock_anomaly(
    drift_ms: i64,
    refused: usize,
    revoked: usize,
) -> Result<ClockAnomaly, BookError> {
    let bound = I53::MAX;
    Ok(ClockAnomaly {
        direction: if drift_ms < 0 {
            ClockDirection::Backwards
        } else {
            ClockDirection::Forwards
        },
        drift_ms: I53::new(drift_ms.clamp(-bound, bound)).map_err(|_| BookError::Internal)?,
        refused_approvals: u32::try_from(refused).unwrap_or(u32::MAX),
        revoked_grants: u32::try_from(revoked).unwrap_or(u32::MAX),
    })
}

fn actor_of(rec: &ApprovalDecisionRecord, proof: Option<&StepUpProof>) -> Result<Actor, BookError> {
    match (rec.via, rec.principal_id, proof) {
        (StepUpVia::Probe, None, None) => Ok(Actor::System {}),
        (
            StepUpVia::Oidc | StepUpVia::Slack | StepUpVia::LocalPassword,
            Some(principal_id),
            Some(_),
        ) => Ok(Actor::Principal {
            principal_id,
            via: if rec.via == StepUpVia::LocalPassword {
                Via::LocalPassword
            } else if rec.via == StepUpVia::Oidc {
                Via::Oidc
            } else {
                Via::Slack
            },
            display: None,
        }),
        _ => Err(BookError::Internal),
    }
}

fn step_up_record(proof: Option<&StepUpProof>) -> StepUpRecord {
    let Some(p) = proof else {
        return StepUpRecord {
            local_credential_epoch: None,
            verified_at: None,

            method: StepUpRecordMethod::Probe,
            challenge_id: None,
            idp_iss: None,
            auth_time: None,
            slack_user_id: None,
        };
    };
    match &p.evidence {
        StepUpEvidence::LocalPassword { credential_epoch } => StepUpRecord {
            local_credential_epoch: Some(*credential_epoch),
            verified_at: Some(p.verified_at),
            method: StepUpRecordMethod::LocalPassword,
            challenge_id: p.challenge,
            idp_iss: None,
            auth_time: None,
            slack_user_id: None,
        },
        StepUpEvidence::Oidc { issuer, .. } => StepUpRecord {
            local_credential_epoch: None,
            verified_at: None,

            method: StepUpRecordMethod::OidcDevice,
            challenge_id: p.challenge,
            idp_iss: Some(issuer.to_string()),
            auth_time: p.auth_time,
            slack_user_id: None,
        },
        StepUpEvidence::Slack { user, .. } => StepUpRecord {
            local_credential_epoch: None,
            verified_at: None,

            method: StepUpRecordMethod::Slack,
            challenge_id: None,
            idp_iss: None,
            auth_time: None,
            slack_user_id: Some(user.to_string()),
        },
    }
}

#[cfg(test)]
#[path = "outbox_tests.rs"]
mod tests;
