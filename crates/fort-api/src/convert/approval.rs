//! Approvals and step-up challenges as `ApprovalService` shows them (design/03 §2.7, §3.12).
//! Agent-supplied text is escaped (APR-008, R87); the raw canonical call only on request
//! (APR-017).

use std::collections::HashMap;

use fort_core::approval::{
    Approval, ApprovalDecisionRecord, ApprovalState, ChallengeState, Decision, GrantScope,
    StepUpChallenge, StepUpFailure,
};
use fort_core::policy_ir::StepUpRequirement;
use fort_core::reason::ReasonCode;
use fort_core::{ActorRef, PrincipalId, TimestampMs};
use fort_proto::v1 as pb;
use fort_warden_approvals::render::{RenderLimit, approval_view, escape_text};
use fort_warden_approvals::{BookError, Ineligibility};

use super::common::ts;
use crate::error::{ApiError, Refusal};

/// The names an approval shows: its agent's, and each deciding principal's display.
#[derive(Clone, Debug, Default)]
pub struct Names {
    /// The agent's name.
    pub agent: String,
    /// Display names by principal.
    pub principals: HashMap<PrincipalId, String>,
}

const fn state(s: ApprovalState) -> pb::ApprovalState {
    match s {
        ApprovalState::Pending => pb::ApprovalState::Pending,
        ApprovalState::Approved => pb::ApprovalState::Approved,
        ApprovalState::Denied => pb::ApprovalState::Denied,
        ApprovalState::Expired => pb::ApprovalState::Expired,
        ApprovalState::Refused => pb::ApprovalState::Refused,
    }
}

/// The API's approval state as the store's; `UNSPECIFIED` and unknown values are refused.
pub fn state_in(raw: i32) -> Result<ApprovalState, ApiError> {
    match pb::ApprovalState::try_from(raw) {
        Ok(pb::ApprovalState::Pending) => Ok(ApprovalState::Pending),
        Ok(pb::ApprovalState::Approved) => Ok(ApprovalState::Approved),
        Ok(pb::ApprovalState::Denied) => Ok(ApprovalState::Denied),
        Ok(pb::ApprovalState::Expired) => Ok(ApprovalState::Expired),
        Ok(pb::ApprovalState::Refused) => Ok(ApprovalState::Refused),
        _ => Err(ApiError::invalid(
            "states",
            "must be a known approval state",
        )),
    }
}

const fn decision(d: Decision) -> pb::Decision {
    match d {
        Decision::Approve => pb::Decision::Approve,
        Decision::Deny => pb::Decision::Deny,
    }
}

const fn scope(s: GrantScope) -> pb::GrantScope {
    match s {
        GrantScope::Once => pb::GrantScope::Once,
        GrantScope::Run => pb::GrantScope::Run,
    }
}

/// The request's decision; `UNSPECIFIED` and unknown values are refused.
pub fn decision_in(raw: i32) -> Result<Decision, ApiError> {
    match pb::Decision::try_from(raw) {
        Ok(pb::Decision::Approve) => Ok(Decision::Approve),
        Ok(pb::Decision::Deny) => Ok(Decision::Deny),
        _ => Err(ApiError::invalid("decision", "must be APPROVE or DENY")),
    }
}

/// The request's scope; `UNSPECIFIED` means `ONCE`, unknown values are refused.
pub fn scope_in(raw: i32) -> Result<GrantScope, ApiError> {
    match pb::GrantScope::try_from(raw) {
        Ok(pb::GrantScope::Unspecified | pb::GrantScope::Once) => Ok(GrantScope::Once),
        Ok(pb::GrantScope::Run) => Ok(GrantScope::Run),
        Err(_) => Err(ApiError::invalid("grant_scope", "must be ONCE or RUN")),
    }
}

fn principal(
    names: &Names,
    by: &ActorRef,
    id: Option<PrincipalId>,
    via: fort_core::approval::StepUpVia,
) -> pb::PrincipalRef {
    let Some(id) = id else {
        return pb::PrincipalRef {
            id: by.to_string(),
            kind: pb::PrincipalKind::System.into(),
            display: "fortd".to_owned(),
        };
    };
    pb::PrincipalRef {
        id: id.to_string(),
        kind: if via == fort_core::approval::StepUpVia::LocalPassword {
            pb::PrincipalKind::LocalUser
        } else {
            pb::PrincipalKind::User
        }
        .into(),
        // From the IdP's claims, so escaped like every other shown text (APR-008).
        display: names
            .principals
            .get(&id)
            .map(|d| escape_text(d))
            .unwrap_or_default(),
    }
}

/// The tool server's name from the relay path `/tools/<server>/mcp`, escaped.
fn server_name(a: &Approval) -> String {
    let path = a.server.path.as_str();
    let name = path
        .strip_prefix("/tools/")
        .and_then(|p| p.strip_suffix("/mcp"))
        .unwrap_or(path);
    escape_text(name)
}

/// `a` with its `decisions` (in recording order), rendered within `limit` bytes; `raw` adds the
/// canonical call's exact bytes.
pub fn approval(
    a: &Approval,
    decisions: &[ApprovalDecisionRecord],
    names: &Names,
    raw: bool,
    limit: usize,
) -> pb::Approval {
    let view = approval_view(a, RenderLimit::Bytes(limit));
    let views: Vec<pb::DecisionView> = decisions
        .iter()
        .map(|d| pb::DecisionView {
            principal: Some(principal(names, &d.decided_by, d.principal_id, d.via)),
            via: d.via.as_str().to_owned(),
            decision: decision(d.decision).into(),
            scope: scope(d.scope).into(),
            time: Some(ts(d.at)),
            comment: d.comment.as_deref().map(escape_text).unwrap_or_default(),
            voided: d.voided.is_some(),
            void_reason: d
                .voided
                .map(|(_, r)| r.as_str().to_owned())
                .unwrap_or_default(),
        })
        .collect();
    let end = ending(a, decisions);
    pb::Approval {
        id: a.id.to_string(),
        agent_id: a.agent_id.to_string(),
        agent_name: escape_text(&names.agent),
        project_id: a.project_id.to_string(),
        generation: a.generation.get(),
        state: state(a.state).into(),
        tool_server: server_name(a),
        tool: escape_text(&a.tool),
        arguments_json: view.arguments,
        arguments_truncated: view.truncated,
        grant_hash: a.grant_hash.to_string(),
        rule_ids: a.rule_ids.iter().map(|r| escape_text(r.as_str())).collect(),
        // The gate's own answer for this ask (`arc_ask_<lowercase approval id>`).
        reason_code: ReasonCode::ask(a.id).as_str().to_owned(),
        requested_time: Some(ts(a.requested_at)),
        expires_time: Some(ts(a.expires_at)),
        decided_by: end.map(|d| principal(names, &d.decided_by, d.principal_id, d.via)),
        decision: end.map_or(0, |d| decision(d.decision).into()),
        grant_scope: end.map_or(0, |d| scope(d.scope).into()),
        decided_via: end.map(|d| d.via.as_str().to_owned()).unwrap_or_default(),
        decisions: views,
        refusal_reason: a
            .refusal_reason
            .map(|r| r.as_str().to_owned())
            .unwrap_or_default(),
        widen_allowed: a.widen_allowed,
        oidc_only: a.step_up == StepUpRequirement::Oidc,
        required_approvals: u32::from(a.required_approvals),
        grant_hash_prefix: view.grant_hash_prefix,
        arguments_notice: view.notice.to_owned(),
        canonical_jcs: if raw {
            a.canonical_call.as_str().to_owned()
        } else {
            String::new()
        },
        decided_time: a.decided_at.map(ts),
        approvals_counted: u32::try_from(decisions.iter().filter(|d| counts(d)).count())
            .unwrap_or(u32::MAX),
    }
}

/// An approve that counts toward the quorum: not voided (design/03 §3.15).
fn counts(d: &ApprovalDecisionRecord) -> bool {
    d.decision == Decision::Approve && d.voided.is_none()
}

/// The decision that ended `a`: the deny, or the last counting approve in recording order (the
/// one that reached the quorum); none while it is pending or when nobody decided it.
fn ending<'d>(
    a: &Approval,
    decisions: &'d [ApprovalDecisionRecord],
) -> Option<&'d ApprovalDecisionRecord> {
    match a.state {
        ApprovalState::Denied => decisions.iter().find(|d| d.decision == Decision::Deny),
        ApprovalState::Approved => decisions.iter().rev().find(|d| counts(d)),
        ApprovalState::Pending | ApprovalState::Expired | ApprovalState::Refused => None,
    }
}

/// A challenge's state as the API shows it at `now`, with its failure. A waiting challenge past
/// its expiry is `FAILED expired`, so a lost write never shows `WAITING` forever; one
/// abandoned at a restart is `CANCELLED` (the proto's word).
pub fn challenge_view(c: &StepUpChallenge, now: TimestampMs) -> (pb::ChallengeState, String) {
    let failed = |f: StepUpFailure| (pb::ChallengeState::Failed, f.as_str().to_owned());
    match c.state {
        ChallengeState::Waiting if now >= c.expires_at => failed(StepUpFailure::Expired),
        ChallengeState::Waiting => (pb::ChallengeState::Waiting, String::new()),
        ChallengeState::Completed => (pb::ChallengeState::Completed, String::new()),
        ChallengeState::Failed => failed(c.failure.unwrap_or(StepUpFailure::Expired)),
        ChallengeState::Abandoned | ChallengeState::Cancelled => {
            (pb::ChallengeState::Cancelled, String::new())
        }
    }
}

/// The API's answer to a book refusal before a step-up (design/03 §2.6, proto codes).
pub fn refusal(e: BookError) -> ApiError {
    let r = match e {
        BookError::Store(e) => return e.into(),
        BookError::NotPending(_) => Refusal::NotPending,
        BookError::Expired => Refusal::Expired,
        BookError::Stopped => Refusal::AgentStopped,
        BookError::Ineligible(i) => match i {
            Ineligibility::NoPermission => Refusal::NoPermission,
            Ineligibility::AppliedBundle => Refusal::SelfApproval,
            Ineligibility::ServiceAccount => Refusal::ServiceAccount,
            Ineligibility::AlreadyDecided => Refusal::AlreadyDecided,
            Ineligibility::NotHuman => Refusal::OidcRequired,
            Ineligibility::ProbeOnly => Refusal::ProbeOnly,
            Ineligibility::WidenNotAllowed => Refusal::WidenNotAllowed,
            Ineligibility::ScopeMismatch => Refusal::ScopeMismatch,
            Ineligibility::NotProbe => return ApiError::Internal,
        },
        BookError::BindingMismatch | BookError::Internal | BookError::NotReady => {
            return ApiError::Internal;
        }
    };
    ApiError::Approval(r)
}

/// What the human confirms, e.g. `APPROVE once: sre → ops/restart_deployment, hash
/// 16c815b1209ea100`; every agent-derived name is escaped.
pub fn binding_summary(a: &Approval, agent: &str, d: Decision, s: GrantScope) -> String {
    let verb = match d {
        Decision::Approve => format!("APPROVE {}", s.as_str()),
        Decision::Deny => "DENY".to_owned(),
    };
    let hash = a.grant_hash.to_string();
    let prefix = hash.get(..16).unwrap_or(&hash);
    format!(
        "{verb}: {} → {}/{}, hash {prefix}",
        escape_text(agent),
        server_name(a),
        escape_text(&a.tool)
    )
}

#[cfg(test)]
#[path = "approval_tests.rs"]
mod tests;
