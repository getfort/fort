//! Approval, grant and stop payloads (design/04 §2.3 "Agent stream — approvals, grants, stops";
//! design/03). Written through the outbox (LED-017).

use serde::{Deserialize, Serialize};

use crate::approval::{Decision, GrantScope, RefusalReason, StopReason, StopVia, VoidReason};
use crate::error::InvalidValue;
use crate::ids::{AgentId, ApprovalId, ChallengeId, Generation, GrantId, PrincipalId, StopId};
use crate::ledger_payload::{literal_enum, payload};
use crate::mcp::ServerRef;
use crate::time::TimestampMs;

payload! {
    /// `approval_opened`.
    ApprovalOpened {
        approval_id: ApprovalId,
        generation: Generation,
        tool: String,
        server: ServerRef,
        #[serde(with = "crate::ledger::ts")]
        expires_at: TimestampMs,
        required_approvals: u8,
    }
}

payload! {
    /// `step_up_started`.
    StepUpStarted {
        approval_id: ApprovalId,
        challenge_id: ChallengeId,
        requested: Decision,
        widen_scope: GrantScope,
        method: StepUpMethodName,
        #[serde(with = "crate::ledger::ts")]
        expires_at: TimestampMs,
    }
}

literal_enum! {
    /// A human step-up method.
    StepUpMethodName {
        LocalPassword => "local_password",
        OidcDevice => "oidc_device",
        Slack => "slack",
    }
}

payload! {
    /// `step_up_failed`.
    StepUpFailed {
        approval_id: ApprovalId,
        challenge_id: ChallengeId,
        cause: StepUpCause,
    }
}

literal_enum! {
    /// Why a step-up ended without a decision: design/03 `StepUpFailure`, plus `cancelled`.
    StepUpCause {
        StaleAuth => "stale_auth",
        SubjectMismatch => "subject_mismatch",
        NonceMismatch => "nonce_mismatch",
        NonceMissing => "nonce_missing",
        InvalidToken => "invalid_token",
        AccessDenied => "access_denied",
        Expired => "expired",
        IdpUnavailable => "idp_unavailable",
        AgentStopped => "agent_stopped",
        NotPending => "not_pending",
        Ineligible => "ineligible",
        Abandoned => "abandoned",
        Cancelled => "cancelled",
    }
}

payload! {
    /// `approval_decided` (actor Principal; System only for `step_up.method: "probe"`, O10).
    ApprovalDecided {
        approval_id: ApprovalId,
        decision: Decision,
        scope?: GrantScope,
        grant_id?: GrantId,
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            with = "crate::ledger::ts::option"
        )]
        grant_expires_at: Option<TimestampMs>,
        /// Operator text, at most 512 characters.
        comment?: String,
        step_up: StepUpRecord,
    }
}

payload! {
    /// `approval_decision_recorded` (actor Principal, no decision record): one approve of a
    /// multi-person approval that did not reach its quorum; the approval stays pending and no
    /// grant exists (design/03 §3.15, APR-023, R112). The approve that reaches the quorum writes
    /// `approval_decided` instead.
    ApprovalDecisionRecorded {
        approval_id: ApprovalId,
        /// Always `approve`: a deny ends the approval and writes `approval_decided`.
        decision: Decision,
        scope: GrantScope,
        required_approvals: u8,
        /// Operator text, at most 512 characters.
        comment?: String,
        step_up: StepUpRecord,
    }
}

payload! {
    /// `approval_decision_voided` (actor System, no decision record): an earlier approve of a
    /// multi-person approval that no longer counts, found when a later approve would reach the
    /// quorum, written in that decision's transaction (design/03 §3.15, APR-022, R116).
    ApprovalDecisionVoided {
        approval_id: ApprovalId,
        principal_id: PrincipalId,
        reason: VoidReason,
    }
}

payload! {
    /// How an `approval_decided` was confirmed.
    StepUpRecord {
        local_credential_epoch?: crate::local_auth::CredentialEpoch,
        #[serde(default, skip_serializing_if = "Option::is_none", with = "crate::ledger::ts::option")]
        verified_at: Option<TimestampMs>,
        method: StepUpRecordMethod,
        challenge_id?: ChallengeId,
        idp_iss?: String,
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            with = "crate::ledger::ts::option"
        )]
        auth_time: Option<TimestampMs>,
        slack_user_id?: String,
    }
}

literal_enum! {
    /// The confirming method, `probe` for `doctor --probe` (O10, R71).
    StepUpRecordMethod {
        LocalPassword => "local_password",
        OidcDevice => "oidc_device",
        Slack => "slack",
        Probe => "probe",
    }
}

payload! {
    /// `approval_expired`.
    ApprovalExpired {
        approval_id: ApprovalId,
        #[serde(with = "crate::ledger::ts")]
        expired_at: TimestampMs,
    }
}

payload! {
    /// `approval_refused`.
    ApprovalRefused {
        approval_id: ApprovalId,
        cause: RefusalReason,
    }
}

payload! {
    /// `grant_created` (same `state.db` transaction as `approval_decided`).
    GrantCreated {
        grant_id: GrantId,
        approval_id: ApprovalId,
        scope: GrantScope,
        max_uses: u32,
        #[serde(with = "crate::ledger::ts")]
        expires_at: TimestampMs,
    }
}

payload! {
    /// `grant_revoked`.
    GrantRevoked {
        grant_id: GrantId,
        approval_id: ApprovalId,
        cause: RefusalReason,
    }
}

payload! {
    /// `grant_expired`.
    GrantExpired {
        grant_id: GrantId,
        approval_id: ApprovalId,
    }
}

payload! {
    /// `stop_applied`: agent stream with `scope: "agent"`, or `system` with `scope: "all"` and
    /// `target: "*"` (R57).
    StopApplied {
        stop_id: StopId,
        scope: StopScopeName,
        target: StopTargetText,
        /// The channel it came through (STP-009).
        via: StopVia,
        /// Operator text, sanitized and at most 256 characters (R52); read back only in the exact
        /// form `StopReason::sanitized` produces.
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            deserialize_with = "stop_reason"
        )]
        reason: Option<StopReason>,
    }
}

payload! {
    /// `stop_released`; like a stop, it names its channel and reason (STP-009).
    StopReleased {
        stop_id: StopId,
        scope: StopScopeName,
        target: StopTargetText,
        /// The channel it came through, when the release path knows it (`StopSwitch::release`
        /// takes none in v0).
        via?: StopVia,
        /// Operator text, sanitized and at most 256 characters (R52); read back only in the exact
        /// form `StopReason::sanitized` produces.
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            deserialize_with = "stop_reason"
        )]
        reason: Option<StopReason>,
    }
}

literal_enum! {
    /// What a stop covers.
    StopScopeName {
        Agent => "agent",
        All => "all",
    }
}

/// A stop's ledgered target: the agent's ULID, or `*` for a global stop (R57).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub enum StopTargetText {
    /// One agent.
    Agent(AgentId),
    /// Every agent (`*`).
    All,
}

impl StopTargetText {
    /// The scope this target belongs to.
    pub const fn scope(self) -> StopScopeName {
        match self {
            Self::Agent(_) => StopScopeName::Agent,
            Self::All => StopScopeName::All,
        }
    }
}

impl TryFrom<String> for StopTargetText {
    type Error = InvalidValue;

    fn try_from(s: String) -> Result<Self, Self::Error> {
        if s == "*" {
            return Ok(Self::All);
        }
        AgentId::parse_upper(&s)
            .map(Self::Agent)
            .map_err(|_| InvalidValue::new("StopTargetText", "must be * or an uppercase ULID"))
    }
}

impl From<StopTargetText> for String {
    fn from(t: StopTargetText) -> String {
        match t {
            StopTargetText::Agent(id) => id.to_string(),
            StopTargetText::All => "*".to_owned(),
        }
    }
}

impl StopApplied {
    /// True if `scope` and `target` agree (`all` with `*`, `agent` with a ULID); the writer and
    /// the verifier refuse an entry where they do not.
    pub fn is_consistent(&self) -> bool {
        self.target.scope() == self.scope
    }
}

impl StopReleased {
    /// See [`StopApplied::is_consistent`].
    pub fn is_consistent(&self) -> bool {
        self.target.scope() == self.scope
    }
}

/// Reads a recorded stop reason: accepted only if it is already what `StopReason::sanitized`
/// makes of it, so the ledger never rewrites what was sealed.
fn stop_reason<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<StopReason>, D::Error> {
    let s = String::deserialize(d)?;
    match StopReason::sanitized(&s) {
        Some(r) if r.as_str() == s => Ok(Some(r)),
        _ => Err(serde::de::Error::custom(
            "stop reason is not in sanitized form",
        )),
    }
}
