//! Approval, grant, step-up challenge and stop-switch domain types (design/03 §2.1).
//!
//! Every type here is named by more than one crate's public API (the store, approvals, the gate,
//! the API, Slack, the reconciler), so it is declared in core (architecture §B "Type placement",
//! R78). `fort-warden-approvals` implements the behaviour, including [`StopSwitch`] and
//! [`GenerationListener`].

use std::fmt;
use std::str::FromStr;

use crate::actor::ActorRef;
use crate::error::InvalidValue;
use crate::ids::{
    AgentId, BundleHash, DecisionId, Generation, IssuerName, OrgId, PrincipalId, ProjectId,
    SandboxId, digest_newtype,
};
use crate::mcp::{CanonicalCall, GrantHash, ServerRef};
use crate::policy_ir::{RuleId, StepUpRequirement};
use crate::runtime::ApplyId;
use crate::stepup::{StepUpBinding, StepUpProof};
use crate::time::TimestampMs;

pub use crate::ids::{ApprovalId, ChallengeId, GrantId, StopId};

/// Declares a fieldless enum stored as TEXT: `as_str`, `Display`, `FromStr` and serde all use the
/// same lowercase text.
macro_rules! text_enum {
    ($(#[$doc:meta])* $name:ident { $($(#[$vdoc:meta])* $variant:ident => $text:literal,)+ }) => {
        $(#[$doc])*
        #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
        pub enum $name {
            $($(#[$vdoc])* #[serde(rename = $text)] $variant,)+
        }

        impl $name {
            /// Every value.
            pub const ALL: &'static [Self] = &[$(Self::$variant,)+];

            /// The stored text.
            pub const fn as_str(self) -> &'static str {
                match self {
                    $(Self::$variant => $text,)+
                }
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(self.as_str())
            }
        }

        impl FromStr for $name {
            type Err = InvalidValue;

            fn from_str(s: &str) -> Result<Self, Self::Err> {
                match s {
                    $($text => Ok(Self::$variant),)+
                    _ => Err(InvalidValue::new(stringify!($name), "unknown value")),
                }
            }
        }
    };
}

/// Longest decision comment, in characters (rendered as data).
pub const MAX_COMMENT_CHARS: usize = 512;
/// Longest stop reason, in characters (R52).
pub const MAX_STOP_REASON_CHARS: usize = 256;

text_enum!(
    /// The state of an approval (design/03 §3.1).
    ApprovalState {
        /// Waiting for a human.
        Pending => "pending",
        /// Approved; a grant exists.
        Approved => "approved",
        /// Denied by a human.
        Denied => "denied",
        /// Nobody decided in time.
        Expired => "expired",
        /// Refused by Fort (see [`RefusalReason`]).
        Refused => "refused",
    }
);

text_enum!(
    /// Why an earlier approve of a multi-person approval stopped counting (design/03 §3.15,
    /// APR-022, R116): found when a later approve would reach the quorum.
    VoidReason {
        /// The local vote used a credential epoch that is no longer current.
        CredentialChanged => "credential_changed",
        /// The approver's principal was disabled (check 7).
        Disabled => "disabled",
        /// The approver is not a human user (check 7, APR-003 rule c).
        ServiceAccount => "service_account",
        /// The approver no longer holds `approvals:decide` in the project (check 8, APR-002).
        NoPermission => "no_permission",
        /// The approver made the agent's last rules change or applied the bundle in force at
        /// opening (check 9, APR-003 rules a and b).
        AppliedBundle => "applied_bundle",
        /// The agent's `policy_apply_id` moved since the approve's transaction verified it.
        PolicyChanged => "policy_changed",
    }
);

text_enum!(
    /// Why Fort refused an approval or revoked a grant.
    RefusalReason {
        /// The agent was stopped (STP-003).
        AgentStopped => "agent_stopped",
        /// Everything was stopped.
        GlobalStop => "global_stop",
        /// The agent moved to a newer generation (APR-016).
        Superseded => "superseded",
        /// The agent left the bundle (RTM-004).
        AgentRemoved => "agent_removed",
        /// The wall clock went backwards (APR-018).
        ClockRegression => "clock_regression",
        /// The active bundle no longer asks, or asks under stricter options (APR-020, R72).
        PolicyChanged => "policy_changed",
    }
);

text_enum!(
    /// A human's decision.
    Decision {
        /// Allow the call.
        Approve => "approve",
        /// Refuse the call.
        Deny => "deny",
    }
);

text_enum!(
    /// What an approval grants.
    GrantScope {
        /// One execution of the exact call (default).
        Once => "once",
        /// The exact call for the rest of the generation, up to a use cap (APR-015).
        Run => "run",
    }
);

text_enum!(
    /// How a decision was confirmed.
    StepUpVia {
        /// Fresh password confirmation on the dedicated local browser route.
        LocalPassword => "local_password",
        /// OIDC device flow.
        Oidc => "oidc",
        /// A linked Slack user's button press (owner decision O3).
        Slack => "slack",
        /// `doctor --probe`'s own approval, only for project `fort-probe` (O10, R71).
        Probe => "probe",
    }
);

/// How a human proves presence for one decision (the one definition, R78).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum StepUpMethod {
    /// Fresh confirmation by a local human; not an OIDC proof.
    LocalPassword,
    /// OIDC device flow at the named issuer.
    OidcDevice {
        /// The configured issuer.
        issuer: IssuerName,
    },
    /// A linked Slack user.
    Slack,
}

impl StepUpMethod {
    /// The stored `method` text (design/15 `step_up_challenges.method`).
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::OidcDevice { .. } => "oidc_device",
            Self::Slack => "slack",
            Self::LocalPassword => "local_password",
        }
    }

    /// The issuer of an OIDC method (the `issuer` column).
    pub const fn issuer(&self) -> Option<&IssuerName> {
        match self {
            Self::OidcDevice { issuer } => Some(issuer),
            Self::Slack | Self::LocalPassword => None,
        }
    }

    /// Rebuilds a method from its stored `method` and `issuer` columns.
    pub fn from_parts(method: &str, issuer: Option<IssuerName>) -> Result<Self, InvalidValue> {
        match (method, issuer) {
            ("oidc_device", Some(issuer)) => Ok(Self::OidcDevice { issuer }),
            ("slack", None) => Ok(Self::Slack),
            ("local_password", None) => Ok(Self::LocalPassword),
            _ => Err(InvalidValue::new(
                "StepUpMethod",
                "must be oidc_device with an issuer or slack without one",
            )),
        }
    }
}

digest_newtype!(
    /// `sha256("fort/step-up/v1" ‖ 0x00 ‖ JCS(StepUpBinding))`: what a challenge and a proof are
    /// bound to (APR-011; computed by `stepup::StepUpBinding::digest`).
    BindingDigest
);

/// One approval (design/03 §2.1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Approval {
    /// Its id.
    pub id: ApprovalId,
    /// `default` in v0.
    pub org_id: OrgId,
    /// The agent's project.
    pub project_id: ProjectId,
    /// The agent.
    pub agent_id: AgentId,
    /// Its generation.
    pub generation: Generation,
    /// The active bundle when it was opened (APR-003 check b).
    pub bundle_hash: BundleHash,
    /// The apply that made `bundle_hash` active when it was opened, whose applier may not decide
    /// it (APR-003 rule b); `None` only for the probe project, whose bundle has no apply (R79).
    pub opening_apply: Option<ApplyId>,
    /// Binds it to agent, generation and exact call (MCP-004).
    pub grant_hash: GrantHash,
    /// The tool server.
    pub server: ServerRef,
    /// The tool.
    pub tool: String,
    /// The exact JCS bytes the hash covers.
    pub canonical_call: CanonicalCall,
    /// The matching ask rules.
    pub rule_ids: Vec<RuleId>,
    /// 1 in v0.
    pub required_approvals: u8,
    /// The rule's `ask.allow_run_grant`.
    pub widen_allowed: bool,
    /// The rule's `ask.step_up`.
    pub step_up: StepUpRequirement,
    /// Its state.
    pub state: ApprovalState,
    /// Set when `state` is `Refused`.
    pub refusal_reason: Option<RefusalReason>,
    /// When it was opened.
    pub requested_at: TimestampMs,
    /// When it expires.
    pub expires_at: TimestampMs,
    /// When it was decided.
    pub decided_at: Option<TimestampMs>,
    /// The gate decision that opened it.
    pub origin: ApprovalOrigin,
    /// The posted Slack card.
    pub slack: Option<SlackRef>,
    /// Reserved for design/13; empty in v0.
    pub caller_chain: Vec<AgentId>,
}

/// The gate decision that opened an approval.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ApprovalOrigin {
    /// The sandbox.
    pub sandbox_id: SandboxId,
    /// The decision.
    pub decision_id: DecisionId,
    /// OpenShell's request id (correlation).
    pub request_id: String,
}

/// The Slack card posted for an approval (R86).
#[derive(Clone, PartialEq, Eq)]
pub struct SlackRef {
    /// The channel.
    pub channel_id: String,
    /// The message timestamp.
    pub message_ts: String,
    /// The card claims' `n` (16 ASCII characters).
    pub card_nonce: [u8; 16],
}

/// The card nonce helps authenticate button presses (design/03 §3.7); `Debug` hides it.
impl fmt::Debug for SlackRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SlackRef")
            .field("channel_id", &self.channel_id)
            .field("message_ts", &self.message_ts)
            .field("card_nonce", &"[redacted]")
            .finish()
    }
}

/// One recorded decision. Build it with [`ApprovalDecisionRecord::human`] or
/// [`ApprovalDecisionRecord::probe`], which enforce R71; the fields are public for the store,
/// whose CHECKs enforce the same rules (design/15 `approval_decisions`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ApprovalDecisionRecord {
    /// Verified local credential generation, present only for local confirmations.
    pub local_credential_epoch: Option<crate::local_auth::CredentialEpoch>,
    /// The approval.
    pub approval_id: ApprovalId,
    /// `principal:<ulid>` for OIDC and Slack; `system` for the probe (R54, R71).
    pub decided_by: ActorRef,
    /// `Some` iff `via != Probe`.
    pub principal_id: Option<PrincipalId>,
    /// How it was confirmed.
    pub via: StepUpVia,
    /// `oidc:<challenge>:<id-token hash hex16>`, `slack:<envelope>` or `probe:<probe>:<approval>`.
    pub step_up_ref: String,
    /// The decision.
    pub decision: Decision,
    /// `Once` for a deny.
    pub scope: GrantScope,
    /// At most [`MAX_COMMENT_CHARS`].
    pub comment: Option<String>,
    /// When.
    pub at: TimestampMs,
    /// When and why this approve stopped counting toward the quorum (R116); the row stays, so
    /// the principal still cannot decide again. Always `None` for a deny.
    pub voided: Option<(TimestampMs, VoidReason)>,
}

impl ApprovalDecisionRecord {
    /// The record of a human decision on `approval` confirmed by `proof`: `decided_by` and
    /// `principal_id` are the proof's principal, `via` and `step_up_ref` derive from the proof
    /// (R86). The proof must be consistent ([`StepUpProof::is_consistent`]) and bound to exactly
    /// this decision: its `binding_digest` is `StepUpBinding{approval.id, approval.grant_hash,
    /// decision, scope, proof.principal}.digest()` (APR-011). A deny is always `Once`; the
    /// comment is at most [`MAX_COMMENT_CHARS`]. This checks that the proof fits the decision,
    /// not that it is genuine: only proofs from the step-up verifiers may reach it.
    pub fn human(
        approval: &Approval,
        proof: &StepUpProof,
        decision: Decision,
        scope: GrantScope,
        comment: Option<String>,
        at: TimestampMs,
    ) -> Result<Self, InvalidValue> {
        if !proof.is_consistent() {
            return Err(InvalidValue::new(
                "ApprovalDecisionRecord",
                "proof method, challenge and evidence disagree",
            ));
        }
        let binding = StepUpBinding {
            approval_id: approval.id,
            grant_hash: approval.grant_hash,
            decision,
            grant_scope: scope,
            principal: proof.principal,
        };
        if proof.binding_digest != binding.digest() {
            return Err(InvalidValue::new(
                "ApprovalDecisionRecord",
                "proof is bound to another approval, call, decision or scope",
            ));
        }
        if decision == Decision::Deny && scope != GrantScope::Once {
            return Err(InvalidValue::new(
                "ApprovalDecisionRecord",
                "a deny has scope once",
            ));
        }
        if comment
            .as_ref()
            .is_some_and(|c| c.chars().count() > MAX_COMMENT_CHARS)
        {
            return Err(InvalidValue::new(
                "ApprovalDecisionRecord",
                "comment over 512 characters",
            ));
        }
        Ok(Self {
            approval_id: approval.id,
            decided_by: ActorRef::principal(proof.principal),
            principal_id: Some(proof.principal),
            local_credential_epoch: proof.local_credential_epoch(),
            via: proof.via(),
            step_up_ref: proof.step_up_ref(),
            decision,
            scope,
            comment,
            at,
            voided: None,
        })
    }

    /// The probe's own decision (owner decision O10, R71): approve, scope `Run`, by `system`,
    /// via `Probe`, no principal. Only `ApprovalBook::decide_probe` builds it, for `fort-probe`
    /// approvals. `probe_id` is 1–64 printable ASCII characters without `:`.
    pub fn probe(
        approval_id: ApprovalId,
        probe_id: &str,
        at: TimestampMs,
    ) -> Result<Self, InvalidValue> {
        if !(1..=64).contains(&probe_id.len())
            || !probe_id.bytes().all(|c| c.is_ascii_graphic() && c != b':')
        {
            return Err(InvalidValue::new(
                "ApprovalDecisionRecord",
                "probe id must be 1-64 printable ASCII characters without ':'",
            ));
        }
        Ok(Self {
            approval_id,
            decided_by: ActorRef::system(),
            principal_id: None,
            local_credential_epoch: None,
            via: StepUpVia::Probe,
            step_up_ref: format!("probe:{probe_id}:{approval_id}"),
            decision: Decision::Approve,
            scope: GrantScope::Run,
            comment: None,
            at,
            voided: None,
        })
    }
}

text_enum!(
    /// The state of a grant.
    GrantState {
        /// Usable.
        Active => "active",
        /// All uses consumed.
        Exhausted => "exhausted",
        /// Past `expires_at`.
        Expired => "expired",
        /// Revoked (see `revoked_reason`).
        Revoked => "revoked",
    }
);

/// What an approved decision creates.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Grant {
    /// Its id.
    pub id: GrantId,
    /// The approval.
    pub approval_id: ApprovalId,
    /// The agent.
    pub agent_id: AgentId,
    /// Its generation.
    pub generation: Generation,
    /// The exact call.
    pub grant_hash: GrantHash,
    /// Once or run.
    pub scope: GrantScope,
    /// 1 for once; `approvals.run_grant_max_uses` for run.
    pub max_uses: u32,
    /// Uses left.
    pub remaining_uses: u32,
    /// Its state.
    pub state: GrantState,
    /// When it was created.
    pub created_at: TimestampMs,
    /// When it expires.
    pub expires_at: TimestampMs,
    /// Last consumption.
    pub last_used_at: Option<TimestampMs>,
    /// Set when `state` is `Revoked`.
    pub revoked_reason: Option<RefusalReason>,
}

/// The grant index key: one agent generation's exact call.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct GrantKey {
    /// The agent.
    pub agent_id: AgentId,
    /// Its generation.
    pub generation: Generation,
    /// The exact call.
    pub grant_hash: GrantHash,
}

text_enum!(
    /// The state of a step-up challenge.
    ChallengeState {
        /// Waiting for the human.
        Waiting => "waiting",
        /// Proof received and consumed.
        Completed => "completed",
        /// Failed (see [`StepUpFailure`]).
        Failed => "failed",
        /// Nobody finished it.
        Abandoned => "abandoned",
        /// Cancelled by the challenger.
        Cancelled => "cancelled",
    }
);

text_enum!(
    /// Why a step-up failed; also the `cause` of the `step_up_failed` ledger kind.
    StepUpFailure {
        /// Authentication older than allowed.
        StaleAuth => "stale_auth",
        /// Signed in as someone else.
        SubjectMismatch => "subject_mismatch",
        /// Nonce differs.
        NonceMismatch => "nonce_mismatch",
        /// Nonce absent.
        NonceMissing => "nonce_missing",
        /// ID token invalid.
        InvalidToken => "invalid_token",
        /// The IdP denied.
        AccessDenied => "access_denied",
        /// The challenge expired.
        Expired => "expired",
        /// The IdP was unreachable.
        IdpUnavailable => "idp_unavailable",
        /// The agent was stopped meanwhile.
        AgentStopped => "agent_stopped",
        /// The approval is no longer pending.
        NotPending => "not_pending",
        /// The principal may not decide it.
        Ineligible => "ineligible",
        /// Nobody finished it.
        Abandoned => "abandoned",
    }
);

/// A persisted step-up challenge (design/03 §3.5). `Debug` hides the nonce.
#[derive(Clone, PartialEq, Eq)]
pub struct StepUpChallenge {
    /// Local credential generation bound at challenge creation; absent for other methods.
    pub local_credential_epoch: Option<crate::local_auth::CredentialEpoch>,
    /// Its id.
    pub id: ChallengeId,
    /// The approval being decided.
    pub approval_id: ApprovalId,
    /// The challenger.
    pub principal_id: PrincipalId,
    /// The decision being confirmed.
    pub decision: Decision,
    /// The scope being confirmed.
    pub scope: GrantScope,
    /// Binds the challenge to the exact call (APR-011).
    pub grant_hash: GrantHash,
    /// 32 random bytes, base64url.
    pub nonce: String,
    /// OIDC device flow in v0.
    pub method: StepUpMethod,
    /// Checked by `decide_and_grant` (APR-011, R98).
    pub binding_digest: BindingDigest,
    /// Its state.
    pub state: ChallengeState,
    /// Set when `state` is `Failed`.
    pub failure: Option<StepUpFailure>,
    /// When it was created.
    pub created_at: TimestampMs,
    /// `min(IdP expires_in, challenge_max_ttl, approval expiry)` (APR-019).
    pub expires_at: TimestampMs,
    /// When its proof was consumed.
    pub consumed_at: Option<TimestampMs>,
}

impl fmt::Debug for StepUpChallenge {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StepUpChallenge")
            .field("id", &self.id)
            .field("local_credential_epoch", &self.local_credential_epoch)
            .field("approval_id", &self.approval_id)
            .field("principal_id", &self.principal_id)
            .field("decision", &self.decision)
            .field("scope", &self.scope)
            .field("grant_hash", &self.grant_hash)
            .field("nonce", &"[redacted]")
            .field("method", &self.method)
            .field("binding_digest", &self.binding_digest)
            .field("state", &self.state)
            .field("failure", &self.failure)
            .field("created_at", &self.created_at)
            .field("expires_at", &self.expires_at)
            .field("consumed_at", &self.consumed_at)
            .finish()
    }
}

#[path = "approval_stop.rs"]
mod stop;
pub use stop::*;

#[cfg(test)]
#[path = "approval_tests.rs"]
mod tests;
