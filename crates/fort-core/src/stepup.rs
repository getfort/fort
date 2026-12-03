//! The step-up interface: the `OidcStepUp` trait, `StepUpBinding`, `PrincipalOidc`, `DeviceStart`,
//! `StepUpProof`, `StepUpEvidence` and the single `StepUpError` (design/03 §2.4, design/05 §2.9,
//! R86). This is the only step-up interface: `fort-authn` implements it, the API and
//! `fort-notify-slack` turn a proof into an `ApprovalBook::decide` input.

use std::time::Duration;

use async_trait::async_trait;
use sha2::{Digest, Sha256};

use crate::approval::{
    ApprovalId, BindingDigest, ChallengeId, Decision, GrantScope, StepUpChallenge, StepUpFailure,
    StepUpMethod, StepUpVia,
};
use crate::error::InvalidValue;
use crate::ids::{
    BundleHash, GroupKey, IssuerUrl, PrincipalId, SlackTeamId, SlackUserId, hex_lower,
};
use crate::mcp::GrantHash;
use crate::time::TimestampMs;

/// Domain separator of the binding digest.
const BINDING_DOMAIN: &[u8] = b"fort/step-up/v1";

/// What a human confirms; its digest is what a challenge row and a proof carry (APR-011,
/// AUTH-010).
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize)]
pub struct StepUpBinding {
    /// The approval.
    pub approval_id: ApprovalId,
    /// The approval's exact call.
    pub grant_hash: GrantHash,
    /// The decision confirmed.
    pub decision: Decision,
    /// The scope confirmed.
    pub grant_scope: GrantScope,
    /// Who confirms.
    pub principal: PrincipalId,
}

impl StepUpBinding {
    /// `sha256("fort/step-up/v1" ‖ 0x00 ‖ JCS(self))`.
    pub fn digest(&self) -> BindingDigest {
        let digest: [u8; 32] = Sha256::new()
            .chain_update(BINDING_DOMAIN)
            .chain_update([0u8])
            .chain_update(self.jcs())
            .finalize()
            .into();
        BindingDigest::from_bytes(digest)
    }

    /// The RFC 8785 form. Every value is an ASCII string that needs no escaping (ULIDs, lowercase
    /// hex, lowercase words) and the keys are written in sorted order, so this is exactly JCS and
    /// cannot fail.
    fn jcs(&self) -> String {
        format!(
            r#"{{"approval_id":"{}","decision":"{}","grant_hash":"{}","grant_scope":"{}","principal":"{}"}}"#,
            self.approval_id, self.decision, self.grant_hash, self.grant_scope, self.principal
        )
    }
}

/// Domain separator of the apply binding's digest (AUTH-019).
const APPLY_DOMAIN: &[u8] = b"fort/step-up/apply/v1";

/// What an apply step-up is for (AUTH-019).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, serde::Serialize)]
#[serde(rename_all = "lowercase")]
pub enum ApplyPurpose {
    /// A human proves this apply, for their own `ApplyBundle`.
    Apply,
    /// A human approves this bundle, on this active bundle, for a CI service account.
    Preapprove,
}

impl ApplyPurpose {
    /// The text form, as stored and as hashed.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Apply => "apply",
            Self::Preapprove => "preapprove",
        }
    }
}

impl std::str::FromStr for ApplyPurpose {
    type Err = InvalidValue;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "apply" => Ok(Self::Apply),
            "preapprove" => Ok(Self::Preapprove),
            _ => Err(InvalidValue::new(
                "ApplyPurpose",
                "must be apply or preapprove",
            )),
        }
    }
}

/// What a human confirms for an apply: one bundle on one active bundle with one set of
/// widenings (AUTH-019, design/03 §3.18). `widening_digest` is the sha256 of the stored
/// confirmation snapshot, so a changed diff or compile environment is another binding.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ApplyBinding {
    /// Apply or pre-approve.
    pub purpose: ApplyPurpose,
    /// The bundle to apply.
    pub bundle_hash: BundleHash,
    /// The active bundle it applies on top of; `None` for the first apply.
    pub base_hash: Option<BundleHash>,
    /// sha256 of the confirmation snapshot.
    pub widening_digest: [u8; 32],
    /// Who confirms.
    pub principal: PrincipalId,
}

impl ApplyBinding {
    /// `sha256("fort/step-up/apply/v1" ‖ 0x00 ‖ JCS(self))`.
    pub fn digest(&self) -> BindingDigest {
        let digest: [u8; 32] = Sha256::new()
            .chain_update(APPLY_DOMAIN)
            .chain_update([0u8])
            .chain_update(self.jcs())
            .finalize()
            .into();
        BindingDigest::from_bytes(digest)
    }

    /// [`Self::digest`] as the `grant_hash` of the challenge handed to `OidcStepUp`.
    pub fn hash(&self) -> GrantHash {
        GrantHash::from_bytes(*self.digest().as_bytes())
    }

    /// The digest the IdP-bound challenge carries: an approval-shaped [`StepUpBinding`] whose
    /// `approval_id` is the challenge's own ULID and whose `grant_hash` is [`Self::hash`]
    /// (decision `Approve`, scope `Once`), which is exactly what `OidcStepUp` rebuilds.
    pub fn challenge_binding(&self, challenge: ChallengeId) -> BindingDigest {
        StepUpBinding {
            approval_id: ApprovalId::from_ulid(challenge.ulid()),
            grant_hash: self.hash(),
            decision: Decision::Approve,
            grant_scope: GrantScope::Once,
            principal: self.principal,
        }
        .digest()
    }

    /// The RFC 8785 form: ASCII strings that need no escaping, keys in sorted order. A missing
    /// base bundle is the empty string.
    fn jcs(&self) -> String {
        let base = self.base_hash.map(|h| h.to_string()).unwrap_or_default();
        format!(
            r#"{{"base_hash":"{base}","bundle_hash":"{}","principal":"{}","purpose":"{}","widening_digest":"{}"}}"#,
            self.bundle_hash,
            self.principal,
            self.purpose.as_str(),
            hex_lower(&self.widening_digest),
        )
    }
}

/// The challenger's OIDC identity, from the principal row.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PrincipalOidc {
    /// The principal.
    pub principal: PrincipalId,
    /// Its issuer (`oidc_iss`).
    pub issuer: IssuerUrl,
    /// Its subject (`oidc_sub`).
    pub subject: String,
}

/// The RFC 8628 device-authorization answer shown to the challenger. Never contains the
/// device code; `Debug` also hides the user code, which is shown to the human only.
#[derive(Clone, PartialEq, Eq)]
pub struct DeviceStart {
    /// The code the human enters.
    pub user_code: String,
    /// Where to enter it.
    pub verification_uri: String,
    /// The URI with the code filled in.
    pub verification_uri_complete: Option<String>,
    /// Lifetime of the device code.
    pub expires_in: Duration,
    /// Poll interval.
    pub interval: Duration,
}

impl std::fmt::Debug for DeviceStart {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DeviceStart")
            .field("user_code", &"[redacted]")
            .field("verification_uri", &self.verification_uri)
            .field(
                "verification_uri_complete",
                &self
                    .verification_uri_complete
                    .as_ref()
                    .map(|_| "[redacted]"),
            )
            .field("expires_in", &self.expires_in)
            .field("interval", &self.interval)
            .finish()
    }
}

/// The OIDC device-flow step-up (design/03 §3.5), implemented by `fort-authn` (M07c) and driven by
/// the API (M05e).
#[async_trait]
pub trait OidcStepUp: Send + Sync {
    /// Starts a device authorization at the issuer of `c.method` for the challenge the API built.
    /// The device code stays inside the implementation, keyed by `c.id`.
    async fn begin(
        &self,
        c: &StepUpChallenge,
        principal: &PrincipalOidc,
    ) -> Result<DeviceStart, StepUpError>;

    /// Polls until tokens or a terminal error, validates the ID token against `c` and
    /// `principal` (design/03 §3.6), and returns the proof.
    async fn await_proof(
        &self,
        c: &StepUpChallenge,
        principal: &PrincipalOidc,
    ) -> Result<StepUpProof, StepUpError>;

    /// Drops the device code of a cancelled, failed or expired challenge. Idempotent.
    fn forget(&self, id: ChallengeId);
}

/// The one proof type: from `OidcStepUp::await_proof` (OIDC) or authn's Slack verifier.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StepUpProof {
    /// `Some` for OIDC; `None` for Slack.
    pub challenge: Option<ChallengeId>,
    /// How the human proved presence.
    pub method: StepUpMethod,
    /// Who.
    pub principal: PrincipalId,
    /// `StepUpBinding{…, principal}.digest()` of what the human confirmed.
    pub binding_digest: BindingDigest,
    /// When the proof was verified.
    pub verified_at: TimestampMs,
    /// The IdP's `auth_time` (OIDC only).
    pub auth_time: Option<TimestampMs>,
    /// Fresh (OIDC) or cached within `slack_group_max_age` (Slack).
    pub groups: Vec<GroupKey>,
    /// What was verified.
    pub evidence: StepUpEvidence,
}

/// The verified facts behind a proof.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StepUpEvidence {
    /// A newly verified local password; never a password or verifier.
    LocalPassword {
        /// Credential generation that was verified.
        credential_epoch: crate::local_auth::CredentialEpoch,
    },
    /// An OIDC ID token.
    Oidc {
        /// Its issuer.
        issuer: IssuerUrl,
        /// Its subject.
        subject: String,
        /// SHA-256 of the raw ID token (the token itself is never kept).
        id_token_sha256: [u8; 32],
        /// The nonce matched.
        nonce_echoed: bool,
        /// The `acr` claim.
        acr: Option<String>,
    },
    /// A Slack button press by a linked user.
    Slack {
        /// The workspace.
        team: SlackTeamId,
        /// The user.
        user: SlackUserId,
        /// When the button was pressed (Slack's `action_ts`).
        action_ts: String,
        /// The card's message timestamp (Slack's `message.ts`).
        message_ts: String,
    },
}

impl StepUpProof {
    /// Local credential generation, derived only from typed local evidence.
    pub const fn local_credential_epoch(&self) -> Option<crate::local_auth::CredentialEpoch> {
        match self.evidence {
            StepUpEvidence::LocalPassword { credential_epoch } => Some(credential_epoch),
            _ => None,
        }
    }
    /// True when method, challenge and evidence agree: an OIDC device flow has a challenge and
    /// OIDC evidence; a Slack press has neither a challenge nor OIDC evidence (design/03 §2.4).
    pub fn is_consistent(&self) -> bool {
        if matches!(
            (&self.method, self.challenge, &self.evidence),
            (
                StepUpMethod::LocalPassword,
                Some(_),
                StepUpEvidence::LocalPassword { .. }
            )
        ) {
            return self.groups.is_empty() && self.auth_time.is_none();
        }
        matches!(
            (&self.method, self.challenge, &self.evidence),
            (
                StepUpMethod::OidcDevice { .. },
                Some(_),
                StepUpEvidence::Oidc { .. }
            ) | (StepUpMethod::Slack, None, StepUpEvidence::Slack { .. })
        )
    }

    /// `Oidc` for an OIDC device flow, `Slack` for Slack; never `Probe`.
    pub fn via(&self) -> StepUpVia {
        match self.method {
            StepUpMethod::OidcDevice { .. } => StepUpVia::Oidc,
            StepUpMethod::Slack => StepUpVia::Slack,
            StepUpMethod::LocalPassword => StepUpVia::LocalPassword,
        }
    }

    /// The decision record's `step_up_ref`: `oidc:<challenge>:<sha256(id_token) hex16>` or
    /// `slack:<action_ts>:<user_id>:<message_ts>` (design/03 §2.1).
    pub fn step_up_ref(&self) -> String {
        match &self.evidence {
            StepUpEvidence::LocalPassword { credential_epoch } => {
                let challenge = self.challenge.map(|c| c.to_string()).unwrap_or_default();
                format!("local_password:{challenge}:{}", credential_epoch.get())
            }
            StepUpEvidence::Oidc {
                id_token_sha256, ..
            } => {
                let challenge = self.challenge.map(|c| c.to_string()).unwrap_or_default();
                let mut hash = hex_lower(id_token_sha256);
                hash.truncate(16);
                format!("oidc:{challenge}:{hash}")
            }
            StepUpEvidence::Slack {
                user,
                action_ts,
                message_ts,
                ..
            } => format!("slack:{action_ts}:{user}:{message_ts}"),
        }
    }
}

/// Why a step-up could not complete (variants owned by design/05 §2.9).
#[derive(thiserror::Error, Debug, Clone, PartialEq, Eq)]
pub enum StepUpError {
    /// Service accounts and break-glass callers cannot step up.
    #[error("no step-up method available for this principal")]
    MethodUnavailable,
    /// Someone other than the challenger.
    #[error("caller is not the challenger")]
    NotChallenger,
    /// The challenge expired.
    #[error("challenge expired")]
    Expired,
    /// The challenge was already used.
    #[error("challenge already consumed")]
    AlreadyConsumed,
    /// The proof is bound to something else.
    #[error("binding mismatch")]
    BindingMismatch,
    /// Signed in as someone else.
    #[error("signed-in subject is not the challenger")]
    SubjectMismatch,
    /// Authentication older than allowed.
    #[error("authentication too old: {0:?}")]
    StaleAuthentication(Duration),
    /// No `auth_time` in the ID token.
    #[error("auth_time missing")]
    AuthTimeMissing,
    /// The nonce differs.
    #[error("nonce mismatch")]
    NonceMismatch,
    /// The ID token has no nonce while `step_up.oidc.require_nonce` is set (design/03 §3.6 step 6).
    #[error("nonce missing")]
    NonceMissing,
    /// The ID token fails signature, issuer, audience or lifetime checks (design/03 §3.6 steps
    /// 1–3).
    #[error("invalid ID token")]
    InvalidToken,
    /// The IdP denied.
    #[error("identity provider denied")]
    IdpDenied,
    /// The IdP was unreachable.
    #[error("identity provider unavailable")]
    IdpUnavailable,
    /// The Slack user is not linked to a principal.
    #[error("Slack user not linked")]
    SlackUserNotLinked,
    /// Cached groups too old.
    #[error("cached groups too old; sign in with `fort login`")]
    SlackGroupsStale,
    /// The principal is disabled.
    #[error("principal disabled")]
    PrincipalDisabled,
    /// An invariant failed.
    #[error("internal")]
    Internal,
}

impl StepUpError {
    /// The failure to record on the challenge (`step_up_challenges.failure`, the `step_up_failed`
    /// cause), or `None` when the error does not end the challenge: a call by someone other than
    /// the challenger, an already consumed or mismatched challenge (nothing is written, R103), a
    /// Slack press (no challenge), or an internal error (R108).
    pub fn failure(&self) -> Option<StepUpFailure> {
        match self {
            Self::MethodUnavailable | Self::PrincipalDisabled => Some(StepUpFailure::Ineligible),
            Self::Expired => Some(StepUpFailure::Expired),
            Self::SubjectMismatch => Some(StepUpFailure::SubjectMismatch),
            Self::StaleAuthentication(_) | Self::AuthTimeMissing => Some(StepUpFailure::StaleAuth),
            Self::NonceMismatch => Some(StepUpFailure::NonceMismatch),
            Self::NonceMissing => Some(StepUpFailure::NonceMissing),
            Self::InvalidToken => Some(StepUpFailure::InvalidToken),
            Self::IdpDenied => Some(StepUpFailure::AccessDenied),
            Self::IdpUnavailable => Some(StepUpFailure::IdpUnavailable),
            Self::NotChallenger
            | Self::AlreadyConsumed
            | Self::BindingMismatch
            | Self::SlackUserNotLinked
            | Self::SlackGroupsStale
            | Self::Internal => None,
        }
    }
}

#[cfg(test)]
#[path = "stepup_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "stepup_apply_tests.rs"]
mod apply_tests;
