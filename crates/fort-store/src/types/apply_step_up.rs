//! The apply step-up row and the rules every `ApplyStepUpRepo` applies to it (AUTH-019,
//! design/03 §3.18): the SQLite repo and the fake share these, so they cannot drift apart.

use std::time::Duration;

use fort_core::approval::{BindingDigest, ChallengeState, StepUpFailure, StepUpMethod};
use fort_core::ids::{BundleHash, PrincipalId};
use fort_core::ledger::payload::{BundlePreapproved, EntryBody, StepUpRecordMethod, WideningEntry};
use fort_core::ledger::{Actor, LedgerDraft, StreamRef, Via};
use fort_core::local_auth::CredentialEpoch;
use fort_core::runtime::ApplyId;
use fort_core::stepup::{ApplyBinding, ApplyPurpose, StepUpEvidence, StepUpProof};
use fort_core::{ActorRef, ChallengeId};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use super::TimestampMs;
use crate::error::StoreError;

/// The one refusal of a row or proof that does not match its binding.
const MISMATCH: StoreError = StoreError::Constraint("binding_mismatch");

/// The refusal of a row whose method and local credential epoch disagree: a local-password row
/// carries the approver's epoch and every other row carries none (M08h5).
const LOCAL_EPOCH: StoreError = StoreError::Constraint("local_apply_epoch");

/// What `find_valid` and `consume` look a row up by: the bound values of the apply. `principal`
/// is the human an `APPLY` proof must be from; `None` for a pre-approval, which any pre-approver
/// of the same bundle, base and widenings may have given.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ApplyKey {
    /// Apply or pre-approve.
    pub purpose: ApplyPurpose,
    /// The bundle.
    pub bundle_hash: BundleHash,
    /// The active bundle, `None` for the first apply.
    pub base_hash: Option<BundleHash>,
    /// sha256 of the confirmation snapshot.
    pub widening_digest: [u8; 32],
    /// The human the proof must be from; `None` is for a pre-approval only (a key for an
    /// `APPLY` proof with no principal matches nothing).
    pub principal: Option<PrincipalId>,
}

/// The facts a completed challenge keeps (`evidence_json`): enough for `bundle_applied` and
/// `bundle_preapproved` to carry them after the row is gone. Never the ID token itself.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ApplyEvidence {
    /// The step-up method's stored text (`oidc_device` or `local_password`).
    pub method: String,
    /// The IdP's issuer URL.
    pub idp_iss: Option<String>,
    /// The signed-in subject.
    pub subject: Option<String>,
    /// The IdP's `auth_time`.
    pub auth_time: Option<TimestampMs>,
    /// SHA-256 of the ID token.
    pub id_token_sha256: Option<[u8; 32]>,
    /// The nonce matched.
    pub nonce_echoed: Option<bool>,
    /// The `acr` claim.
    pub acr: Option<String>,
    /// `StepUpProof::step_up_ref`.
    pub step_up_ref: String,
    /// When the proof was verified, on the daemon's clock.
    pub verified_at: TimestampMs,
}

impl ApplyEvidence {
    /// The evidence of an OIDC or a local-password proof; any other kind is refused. A local
    /// proof keeps no issuer, subject, token digest or `auth_time`: its `step_up_ref` names the
    /// challenge and the credential epoch that was verified, never a password or verifier.
    pub fn from_proof(p: &StepUpProof) -> Result<Self, StoreError> {
        match &p.evidence {
            StepUpEvidence::Oidc {
                issuer,
                subject,
                id_token_sha256,
                nonce_echoed,
                acr,
            } => Ok(Self {
                method: p.method.as_str().to_owned(),
                idp_iss: Some(issuer.to_string()),
                subject: Some(subject.clone()),
                auth_time: p.auth_time,
                id_token_sha256: Some(*id_token_sha256),
                nonce_echoed: Some(*nonce_echoed),
                acr: acr.clone(),
                step_up_ref: p.step_up_ref(),
                verified_at: p.verified_at,
            }),
            StepUpEvidence::LocalPassword { .. } => Ok(Self {
                method: p.method.as_str().to_owned(),
                idp_iss: None,
                subject: None,
                auth_time: None,
                id_token_sha256: None,
                nonce_echoed: None,
                acr: None,
                step_up_ref: p.step_up_ref(),
                verified_at: p.verified_at,
            }),
            StepUpEvidence::Slack { .. } => Err(StoreError::Constraint("apply_step_up_method")),
        }
    }

    /// The stored JSON.
    pub fn to_json(&self) -> String {
        json!({
            "method": self.method,
            "idp_iss": self.idp_iss,
            "subject": self.subject,
            "auth_time": self.auth_time.map(TimestampMs::as_millis),
            "id_token_sha256": self.id_token_sha256.as_ref().map(hex32),
            "nonce_echoed": self.nonce_echoed,
            "acr": self.acr,
            "step_up_ref": self.step_up_ref,
            "verified_at": self.verified_at.as_millis(),
        })
        .to_string()
    }

    /// Reads the stored JSON; anything else is `Corrupt`.
    pub fn from_json(text: &str) -> Result<Self, StoreError> {
        let v: Value = serde_json::from_str(text).map_err(|_| StoreError::Corrupt)?;
        let str_of = |k: &str| v.get(k).and_then(Value::as_str).map(str::to_owned);
        let ms_of = |k: &str| {
            v.get(k)
                .and_then(Value::as_i64)
                .map(TimestampMs::from_millis)
        };
        Ok(Self {
            method: str_of("method").ok_or(StoreError::Corrupt)?,
            idp_iss: str_of("idp_iss"),
            subject: str_of("subject"),
            auth_time: ms_of("auth_time"),
            id_token_sha256: match v.get("id_token_sha256").and_then(Value::as_str) {
                Some(h) => Some(unhex32(h)?),
                None => None,
            },
            nonce_echoed: v.get("nonce_echoed").and_then(Value::as_bool),
            acr: str_of("acr"),
            step_up_ref: str_of("step_up_ref").ok_or(StoreError::Corrupt)?,
            verified_at: ms_of("verified_at").ok_or(StoreError::Corrupt)?,
        })
    }
}

fn hex32(b: &[u8; 32]) -> String {
    use std::fmt::Write as _;
    b.iter().fold(String::with_capacity(64), |mut out, x| {
        let _ = write!(out, "{x:02x}");
        out
    })
}

fn unhex32(s: &str) -> Result<[u8; 32], StoreError> {
    if s.len() != 64 || !s.is_ascii() {
        return Err(StoreError::Corrupt);
    }
    let mut out = [0u8; 32];
    for (i, b) in out.iter_mut().enumerate() {
        *b = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).map_err(|_| StoreError::Corrupt)?;
    }
    Ok(out)
}

/// One `apply_step_ups` row.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ApplyStepUp {
    /// Its id, which is also the `approval_id` the IdP-bound challenge carries.
    pub id: ChallengeId,
    /// Apply or pre-approve.
    pub purpose: ApplyPurpose,
    /// The caller who began it: a principal, or `break-glass:<uid>` (M08h5).
    pub challenger: ActorRef,
    /// The human who confirms.
    pub principal_id: PrincipalId,
    /// The bundle.
    pub bundle_hash: BundleHash,
    /// The active bundle, `None` for the first apply.
    pub base_hash: Option<BundleHash>,
    /// sha256 of `summary_json`.
    pub widening_digest: [u8; 32],
    /// The confirmation snapshot: JCS, at most 64 KiB, built from the server's own diff.
    pub summary_json: String,
    /// `ApplyBinding::challenge_binding(id)`.
    pub binding_digest: BindingDigest,
    /// 32 random bytes, base64url.
    pub nonce: String,
    /// OIDC device flow, or the approver's local password (M08h5).
    pub method: StepUpMethod,
    /// The approver's credential epoch the challenge was begun against: `Some` exactly when
    /// `method` is the local password. A guard, not part of the binding: `complete` and
    /// `consume` re-check it against the account in their own transaction.
    pub local_credential_epoch: Option<CredentialEpoch>,
    /// Its state.
    pub state: ChallengeState,
    /// Set when `state` is `Failed`.
    pub failure: Option<StepUpFailure>,
    /// The verified evidence, set at `complete`.
    pub evidence: Option<ApplyEvidence>,
    /// When it was created.
    pub created_at: TimestampMs,
    /// The challenge's own lifetime.
    pub expires_at: TimestampMs,
    /// When it completed, on the daemon's clock.
    pub completed_at: Option<TimestampMs>,
    /// Until when the proof may be used.
    pub valid_until: Option<TimestampMs>,
    /// When the proof was spent.
    pub consumed_at: Option<TimestampMs>,
    /// The apply that spent it.
    pub consumed_by_apply: Option<ApplyId>,
}

impl ApplyStepUp {
    /// The binding the row stands for, from its own columns.
    pub fn binding(&self) -> ApplyBinding {
        ApplyBinding {
            purpose: self.purpose,
            bundle_hash: self.bundle_hash,
            base_hash: self.base_hash,
            widening_digest: self.widening_digest,
            principal: self.principal_id,
        }
    }

    /// The one place a row is trusted: `sha256(summary_json)` is the `widening_digest` column,
    /// and the binding rebuilt from the row's columns is the stored `binding_digest`. Anything
    /// else (a changed snapshot, or any one bound column) is `Constraint("binding_mismatch")`.
    pub fn verify_binding(&self) -> Result<(), StoreError> {
        let digest: [u8; 32] = Sha256::digest(self.summary_json.as_bytes()).into();
        if digest == self.widening_digest
            && self.binding().challenge_binding(self.id) == self.binding_digest
        {
            Ok(())
        } else {
            Err(MISMATCH)
        }
    }

    /// The tie between `method` and `local_credential_epoch`: a local-password row carries the
    /// approver's epoch and any other row carries none, else `Constraint("local_apply_epoch")`.
    /// The column cannot enforce it (SQLite's `ADD COLUMN`), so every write and read does.
    pub fn verify_local(&self) -> Result<(), StoreError> {
        if (self.method == StepUpMethod::LocalPassword) == self.local_credential_epoch.is_some() {
            Ok(())
        } else {
            Err(LOCAL_EPOCH)
        }
    }

    /// Completed, unspent and not past `valid_until` at `now`.
    pub fn is_valid_at(&self, now: TimestampMs) -> bool {
        self.state == ChallengeState::Completed
            && self.consumed_at.is_none()
            && self.valid_until.is_some_and(|v| now < v)
    }

    /// Whether the bound values are `key`'s.
    pub fn matches(&self, key: &ApplyKey) -> bool {
        // An `APPLY` proof belongs to the human who confirmed it, so a key for one must name
        // that human; only a pre-approval may be looked up with no principal.
        let who = match key.principal {
            Some(p) => p == self.principal_id,
            None => key.purpose == ApplyPurpose::Preapprove,
        };
        self.purpose == key.purpose
            && self.bundle_hash == key.bundle_hash
            && self.base_hash == key.base_hash
            && self.widening_digest == key.widening_digest
            && who
    }

    /// The row after `proof` completes it at `now`, usable for `ttl`. A row that is not waiting
    /// or is past its expiry is `Conflict`; a row or proof that does not match the binding is
    /// `Constraint("binding_mismatch")`.
    pub fn completed(
        &self,
        proof: &StepUpProof,
        ttl: Duration,
        now: TimestampMs,
    ) -> Result<Self, StoreError> {
        if self.state != ChallengeState::Waiting || now >= self.expires_at {
            return Err(StoreError::Conflict);
        }
        self.verify_binding()?;
        self.verify_local()?;
        // A proof completes only a row of its own method, and a local one only at the epoch
        // the row was begun against, so a local proof can never complete an OIDC row or the
        // reverse (AUTH-019).
        if proof.binding_digest != self.binding_digest
            || proof.principal != self.principal_id
            || proof.challenge != Some(self.id)
            || proof.method.as_str() != self.method.as_str()
            || proof.local_credential_epoch() != self.local_credential_epoch
        {
            return Err(MISMATCH);
        }
        Ok(Self {
            state: ChallengeState::Completed,
            evidence: Some(ApplyEvidence::from_proof(proof)?),
            completed_at: Some(now),
            valid_until: Some(now.saturating_add(ttl)),
            ..self.clone()
        })
    }

    /// The row after the apply `by` spends it at `now`: it must be valid, intact and `key`'s,
    /// else `Conflict` (spent, expired or not completed) or `Constraint("binding_mismatch")`.
    pub fn consumed(
        &self,
        key: &ApplyKey,
        by: ApplyId,
        now: TimestampMs,
    ) -> Result<Self, StoreError> {
        if !self.is_valid_at(now) {
            return Err(StoreError::Conflict);
        }
        self.verify_binding()?;
        self.verify_local()?;
        if !self.matches(key) {
            return Err(MISMATCH);
        }
        Ok(Self {
            consumed_at: Some(now),
            consumed_by_apply: Some(by),
            ..self.clone()
        })
    }

    /// `bundle_preapproved` for this completed pre-approval, on `system`, the confirming human
    /// as its actor.
    pub fn preapproved_draft(&self) -> Result<LedgerDraft, StoreError> {
        let (Some(ev), Some(at), Some(until)) =
            (&self.evidence, self.completed_at, self.valid_until)
        else {
            return Err(StoreError::Corrupt);
        };
        // The ledger's method, and the way the actor reached Fort, follow the row's method; a
        // local row never reads as an OIDC sign-in (and its evidence has no issuer or time).
        let (method, via) = match ev.method.as_str() {
            "oidc_device" => (StepUpRecordMethod::OidcDevice, Via::Oidc),
            "local_password" => (StepUpRecordMethod::LocalPassword, Via::LocalPassword),
            _ => return Err(StoreError::Corrupt),
        };
        let body = EntryBody::BundlePreapproved(BundlePreapproved {
            bundle_hash: self.bundle_hash,
            base_hash: self.base_hash,
            by: self.principal_id,
            challenger: self.challenger.clone(),
            method,
            idp_iss: ev.idp_iss.clone(),
            auth_time: ev.auth_time,
            step_up_ref: ev.step_up_ref.clone(),
            valid_until: until,
            widenings: self.widenings()?,
        });
        let actor = Actor::Principal {
            principal_id: self.principal_id,
            via,
            display: None,
        };
        LedgerDraft::new(StreamRef::System.id(), at, actor, None, body)
            .map_err(|_| StoreError::Corrupt)
    }

    /// The widening entries of the snapshot.
    fn widenings(&self) -> Result<Vec<WideningEntry>, StoreError> {
        let v: Value = serde_json::from_str(&self.summary_json).map_err(|_| StoreError::Corrupt)?;
        let items = v
            .get("widenings")
            .and_then(Value::as_array)
            .ok_or(StoreError::Corrupt)?;
        items
            .iter()
            .map(|w| {
                let text = |k: &str| {
                    w.get(k)
                        .and_then(Value::as_str)
                        .map(str::to_owned)
                        .ok_or(StoreError::Corrupt)
                };
                Ok(WideningEntry {
                    d_code: text("d_code")?,
                    scope: text("scope")?,
                    subject: text("subject")?,
                    detail: text("detail")?,
                })
            })
            .collect()
    }
}
