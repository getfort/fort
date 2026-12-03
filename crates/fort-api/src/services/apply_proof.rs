//! Step 6b of `ApplyBundle` (O1, API-013, design/06 §3.13): an apply whose diff widens what
//! agents may do commits only with a proof that fits it. A human (an OIDC user) names a
//! completed `APPLY` step-up of their own; a service account or break-glass needs a live
//! `PREAPPROVE` that a human confirmed for the same bundle, active bundle and widenings (an OIDC
//! human, or a local person who confirmed with their password: M08h5); a local account has no
//! proof of its own to give and is never exempt.
//!
//! [`require`] runs under the apply mutex, after the locked replay lookup and the second CAS
//! check, so a replay is never turned into a refusal. The proof is then spent by the stage, in
//! its own transaction (`StageApply.step_up_use`); [`Proof::recheck_approver`] runs just before.

use std::sync::Arc;
use std::time::Duration;

use fort_core::approval::{ChallengeState, StepUpMethod};
use fort_core::identity::{AuthVia, Caller, CallerPrincipal, IssuerName, PrincipalKind};
use fort_core::ledger::payload::{AuthorisedBy, AuthorisedKind, StepUpRecordMethod};
use fort_core::local_auth::CredentialEpoch;
use fort_core::stepup::ApplyPurpose;
use fort_core::{BundleHash, ChallengeId, PrincipalId, TimestampMs};
use fort_store::repos::{ApplyStepUpRepo, IdentityRepo};
use fort_store::types::{ApplyKey, ApplyStepUp, LocalAccountState, Principal, StepUpUse};
use tonic::Code;

use super::apply_rbac::Requirement;
use super::apply_stepup_snapshot::{Snapshot, TooLarge};
use super::state::Services;
use crate::error::ApiError;
use fort_proto::v1::ErrorCode;

/// Why an apply is refused for want of a proof (API-013).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StepUpRefusal {
    /// No proof: `FAILED_PRECONDITION` / `STEP_UP_REQUIRED`.
    Required(Needs),
    /// A proof that does not fit: `PERMISSION_DENIED` / `STEP_UP_INVALID`.
    Invalid(Invalid),
}

/// What the caller is missing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Needs {
    /// A caller who can sign in names none (no reason: it can step up).
    Proof,
    /// The proof cannot exist here (no repo, or a caller who can never step up): fail closed.
    Unavailable,
    /// A service account or break-glass with no live pre-approval for this diff: a human
    /// pre-approves it first, a local person with `--approver <login>` or an OIDC human.
    Preapproval,
    /// The diff is too large to confirm in one step-up.
    SummaryTooLarge,
    /// A local account: it has no step-up route until M08h5, and a pre-approval cannot serve it.
    LocalAccount,
    /// A staged widening apply with no recorded proof (staged before O1); it was cancelled.
    NoRecordedProof,
}

/// Why a named or stored proof does not fit.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Invalid {
    /// No such challenge.
    UnknownChallenge,
    /// Waiting, failed, cancelled or abandoned.
    ChallengeNotComplete,
    /// Past its `valid_until`.
    ChallengeExpired,
    /// Already spent by an apply.
    ChallengeConsumed,
    /// A `PREAPPROVE` id from a human, an `APPLY` id from a service account or break-glass.
    WrongPurpose,
    /// Another bundle, active bundle, widening digest or principal (or a row that fails its
    /// binding check).
    BindingMismatch,
    /// The pre-approver is disabled, gone, or no longer holds a permission the apply needs.
    ApproverRevoked,
}

impl StepUpRefusal {
    /// The client's message: a fixed text that never echoes an id or a hash.
    pub(crate) const fn message(self) -> &'static str {
        match self {
            Self::Required(Needs::Proof) => {
                "this apply widens what agents may do and needs a sign-in step-up"
            }
            Self::Required(Needs::Unavailable) => {
                "this apply widens what agents may do; a human must pre-approve it first"
            }
            Self::Required(Needs::Preapproval) => {
                "this apply widens what agents may do; pre-approve it first: ask a local person with --pre-approve --approver <login>, or have a signed-in human run --pre-approve"
            }
            Self::Required(Needs::SummaryTooLarge) => {
                "this apply changes too much to confirm in one step-up; split it into smaller applies"
            }
            Self::Required(Needs::LocalAccount) => {
                "a local account cannot apply a policy that widens what agents may do yet; apply it with an OIDC account"
            }
            Self::Required(Needs::NoRecordedProof) => {
                "this staged apply has no recorded sign-in and was cancelled; apply the policy again"
            }
            Self::Invalid(_) => "the step-up does not authorise this apply",
        }
    }

    /// `ErrorDetail.reason`: empty for a caller who can simply sign in.
    pub(crate) const fn reason(self) -> &'static str {
        match self {
            Self::Required(Needs::Proof) => "",
            Self::Required(Needs::Unavailable) => "step_up_unavailable",
            Self::Required(Needs::Preapproval) => "preapproval_required",
            Self::Required(Needs::SummaryTooLarge) => "summary_too_large",
            Self::Required(Needs::LocalAccount) => "local_account",
            Self::Required(Needs::NoRecordedProof) => "step_up_missing",
            Self::Invalid(Invalid::UnknownChallenge) => "unknown_challenge",
            Self::Invalid(Invalid::ChallengeNotComplete) => "challenge_not_complete",
            Self::Invalid(Invalid::ChallengeExpired) => "challenge_expired",
            Self::Invalid(Invalid::ChallengeConsumed) => "challenge_consumed",
            Self::Invalid(Invalid::WrongPurpose) => "wrong_purpose",
            Self::Invalid(Invalid::BindingMismatch) => "binding_mismatch",
            Self::Invalid(Invalid::ApproverRevoked) => "approver_revoked",
        }
    }

    /// The gRPC code and `ErrorCode`.
    pub(crate) const fn code(self) -> (Code, ErrorCode) {
        match self {
            Self::Required(_) => (Code::FailedPrecondition, ErrorCode::StepUpRequired),
            Self::Invalid(_) => (Code::PermissionDenied, ErrorCode::StepUpInvalid),
        }
    }
}

fn refuse(r: StepUpRefusal) -> ApiError {
    ApiError::StepUp(r)
}

fn invalid(r: Invalid) -> ApiError {
    refuse(StepUpRefusal::Invalid(r))
}

/// What step 6b needs, packed before the mutex is taken: the caller, the confirmation snapshot
/// of the server's own diff (built by the same function `BeginApplyStepUp` uses), the
/// requirements of step 5, the two bundle hashes, and the challenge the request names (or "").
pub(super) struct ProofInput {
    pub(super) caller: Arc<Caller>,
    pub(super) snapshot: Result<Snapshot, TooLarge>,
    pub(super) requirements: Vec<Requirement>,
    pub(super) bundle: BundleHash,
    pub(super) base: Option<BundleHash>,
    pub(super) named: String,
}

/// The proof an apply spends.
pub(super) struct Proof {
    /// What the stage spends.
    pub(super) use_: StepUpUse,
    /// How the apply was authorised, for `bundle_applied` and the stored envelope.
    pub(super) authorised_by: AuthorisedBy,
    /// A pre-approval's approver, checked again just before the stage; `None` for an `APPLY`
    /// proof, whose human is the caller (already checked live at step 5).
    approver: Option<ApproverRef>,
    requirements: Vec<Requirement>,
}

/// The pre-approver, by the method they confirmed with.
enum ApproverRef {
    /// An OIDC human, through this issuer.
    Oidc(PrincipalId, IssuerName),
    /// A local person, at the credential epoch they confirmed at; the challenge is the session
    /// reference of the `Caller` that is asked about their permissions.
    Local(PrincipalId, CredentialEpoch, ChallengeId),
}

/// The caller's path. A `match` with no wildcard: a new kind or caller does not compile until it
/// is decided here (API-013).
enum Path {
    /// An OIDC human: their own `APPLY` proof.
    Human(PrincipalId),
    /// A service account or break-glass: a human's live pre-approval.
    Preapproved,
    /// A local account: no proof exists until M08h5; never exempt.
    Never,
}

fn path_of(p: &CallerPrincipal) -> Path {
    match p {
        CallerPrincipal::Principal { id, kind } => match kind {
            PrincipalKind::User => Path::Human(*id),
            PrincipalKind::ServiceAccount => Path::Preapproved,
            PrincipalKind::LocalUser => Path::Never,
        },
        CallerPrincipal::BreakGlass => Path::Preapproved,
    }
}

/// Step 6b under the mutex: no input is no proof needed (the diff does not widen); otherwise the
/// proof that fits. Nothing is spent here, and the pre-approver is checked again later, by
/// [`Proof::recheck_approver`], immediately before the stage.
pub(super) async fn admit(
    s: &Services,
    input: Option<ProofInput>,
) -> Result<Option<Proof>, ApiError> {
    let Some(input) = input else {
        return Ok(None);
    };
    Ok(Some(require(s, input).await?))
}

/// The proof that fits this apply, or the refusal. Nothing is spent here.
pub(super) async fn require(s: &Services, input: ProofInput) -> Result<Proof, ApiError> {
    let ProofInput {
        caller,
        snapshot,
        requirements,
        bundle,
        base,
        named,
    } = input;
    let snapshot = snapshot.map_err(|_| refuse(StepUpRefusal::Required(Needs::SummaryTooLarge)))?;
    let (purpose, principal) = match path_of(&caller.principal) {
        Path::Human(id) => (ApplyPurpose::Apply, Some(id)),
        Path::Preapproved => (ApplyPurpose::Preapprove, None),
        Path::Never => return Err(refuse(StepUpRefusal::Required(Needs::LocalAccount))),
    };
    // Without the repo no proof can exist: fail closed.
    let Some(repo) = s.apply_step_ups.as_ref() else {
        return Err(refuse(StepUpRefusal::Required(Needs::Unavailable)));
    };
    let key = ApplyKey {
        purpose,
        bundle_hash: bundle,
        base_hash: base,
        widening_digest: snapshot.digest,
        principal,
    };
    let now = s.clock.now();
    let row = if named.is_empty() {
        match principal {
            // A human must name their proof.
            Some(_) => return Err(refuse(StepUpRefusal::Required(Needs::Proof))),
            None => repo
                .find_valid(&key, now)
                .await?
                .ok_or_else(|| refuse(StepUpRefusal::Required(Needs::Preapproval)))?,
        }
    } else {
        named_row(repo.as_ref(), &named, &key, now).await?
    };
    proof_of(&row, key, purpose, requirements)
}

/// The row a request names, through the checks in their fixed order.
async fn named_row(
    repo: &dyn ApplyStepUpRepo,
    named: &str,
    key: &ApplyKey,
    now: TimestampMs,
) -> Result<ApplyStepUp, ApiError> {
    let id: ChallengeId = named
        .parse()
        .map_err(|_| invalid(Invalid::UnknownChallenge))?;
    let row = repo.get(id).await?;
    fits(row, key, now).map_err(invalid)
}

/// Whether `row` is a proof for `key` at `now`; the first failure, in the order of API-013:
/// unknown, wrong purpose, binding, not complete, expired, consumed.
fn fits(
    row: Option<ApplyStepUp>,
    key: &ApplyKey,
    now: TimestampMs,
) -> Result<ApplyStepUp, Invalid> {
    let row = row.ok_or(Invalid::UnknownChallenge)?;
    if row.purpose != key.purpose {
        return Err(Invalid::WrongPurpose);
    }
    if !row.matches(key) || row.verify_binding().is_err() || row.verify_local().is_err() {
        return Err(Invalid::BindingMismatch);
    }
    if row.state != ChallengeState::Completed {
        return Err(Invalid::ChallengeNotComplete);
    }
    if row.valid_until.is_none_or(|until| now >= until) {
        return Err(Invalid::ChallengeExpired);
    }
    if row.consumed_at.is_some() {
        return Err(Invalid::ChallengeConsumed);
    }
    Ok(row)
}

/// The [`Proof`] of a row that fits: its evidence is read from the stored row, never from the
/// IdP or the daemon's clock, so a proof completed before a restart keeps its own.
fn proof_of(
    row: &ApplyStepUp,
    key: ApplyKey,
    purpose: ApplyPurpose,
    requirements: Vec<Requirement>,
) -> Result<Proof, ApiError> {
    let ev = row.evidence.as_ref().ok_or(ApiError::Internal)?;
    let kind = match purpose {
        ApplyPurpose::Apply => AuthorisedKind::StepUp,
        ApplyPurpose::Preapprove => AuthorisedKind::Preapproval,
    };
    // The method of the row, of its evidence and (for a local one) of its epoch must agree: any
    // other combination is a row we do not understand, which is never a proof.
    let (method, who) = match (&row.method, ev.method.as_str(), row.local_credential_epoch) {
        (StepUpMethod::OidcDevice { issuer }, "oidc_device", None) => (
            StepUpRecordMethod::OidcDevice,
            ApproverRef::Oidc(row.principal_id, issuer.clone()),
        ),
        (StepUpMethod::LocalPassword, "local_password", Some(epoch)) => (
            StepUpRecordMethod::LocalPassword,
            ApproverRef::Local(row.principal_id, epoch, row.id),
        ),
        _ => return Err(ApiError::Internal),
    };
    let authorised_by = AuthorisedBy {
        kind,
        principal: row.principal_id,
        method,
        idp_iss: ev.idp_iss.clone(),
        auth_time: ev.auth_time,
        step_up_ref: ev.step_up_ref.clone(),
    };
    Ok(Proof {
        use_: StepUpUse {
            challenge_id: row.id,
            key,
        },
        authorised_by,
        approver: (purpose == ApplyPurpose::Preapprove).then_some(who),
        requirements,
    })
}

impl Proof {
    /// A pre-approval is checked against its approver at use time (RBAC-005): the approver is
    /// still an enabled human and still holds every permission the apply needs, from their
    /// direct bindings and the groups cached from their last sign-in (none when that cache is
    /// older than `slack_group_max_age`). Anything unreadable or missing is a refusal.
    pub(super) async fn recheck_approver(&self, s: &Services) -> Result<(), ApiError> {
        let Some(who) = &self.approver else {
            return Ok(());
        };
        // One arm per method, no wildcard.
        let holds = match who {
            ApproverRef::Oidc(id, issuer) => {
                let row = approver_row(&*s.deps.identity, id).await?;
                self.oidc_approver_holds(s, &row, issuer)
            }
            ApproverRef::Local(id, epoch, challenge) => {
                self.local_approver_holds(s, *id, *epoch, *challenge).await
            }
        };
        if holds {
            Ok(())
        } else {
            Err(invalid(Invalid::ApproverRevoked))
        }
    }

    /// Whether a local pre-approver is still an enabled local person whose account is active at
    /// the epoch they confirmed at, and still holds every permission the apply needs (direct
    /// bindings only: a local account has no groups), with its person recorded (SPA-636). A reset,
    /// disable, revoke or removed binding voids the pre-approval; so does anything unreadable (a
    /// store error is a miss).
    async fn local_approver_holds(
        &self,
        s: &Services,
        id: PrincipalId,
        epoch: CredentialEpoch,
        challenge: ChallengeId,
    ) -> bool {
        let Some(accounts) = s.local_accounts.as_ref() else {
            return false;
        };
        let Ok(Some(account)) = accounts.get_local(&s.deps.org, &id).await else {
            return false;
        };
        let Ok(Some(row)) = s.deps.identity.get_principal(&id).await else {
            return false;
        };
        let live = account.state == LocalAccountState::Active
            && account.person.is_some()
            && account.credential_epoch == epoch
            && row.kind == PrincipalKind::LocalUser
            && row.disabled_at.is_none();
        let caller = super::apply_stepup_local::local_caller(id, epoch, challenge);
        live && self
            .requirements
            .iter()
            .all(|(perm, target, _)| s.authz.check(&caller, *perm, *target))
    }

    /// Whether an OIDC pre-approver still holds every permission the apply needs, as the
    /// authorisation seam sees them (direct bindings, and cached groups only while fresh).
    fn oidc_approver_holds(&self, s: &Services, row: &Principal, issuer: &IssuerName) -> bool {
        let max_age = Duration::from(s.config.auth.slack_group_max_age);
        let approver = approver_caller(row, issuer, s.clock.now(), max_age);
        self.requirements
            .iter()
            .all(|(perm, target, _)| s.authz.check(&approver, *perm, *target))
    }
}

/// The pre-approver's row: a store error is the store's error, and a missing, disabled,
/// placeholder or non-`User` approver is `approver_revoked` (never allowed).
pub(super) async fn approver_row(
    repo: &dyn IdentityRepo,
    id: &PrincipalId,
) -> Result<Principal, ApiError> {
    usable_approver(repo.get_principal(id).await?)
}

/// Whether `row` can still stand behind a pre-approval.
pub(super) fn usable_approver(row: Option<Principal>) -> Result<Principal, ApiError> {
    match row {
        Some(r) if r.disabled_at.is_none() && !r.placeholder && r.kind == PrincipalKind::User => {
            Ok(r)
        }
        Some(_) | None => Err(invalid(Invalid::ApproverRevoked)),
    }
}

/// The pre-approver as the authorisation seam sees them: their direct bindings, and the groups
/// cached from their last sign-in only while that cache is at most `max_age` old at `now` (a
/// cache seen in the future, or never, counts as no groups).
pub(super) fn approver_caller(
    row: &Principal,
    issuer: &IssuerName,
    now: TimestampMs,
    max_age: Duration,
) -> Caller {
    let fresh = row
        .groups_observed_at
        .is_some_and(|seen| now.duration_since(seen).is_some_and(|age| age <= max_age));
    Caller {
        principal: CallerPrincipal::Principal {
            id: row.id,
            kind: PrincipalKind::User,
        },
        via: AuthVia::Oidc {
            issuer: issuer.clone(),
        },
        groups: if fresh {
            row.groups.clone()
        } else {
            Vec::new()
        },
        credential_expires_at: None,
    }
}

/// The refusal for a stage that spent nothing because the store refused the proof
/// (`Constraint("step_up_use")`): the row is read again and the first thing wrong with it is
/// named. A row that still fits was spent by a call in between: consumed.
pub(super) async fn spent(s: &Services, proof: &Proof) -> ApiError {
    let Some(repo) = s.apply_step_ups.as_ref() else {
        return refuse(StepUpRefusal::Required(Needs::Unavailable));
    };
    let row = match repo.get(proof.use_.challenge_id).await {
        Ok(row) => row,
        Err(e) => return e.into(),
    };
    match fits(row, &proof.use_.key, s.clock.now()) {
        // A row that still fits was spent in between, unless the approver was revoked since the
        // check (a local row's epoch is re-read by the stage itself): the live state decides.
        Ok(_) => match proof.recheck_approver(s).await {
            Ok(()) => invalid(Invalid::ChallengeConsumed),
            Err(e) => e,
        },
        Err(why) => invalid(why),
    }
}
