//! The local-approver route of `BeginApplyStepUp` (O1, M08h5, AUTH-019): a service account or
//! break-glass caller names a local person, who confirms the pre-approval in the console with
//! their password. This file holds the route table, the approver's lookup and permission checks,
//! the row, and the wait for it. It never decides anything: the confirmation is
//! [`super::apply_confirm`], and only that completes the row.

use std::str::FromStr as _;
use std::sync::Arc;
use std::time::Duration;

use fort_core::approval::{ChallengeState, StepUpMethod};
use fort_core::identity::{
    AuthVia, AuthzTarget, Caller, CallerPrincipal, Permission, PermissionCheck, PrincipalKind,
    Scope,
};
use fort_core::local_auth::{CredentialEpoch, LocalSessionId, LocalUsername};
use fort_core::stepup::{ApplyBinding, ApplyPurpose};
use fort_core::{ActorRef, ChallengeId, PrincipalId, TimestampMs};
use fort_store::StoreError;
use fort_store::types::{ApplyStepUp, LocalAccountState};

use super::apply_stepup::{Inner, MAX_OPEN, open_challenges};
use super::apply_stepup_checks::Checked;
use super::state::Services;
use crate::error::{ApiError, Refusal};

/// Which way a begin goes, decided from the caller's kind and whether it names an approver.
pub(super) enum Route {
    /// An OIDC human confirms with the device flow (M08h3).
    Oidc(PrincipalId),
    /// A service account or break-glass names this local login.
    Local(String),
}

/// The card's table, one cell per caller and per "approver named or not", with no wildcard arm:
/// a kind added later does not compile until it is decided here (ENF-011).
pub(super) fn begin_route(caller: &Caller, approver: &str) -> Result<Route, ApiError> {
    let named = !approver.is_empty();
    match caller.principal {
        CallerPrincipal::Principal { id, kind } => match (kind, named) {
            (PrincipalKind::User, false) => Ok(Route::Oidc(id)),
            (PrincipalKind::User, true) => Err(ApiError::Precondition {
                reason: "approver_unsupported",
                message: "an OIDC user confirms their own apply; naming an approver is for a service account",
            }),
            (PrincipalKind::ServiceAccount, true) => Ok(Route::Local(approver.to_owned())),
            (PrincipalKind::ServiceAccount | PrincipalKind::LocalUser, false)
            | (PrincipalKind::LocalUser, true) => {
                Err(ApiError::Approval(Refusal::StepUpUnavailable))
            }
        },
        CallerPrincipal::BreakGlass => {
            if named {
                Ok(Route::Local(approver.to_owned()))
            } else {
                Err(ApiError::Approval(Refusal::StepUpUnavailable))
            }
        }
    }
}

/// Who a begin is on behalf of, as the stored `challenger` and the rate and cap key: the
/// principal, or `break-glass:<uid>` for a break-glass caller whose own credential says so.
/// Anything inconsistent is `Forbidden`: an authority decision is never a default (ENF-011).
pub(super) fn challenger_actor(caller: &Caller) -> Result<ActorRef, ApiError> {
    match (&caller.principal, &caller.via) {
        (CallerPrincipal::Principal { id, .. }, _) => Ok(ActorRef::principal(*id)),
        (CallerPrincipal::BreakGlass, AuthVia::BreakGlass { uid, .. }) => {
            Ok(ActorRef::break_glass(*uid))
        }
        (
            CallerPrincipal::BreakGlass,
            AuthVia::LocalSession { .. } | AuthVia::Oidc { .. } | AuthVia::LocalToken { .. },
        ) => Err(ApiError::Forbidden(Vec::new())),
    }
}

/// One fixed refusal for every approver that is not a valid local person: unknown, disabled, not
/// local, not active, with no person recorded, or lacking a permission of the diff. It names
/// nothing about the login.
pub(super) const fn approver_invalid() -> ApiError {
    ApiError::Precondition {
        reason: "approver_invalid",
        message: "the named approver cannot approve this apply",
    }
}

/// A named approver goes with a pre-approval only: an apply proof is the caller's own sign-in.
pub(super) const fn approver_needs_preapprove() -> ApiError {
    ApiError::Precondition {
        reason: "approver_needs_preapprove",
        message: "naming an approver is only for a pre-approval",
    }
}

/// The local person who will confirm.
pub(super) struct Approver {
    pub(super) principal: PrincipalId,
    pub(super) epoch: CredentialEpoch,
}

/// The `Caller` of a local approver for the permission seam: the real principal and credential
/// epoch, no groups, and the challenge id as the session reference (the convention of M25c, so a
/// quorum or a use-time check sees the same shape of caller). It is built only to ask
/// `PermissionCheck`, never to authenticate anything.
pub(crate) fn local_caller(
    principal: PrincipalId,
    epoch: CredentialEpoch,
    challenge: ChallengeId,
) -> Caller {
    Caller {
        principal: CallerPrincipal::Principal {
            id: principal,
            kind: PrincipalKind::LocalUser,
        },
        via: AuthVia::LocalSession {
            session: LocalSessionId::from_ulid(challenge.ulid()),
            credential_epoch: epoch,
        },
        groups: Vec::new(),
        credential_expires_at: None,
    }
}

/// The `permission@scope` pairs of a snapshot, read back as the seam wants them. Any pair that
/// does not parse is `None`: an unreadable requirement is never treated as met.
pub(crate) fn parse_requirements(texts: &[String]) -> Option<Vec<(Permission, AuthzTarget)>> {
    texts
        .iter()
        .map(|t| {
            let (perm, scope) = t.split_once('@')?;
            let perm = Permission::from_str(perm).ok()?;
            let target = match Scope::from_str(scope).ok()? {
                Scope::Global => AuthzTarget::System,
                Scope::Project(p) => AuthzTarget::Project(p),
            };
            Some((perm, target))
        })
        .collect()
}

/// Whether `caller` holds every one of `reqs`; an empty list is held vacuously only because a
/// widening apply always carries requirements (the caller of this refuses an unreadable list).
pub(crate) fn holds_all(
    authz: &dyn PermissionCheck,
    caller: &Caller,
    reqs: &[(Permission, AuthzTarget)],
) -> bool {
    reqs.iter().all(|(p, t)| authz.check(caller, *p, *t))
}

/// Step 4 of a begin, only after the diff checks and the charged rate: the login, then the
/// account and the principal, then the per-diff permissions. Every failure, and a store that
/// cannot answer, is `approver_invalid` (a store fault is the store's own error): a caller cannot
/// tell an unknown login from a disabled one, or from one lacking a permission.
pub(super) async fn resolve_approver(
    s: &Services,
    login: &str,
    requirements: &[String],
    challenge: ChallengeId,
) -> Result<Approver, ApiError> {
    let Some(accounts) = s.local_accounts.as_ref() else {
        return Err(approver_invalid());
    };
    let Ok(name) = LocalUsername::new(login.to_owned()) else {
        return Err(approver_invalid());
    };
    let Some(account) = accounts.find_local(&s.deps.org, &name).await? else {
        return Err(approver_invalid());
    };
    if account.state != LocalAccountState::Active {
        return Err(approver_invalid());
    }
    // SPA-636: an account whose person root never named pre-approves nothing. The applier gets
    // the same fixed refusal as for any other cause; the operator's log says why, by principal
    // id only (no login, no email: SEC-002).
    if account.person.is_none() {
        tracing::warn!(
            principal = %account.principal_id,
            reason = "person_unrecorded",
            "named local pre-approver refused: no person recorded; root runs `fort admin local attest`"
        );
        return Err(approver_invalid());
    }
    let principal = s.deps.identity.get_principal(&account.principal_id).await?;
    let usable =
        principal.is_some_and(|p| p.kind == PrincipalKind::LocalUser && p.disabled_at.is_none());
    let reqs = parse_requirements(requirements);
    let caller = local_caller(account.principal_id, account.credential_epoch, challenge);
    match reqs {
        Some(reqs) if usable && holds_all(&*s.authz, &caller, &reqs) => Ok(Approver {
            principal: account.principal_id,
            epoch: account.credential_epoch,
        }),
        _ => Err(approver_invalid()),
    }
}

/// The waiting row of a local begin: a pre-approval for `approver`, bound to the same four
/// values as an OIDC one (with the approver as the principal), guarded by the credential epoch
/// it was begun at.
pub(super) fn local_row(
    c: &Checked,
    id: ChallengeId,
    approver: &Approver,
    challenger: ActorRef,
    nonce: String,
    (now, expires_at): (TimestampMs, TimestampMs),
) -> ApplyStepUp {
    let binding = ApplyBinding {
        purpose: ApplyPurpose::Preapprove,
        bundle_hash: c.bundle,
        base_hash: c.base,
        widening_digest: c.snapshot.digest,
        principal: approver.principal,
    };
    ApplyStepUp {
        id,
        purpose: ApplyPurpose::Preapprove,
        challenger,
        principal_id: approver.principal,
        bundle_hash: c.bundle,
        base_hash: c.base,
        widening_digest: c.snapshot.digest,
        summary_json: c.snapshot.json.clone(),
        binding_digest: binding.challenge_binding(id),
        nonce,
        method: StepUpMethod::LocalPassword,
        local_credential_epoch: Some(approver.epoch),
        state: ChallengeState::Waiting,
        failure: None,
        evidence: None,
        created_at: now,
        expires_at,
        completed_at: None,
        valid_until: None,
        consumed_at: None,
        consumed_by_apply: None,
    }
}

/// How often a local row is read again while a `GetApplyStepUp` waits for it: the console's
/// confirmation has no watcher to wake the call, so the call looks once a second.
const LOOK_AGAIN: Duration = Duration::from_secs(1);

impl Inner {
    /// A waiting local row, read again every second until it changes, expires, or `wait` is
    /// spent; the answer is from the last read. Bounded: one read a second per waiting call, at
    /// most three open challenges per challenger, and a restart abandons waiting rows.
    pub(super) async fn wait_local(
        &self,
        caller: &Caller,
        id: ChallengeId,
        wait: Duration,
        mut row: ApplyStepUp,
    ) -> Result<ApplyStepUp, ApiError> {
        let deadline = tokio::time::Instant::now() + wait;
        while row.state == ChallengeState::Waiting && self.approvals.clock.now() < row.expires_at {
            let left = deadline.saturating_duration_since(tokio::time::Instant::now());
            if left.is_zero() {
                break;
            }
            tokio::time::sleep(left.min(LOOK_AGAIN)).await;
            row = self.mine(caller, id).await?;
        }
        Ok(row)
    }
}

/// Stores a local row in a task the pollers own: no device flow and no poller (the row waits for
/// the console's confirmation, or ends by expiry, cancel or restart). The shutdown and a store
/// fault leave at worst a waiting row, which the next start abandons.
pub(super) async fn start_local(
    inner: Arc<Inner>,
    row: ApplyStepUp,
) -> Result<ApplyStepUp, ApiError> {
    let shutdown = inner.pollers.shutdown().clone();
    let created = tokio::select! {
        () = shutdown.cancelled() => return Err(ApiError::ShuttingDown),
        r = inner.repo.create(&row, MAX_OPEN) => r,
    };
    match created {
        Ok(()) => Ok(row),
        Err(StoreError::Constraint("step_up_open")) => Err(open_challenges()),
        Err(e) => Err(e.into()),
    }
}
