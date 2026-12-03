//! `BeginApplyStepUp`, `GetApplyStepUp` and `CancelApplyStepUp` (design/03 §3.18, AUTH-019, O1):
//! the way a human proves an apply that widens. Begin checks, in this order, the caller's kind,
//! the diff, the challenger's open challenges and the begin rate, and only then (for a named
//! local approver) the approver. An OIDC human's challenge starts the device flow in a task the
//! pollers own and stores the row with its poller; a service account's or break-glass's names a
//! local person, whose row waits for the console's password confirmation (M08h5). A challenge
//! completes only through the poller or that confirmation (a bearer is not proof, APR-001);
//! only the challenger may read or cancel it. Nothing here changes what `ApplyBundle` does:
//! enforcement is M08h4.

use std::sync::Arc;
use std::time::Duration;

use fort_core::approval::{ChallengeState, Decision, GrantScope, StepUpChallenge, StepUpMethod};
use fort_core::identity::Caller;
use fort_core::stepup::{ApplyBinding, ApplyPurpose, DeviceStart, PrincipalOidc};
use fort_core::{ActorRef, ApprovalId, ChallengeId, PrincipalId};
use fort_proto::v1::{
    BeginApplyStepUpRequest, BeginApplyStepUpResponse, CancelApplyStepUpRequest,
    CancelApplyStepUpResponse, GetApplyStepUpRequest, GetApplyStepUpResponse,
};
use fort_store::StoreError;
use fort_store::repos::ApplyStepUpRepo;
use fort_store::types::ApplyStepUp;
use tonic::Request;

use super::apply::caller_of;
use super::apply_rbac::any_apply_requirements;
use super::apply_stepup_checks::Checked;
use super::apply_stepup_local::{Route, begin_route, challenger_actor};
use super::apply_stepup_poller::{ApplyPollers, Job};
use super::approval::{ApprovalApi, Inner as ApprovalInner};
use super::approval_stepup::{begin_error, oidc_identity};
use super::state::Services;
use crate::convert::apply_stepup::{purpose_in, purpose_out, state_view};
use crate::convert::common::{parse_id, ts};
use crate::error::ApiError;

/// The longest `GetApplyStepUp` long-poll.
pub(super) const MAX_WAIT: Duration = Duration::from_secs(25);

/// Open apply challenges per challenger (AUTH-019); separate from the approvals' cap.
pub(super) const MAX_OPEN: u32 = 3;

/// The shared state of the three RPCs.
pub(crate) struct Inner {
    pub(crate) repo: Arc<dyn ApplyStepUpRepo>,
    /// The approval service's state: the device flow, the nonce source, the begin-rate record
    /// (shared with `BeginDecision`), the clock, the config and the task tracker.
    pub(crate) approvals: Arc<ApprovalInner>,
    pub(super) services: Arc<Services>,
    pub(crate) pollers: ApplyPollers,
}

/// The apply step-up handlers; cloned into every router built from the same deps.
#[derive(Clone)]
pub struct ApplyStepUpApi {
    pub(crate) inner: Arc<Inner>,
}

impl std::fmt::Debug for ApplyStepUpApi {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ApplyStepUpApi").finish_non_exhaustive()
    }
}

impl ApplyStepUpApi {
    /// The handlers over `repo`, sharing `approvals`' device flow, nonce source and begin rate
    /// (so a begin here and a `BeginDecision` count together) and `services`' compiler.
    pub(crate) fn new(
        repo: Arc<dyn ApplyStepUpRepo>,
        approvals: &ApprovalApi,
        services: Arc<Services>,
    ) -> Self {
        let approvals = approvals.inner.clone();
        let pollers = ApplyPollers::new(approvals.parts.shutdown.child_token());
        Self {
            inner: Arc::new(Inner {
                repo,
                approvals,
                services,
                pollers,
            }),
        }
    }

    /// `BeginApplyStepUp`.
    pub(crate) async fn begin(
        &self,
        r: Request<BeginApplyStepUpRequest>,
    ) -> Result<BeginApplyStepUpResponse, ApiError> {
        let inner = &self.inner;
        let (caller, authz) = caller_of(&r)?;
        let req = r.into_inner();
        // 1. The caller's kind and whether it names an approver: one table, no wildcard.
        let route = begin_route(&caller, &req.approver)?;
        let purpose = purpose_in(req.purpose)?;
        if matches!(route, Route::Local(_)) && purpose != ApplyPurpose::Preapprove {
            return Err(super::apply_stepup_local::approver_needs_preapprove());
        }
        // 2. The diff: per-diff permissions, no_widening, ABORTED, summary_too_large. Before
        // anything about an approver, so an unauthorised caller learns nothing of one.
        let checked = inner.diff_checks(&caller, authz, req).await?;
        let challenger = challenger_actor(&caller)?;
        let now = inner.approvals.clock.now();
        // 3. The cap, which counts the challenger, and the begin rate shared with BeginDecision,
        // keyed by the challenger (never by the named approver, who cannot buy another quota).
        inner.admit(&challenger, now).await?;
        let summary = checked.snapshot.summary(
            &checked.bundle.prefixed(),
            &checked.base.map(|h| h.prefixed()).unwrap_or_default(),
            &checked.base_ir,
            &checked.new_ir,
        );
        // 4. The device flow or the waiting local row, in a task the pollers own.
        let (row, uri, code, interval) = inner
            .start_route(route, &checked, purpose, challenger, now)
            .await?;
        Ok(BeginApplyStepUpResponse {
            challenge_id: row.id.to_string(),
            verification_uri: uri.0,
            verification_uri_complete: uri.1,
            user_code: code,
            expires_time: Some(ts(row.expires_at)),
            poll_interval: interval,
            summary: Some(summary),
        })
    }

    /// `GetApplyStepUp`.
    pub(crate) async fn get(
        &self,
        r: Request<GetApplyStepUpRequest>,
    ) -> Result<GetApplyStepUpResponse, ApiError> {
        let inner = &self.inner;
        let (caller, authz) = caller_of(&r)?;
        authz.require_any(&any_apply_requirements())?;
        let req = r.into_inner();
        let id: ChallengeId = parse_id("challenge_id", &req.challenge_id)?;
        let wait = match req.wait {
            None => Duration::ZERO,
            Some(w) => Duration::try_from(w)
                .map_err(|_| ApiError::invalid("wait", "must not be negative"))?,
        };
        let mut row = inner.mine(&caller, id).await?;
        if row.state == ChallengeState::Waiting && !wait.is_zero() {
            if let Some(mut rx) = inner.pollers.watch(id) {
                let _ = tokio::time::timeout(wait.min(MAX_WAIT), rx.changed()).await;
                row = inner.mine(&caller, id).await?;
            } else if row.method == StepUpMethod::LocalPassword {
                // A local row has no watcher: the call looks again each second.
                row = inner
                    .wait_local(&caller, id, wait.min(MAX_WAIT), row)
                    .await?;
            }
        }
        // A row that fails its binding check is never shown (AUTH-019).
        row.verify_binding().map_err(|_| ApiError::Internal)?;
        let (state, failure) = state_view(&row, inner.approvals.clock.now());
        Ok(GetApplyStepUpResponse {
            challenge_id: row.id.to_string(),
            state: state.into(),
            failure,
            expires_time: Some(ts(row.expires_at)),
            valid_until: row.valid_until.map(ts),
            purpose: purpose_out(row.purpose).into(),
        })
    }

    /// `CancelApplyStepUp`.
    pub(crate) async fn cancel(
        &self,
        r: Request<CancelApplyStepUpRequest>,
    ) -> Result<CancelApplyStepUpResponse, ApiError> {
        let inner = &self.inner;
        let (caller, authz) = caller_of(&r)?;
        authz.require_any(&any_apply_requirements())?;
        let id: ChallengeId = parse_id("challenge_id", &r.get_ref().challenge_id)?;
        let row = inner.mine(&caller, id).await?;
        // Stored first: a store error changes nothing, and the poller keeps waiting.
        let stored = inner.repo.cancel(id, inner.approvals.clock.now()).await?;
        inner.pollers.cancel(id);
        inner.approvals.parts.oidc.forget(id);
        let shown = ApplyStepUp {
            state: stored,
            ..row
        };
        let (state, _) = state_view(&shown, inner.approvals.clock.now());
        Ok(CancelApplyStepUpResponse {
            state: state.into(),
        })
    }
}

pub(super) const fn open_challenges() -> ApiError {
    ApiError::Exhausted {
        reason: "open_challenges",
        retry_after: None,
    }
}

/// What begin's setup task needs.
pub(super) struct Setup {
    row: ApplyStepUp,
    challenge: StepUpChallenge,
    principal: PrincipalOidc,
}

impl Inner {
    /// The challenge and the row for a begin that passed every check.
    #[allow(
        clippy::too_many_lines,
        reason = "the challenge and its row, field by field"
    )]
    pub(super) async fn setup(
        &self,
        c: &Checked,
        purpose: ApplyPurpose,
        principal: PrincipalId,
        challenger: ActorRef,
    ) -> Result<Setup, ApiError> {
        let a = &self.approvals;
        let (oidc, issuer) = oidc_identity(a, principal).await?;
        let id = ChallengeId::from_ulid(ulid::Ulid::generate());
        let binding = ApplyBinding {
            purpose,
            bundle_hash: c.bundle,
            base_hash: c.base,
            widening_digest: c.snapshot.digest,
            principal,
        };
        let now = a.clock.now();
        let expires_at = now.saturating_add(a.config.step_up.oidc.challenge_max_ttl.get());
        let method = StepUpMethod::OidcDevice { issuer };
        let nonce = a.nonce.draw()?;
        let binding_digest = binding.challenge_binding(id);
        let challenge = StepUpChallenge {
            local_credential_epoch: None,
            id,
            approval_id: ApprovalId::from_ulid(id.ulid()),
            principal_id: principal,
            decision: Decision::Approve,
            scope: GrantScope::Once,
            grant_hash: binding.hash(),
            nonce: nonce.clone(),
            method: method.clone(),
            binding_digest,
            state: ChallengeState::Waiting,
            failure: None,
            created_at: now,
            expires_at,
            consumed_at: None,
        };
        let row = ApplyStepUp {
            id,
            purpose,
            challenger,
            principal_id: principal,
            bundle_hash: c.bundle,
            base_hash: c.base,
            widening_digest: c.snapshot.digest,
            summary_json: c.snapshot.json.clone(),
            binding_digest,
            nonce,
            method,
            local_credential_epoch: None,
            state: ChallengeState::Waiting,
            failure: None,
            evidence: None,
            created_at: now,
            expires_at,
            completed_at: None,
            valid_until: None,
            consumed_at: None,
            consumed_by_apply: None,
        };
        Ok(Setup {
            row,
            challenge,
            principal: oidc,
        })
    }

    /// The challenge `id`, only for its challenger (a principal, or the break-glass uid that
    /// began it); another caller (the approver included) is `PERMISSION_DENIED`, an unknown id
    /// `NOT_FOUND`.
    pub(super) async fn mine(
        &self,
        caller: &Caller,
        id: ChallengeId,
    ) -> Result<ApplyStepUp, ApiError> {
        let row = self.repo.get(id).await?.ok_or(ApiError::NotFound)?;
        if challenger_actor(caller).is_ok_and(|who| who == row.challenger) {
            Ok(row)
        } else {
            Err(ApiError::Forbidden(Vec::new()))
        }
    }

    /// Where the approver opens a local challenge: the console, absolute from its public URL.
    pub(super) fn confirmation_url(&self, id: ChallengeId) -> String {
        let base = self
            .approvals
            .config
            .console
            .public_url
            .trim_end_matches('/');
        format!("{base}/auth/local/apply/{id}")
    }

    /// The TTL of a completed proof: `[step_up.apply]`.
    pub(super) fn ttl(&self, purpose: ApplyPurpose) -> Duration {
        let c = &self.approvals.config.step_up.apply;
        match purpose {
            ApplyPurpose::Apply => c.proof_ttl.get(),
            ApplyPurpose::Preapprove => c.preapproval_ttl.get(),
        }
    }
}

/// Steps 6a to 6c, in a task the pollers own: the device flow, the stored row, then the poller.
/// It ends with no row and the device code forgotten, or with a waiting row whose poller ends it.
pub(super) async fn start(
    inner: Arc<Inner>,
    s: Setup,
) -> Result<(ApplyStepUp, DeviceStart), ApiError> {
    let (mut row, c) = (s.row, s.challenge);
    let oidc = &inner.approvals.parts.oidc;
    let shutdown = inner.pollers.shutdown().clone();
    let begun = tokio::select! {
        () = shutdown.cancelled() => {
            oidc.forget(c.id);
            return Err(ApiError::ShuttingDown);
        }
        r = oidc.begin(&c, &s.principal) => r,
    };
    let start = match begun {
        Ok(start) => start,
        Err(e) => {
            oidc.forget(c.id);
            return Err(begin_error(&e));
        }
    };
    let max_ttl = inner.approvals.config.step_up.oidc.challenge_max_ttl.get();
    let expires_at = fort_authn::challenge_expires_at(
        c.created_at,
        c.created_at.saturating_add(max_ttl),
        max_ttl,
        start.expires_in,
    );
    row.expires_at = expires_at;
    let c = StepUpChallenge { expires_at, ..c };
    let created = tokio::select! {
        () = shutdown.cancelled() => None,
        r = inner.repo.create(&row, MAX_OPEN) => Some(r),
    };
    let Some(created) = created else {
        // A row the create may still have written stays waiting; the next start abandons it.
        oidc.forget(c.id);
        return Err(ApiError::ShuttingDown);
    };
    if let Err(e) = created {
        oidc.forget(c.id);
        return Err(match e {
            StoreError::Constraint("step_up_open") => open_challenges(),
            e => e.into(),
        });
    }
    let job = Job {
        challenge: c.clone(),
        principal: s.principal,
        ttl: inner.ttl(row.purpose),
    };
    if !inner.pollers.spawn(Arc::clone(&inner), job) {
        let _ = inner.repo.cancel(c.id, inner.approvals.clock.now()).await;
        oidc.forget(c.id);
        return Err(ApiError::ShuttingDown);
    }
    Ok((row, start))
}
