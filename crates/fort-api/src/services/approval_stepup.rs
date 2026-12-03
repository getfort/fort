//! `BeginDecision`, `GetChallenge` and `CancelChallenge` (design/03 §3.5, R86). Begin checks
//! up front that the caller could decide, then a setup task the pollers own starts the device
//! flow, stores the challenge with its `step_up_started` and starts the poller, so a caller that
//! goes away cancels nothing half-done. The challenge only ever completes through the poller
//! (APR-001); only the challenger may read or cancel it.

use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use fort_core::approval::{ChallengeState, Decision, GrantScope, StepUpChallenge, StepUpMethod};
use fort_core::identity::{AuthVia, Caller, CallerPrincipal, IssuerName, PrincipalKind};
use fort_core::notify::ApprovalEvent;
use fort_core::stepup::{DeviceStart, PrincipalOidc, StepUpBinding, StepUpError};
use fort_core::{ActorRef, ApprovalId, ChallengeId, MonotonicInstant, PrincipalId};
use fort_proto::v1::{
    BeginDecisionRequest, BeginDecisionResponse, CancelChallengeRequest, CancelChallengeResponse,
    GetChallengeRequest, GetChallengeResponse,
};
use fort_store::StoreError;
use tonic::Request;

use super::approval::{ApprovalServiceApi, Inner};
use super::approval_poller::Job;
use crate::authz::call_context;
use crate::convert::approval::{binding_summary, challenge_view, decision_in, refusal, scope_in};
use crate::convert::common::{parse_id, ts};
use crate::error::{ApiError, Refusal};

/// The longest `GetChallenge` long-poll.
const MAX_WAIT: Duration = Duration::from_secs(25);

/// The begin-rate window.
const WINDOW: Duration = Duration::from_mins(1);

/// The longest comment, in characters.
const MAX_COMMENT: usize = 512;

type Draw = dyn Fn(&mut [u8]) -> Result<(), ()> + Send + Sync;

/// The nonce source: 32 random bytes (replaced in tests).
pub(crate) struct Nonce(Box<Draw>);

impl Nonce {
    pub(crate) fn system() -> Self {
        Self(Box::new(|buf| getrandom::fill(buf).map_err(|_| ())))
    }

    #[cfg(test)]
    pub(crate) fn from_fn(f: impl Fn(&mut [u8]) -> Result<(), ()> + Send + Sync + 'static) -> Self {
        Self(Box::new(f))
    }

    pub(crate) fn draw(&self) -> Result<String, ApiError> {
        let mut buf = [0u8; 32];
        (self.0)(&mut buf).map_err(|()| ApiError::Internal)?;
        Ok(URL_SAFE_NO_PAD.encode(buf))
    }
}

/// `approvals.begin_rate_per_principal_per_min` in a sliding 60 s window.
#[derive(Default)]
pub(crate) struct BeginRate(Mutex<HashMap<ActorRef, VecDeque<MonotonicInstant>>>);

impl BeginRate {
    pub(crate) fn admit(&self, p: &ActorRef, now: MonotonicInstant, limit: u32) -> bool {
        let mut all = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        all.retain(|_, q| {
            q.retain(|t| now.saturating_duration_since(*t) < WINDOW);
            !q.is_empty()
        });
        let q = all.entry(p.clone()).or_default();
        if q.len() >= usize::try_from(limit).unwrap_or(usize::MAX) {
            return false;
        }
        q.push_back(now);
        true
    }
}

/// The challenger, else `PERMISSION_DENIED` (break-glass included).
fn challenger(caller: &Caller, c: &StepUpChallenge) -> Result<(), ApiError> {
    match caller.principal {
        CallerPrincipal::Principal { id, .. } if id == c.principal_id => Ok(()),
        _ => Err(ApiError::Forbidden(Vec::new())),
    }
}

fn caller_of<T>(r: &Request<T>) -> Result<Arc<Caller>, ApiError> {
    call_context(r)?.caller.clone().ok_or(ApiError::Internal)
}

/// What begin's setup task needs.
struct Setup {
    challenge: StepUpChallenge,
    principal: PrincipalOidc,
    comment: Option<String>,
    approval_expires: fort_core::TimestampMs,
}

impl ApprovalServiceApi {
    #[allow(
        clippy::too_many_lines,
        reason = "design/03 §3.5 steps 1–6 and 12, in order"
    )]
    pub(crate) async fn begin(
        &self,
        r: Request<BeginDecisionRequest>,
    ) -> Result<BeginDecisionResponse, ApiError> {
        let api = self.api()?;
        let caller = caller_of(&r)?;
        let req = r.get_ref();
        let decision = decision_in(req.decision)?;
        let scope = scope_in(req.grant_scope)?;
        if decision == Decision::Deny && scope == GrantScope::Run {
            return Err(ApiError::invalid(
                "grant_scope",
                "DENY takes no grant scope",
            ));
        }
        if req.comment.chars().count() > MAX_COMMENT {
            return Err(ApiError::invalid(
                "comment",
                "must be at most 512 characters",
            ));
        }
        let id: ApprovalId = parse_id("approval_id", &req.approval_id)?;
        // An OIDC person steps up at the IdP; a signed-in local person confirms with their
        // password (design/18 §4). Service accounts and break-glass never decide.
        let (principal, local_epoch) = match (&caller.principal, &caller.via) {
            (
                CallerPrincipal::Principal {
                    id,
                    kind: PrincipalKind::User,
                },
                _,
            ) => (*id, None),
            (
                CallerPrincipal::Principal {
                    id,
                    kind: PrincipalKind::LocalUser,
                },
                AuthVia::LocalSession {
                    credential_epoch, ..
                },
            ) => (*id, Some(*credential_epoch)),
            _ => return Err(ApiError::Approval(Refusal::StepUpUnavailable)),
        };
        let limit = api.config.approvals.begin_rate_per_principal_per_min;
        if !api.rate.admit(
            &ActorRef::principal(principal),
            api.clock.monotonic(),
            limit,
        ) {
            return Err(ApiError::Exhausted {
                reason: "begin_rate",
                retry_after: Some(60),
            });
        }
        let ok = api.parts.book.precheck(id, decision, scope, &caller).await;
        let a = ok.map_err(refusal)?.approval;
        // The decisions so far, for the response (the second approver sees the first one's).
        // Read before the step-up starts, so a store error refuses with no challenge left.
        let decisions = api.parts.approvals.get(a.id).await?;
        let decisions = decisions.ok_or(ApiError::NotFound)?.1;
        if let Some(epoch) = local_epoch {
            return self
                .begin_local(req, &a, &decisions, (principal, epoch), (decision, scope))
                .await;
        }
        let oidc = oidc_identity(api, principal).await?;
        let now = api.clock.now();
        let max_ttl = api.config.step_up.oidc.challenge_max_ttl.get();
        let expires_at = now.saturating_add(max_ttl).min(a.expires_at);
        if expires_at <= now {
            return Err(ApiError::Approval(Refusal::Expired));
        }
        let challenge = StepUpChallenge {
            local_credential_epoch: None,

            id: ChallengeId::from_ulid(ulid::Ulid::generate()),
            approval_id: a.id,
            principal_id: principal,
            decision,
            scope,
            grant_hash: a.grant_hash,
            nonce: api.nonce.draw()?,
            method: StepUpMethod::OidcDevice {
                issuer: oidc.1.clone(),
            },
            binding_digest: StepUpBinding {
                approval_id: a.id,
                grant_hash: a.grant_hash,
                decision,
                grant_scope: scope,
                principal,
            }
            .digest(),
            state: ChallengeState::Waiting,
            failure: None,
            created_at: now,
            expires_at,
            consumed_at: None,
        };
        let setup = Setup {
            challenge,
            principal: oidc.0,
            comment: (!req.comment.is_empty()).then(|| req.comment.clone()),
            approval_expires: a.expires_at,
        };
        let inner = Arc::clone(api);
        let task = api.pollers.detach(async move { start(inner, setup).await });
        let (c, start) = task
            .ok_or(ApiError::ShuttingDown)?
            .await
            .map_err(|_| ApiError::Internal)??;
        let agent = api.names(&a, &[]).await?.agent;
        Ok(BeginDecisionResponse {
            local_confirmation_uri: String::new(),

            challenge_id: c.id.to_string(),
            verification_uri: start.verification_uri,
            verification_uri_complete: start.verification_uri_complete.unwrap_or_default(),
            user_code: start.user_code,
            expires_time: Some(ts(c.expires_at)),
            poll_interval: prost_types::Duration::try_from(start.interval).ok(),
            approval: Some(api.render(&a, &decisions, false).await?),
            binding_summary: binding_summary(&a, &agent, decision, scope),
        })
    }

    pub(crate) async fn get_challenge(
        &self,
        r: Request<GetChallengeRequest>,
    ) -> Result<GetChallengeResponse, ApiError> {
        let api = self.api()?;
        let caller = caller_of(&r)?;
        let req = r.get_ref();
        let id: ChallengeId = parse_id("challenge_id", &req.challenge_id)?;
        let wait = match req.wait {
            None => Duration::ZERO,
            Some(w) => Duration::try_from(w)
                .map_err(|_| ApiError::invalid("wait", "must not be negative"))?,
        };
        let mut c = api
            .parts
            .step_ups
            .get(id)
            .await?
            .ok_or(ApiError::NotFound)?;
        challenger(&caller, &c)?;
        if c.state == ChallengeState::Waiting && !wait.is_zero() {
            if let Some(mut rx) = api.pollers.watch(id) {
                let _ = tokio::time::timeout(wait.min(MAX_WAIT), rx.changed()).await;
            } else if c.local_credential_epoch.is_some() {
                // A local challenge has no poller: it ends when the confirmation page decides it.
                local_wait(api, id, wait.min(MAX_WAIT)).await;
            }
            c = api
                .parts
                .step_ups
                .get(id)
                .await?
                .ok_or(ApiError::NotFound)?;
        }
        let (state, failure) = challenge_view(&c, api.clock.now());
        let approval = if c.state == ChallengeState::Completed {
            api.show(c.approval_id, false).await?
        } else {
            None
        };
        Ok(GetChallengeResponse {
            state: state.into(),
            failure,
            approval,
            expires_time: Some(ts(c.expires_at)),
            challenge_id: c.id.to_string(),
        })
    }

    pub(crate) async fn cancel_challenge(
        &self,
        r: Request<CancelChallengeRequest>,
    ) -> Result<CancelChallengeResponse, ApiError> {
        let api = self.api()?;
        let caller = caller_of(&r)?;
        let id: ChallengeId = parse_id("challenge_id", &r.get_ref().challenge_id)?;
        let c = api
            .parts
            .step_ups
            .get(id)
            .await?
            .ok_or(ApiError::NotFound)?;
        challenger(&caller, &c)?;
        // Stored first: a store error changes nothing, and the poller keeps waiting.
        let stored = api.parts.step_ups.cancel(id, api.clock.now()).await?;
        api.pollers.cancel(id);
        api.parts.oidc.forget(id);
        api.local_comments.take(id);
        let shown = StepUpChallenge { state: stored, ..c };
        let (state, _) = challenge_view(&shown, api.clock.now());
        Ok(CancelChallengeResponse {
            state: state.into(),
        })
    }
}

/// Waits until local challenge `id` leaves `Waiting` or `wait` passes, looking every half second.
async fn local_wait(api: &Inner, id: ChallengeId, wait: Duration) {
    let step = Duration::from_millis(500);
    let mut left = wait;
    while !left.is_zero() {
        let nap = step.min(left);
        tokio::time::sleep(nap).await;
        left = left.saturating_sub(nap);
        match api.parts.step_ups.get(id).await {
            Ok(Some(c)) if c.state == ChallengeState::Waiting => {}
            _ => return,
        }
    }
}

/// The challenger's OIDC identity and the configured issuer it signs in at.
pub(crate) async fn oidc_identity(
    api: &Inner,
    p: PrincipalId,
) -> Result<(PrincipalOidc, IssuerName), ApiError> {
    let unavailable = ApiError::Approval(Refusal::StepUpUnavailable);
    let row = api.parts.identity.get_principal(&p).await?;
    let (Some(iss), Some(sub)) = row.map_or((None, None), |r| (r.oidc_iss, r.oidc_sub)) else {
        return Err(unavailable);
    };
    let issuers = &api.config.auth.oidc.issuers;
    let Some(entry) = issuers.iter().find(|i| i.issuer == iss.as_str()) else {
        return Err(unavailable);
    };
    let name = IssuerName::new(entry.name.clone()).map_err(|_| ApiError::Internal)?;
    let principal = PrincipalOidc {
        principal: p,
        issuer: iss,
        subject: sub,
    };
    Ok((principal, name))
}

/// Steps 7–11 (R86), in a task the pollers own: the device flow, the challenge row with its
/// `step_up_started`, then the poller. It ends with no row and the device code forgotten, or
/// with a waiting row whose poller ends it.
#[allow(clippy::too_many_lines, reason = "design/03 §3.5 steps 7–11, in order")]
async fn start(inner: Arc<Inner>, s: Setup) -> Result<(StepUpChallenge, DeviceStart), ApiError> {
    let mut c = s.challenge;
    let oidc = &inner.parts.oidc;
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
    let max_ttl = inner.config.step_up.oidc.challenge_max_ttl.get();
    c.expires_at = fort_authn::challenge_expires_at(
        c.created_at,
        s.approval_expires,
        max_ttl,
        start.expires_in,
    );
    let cap = inner.config.approvals.max_open_challenges_per_principal;
    let created = tokio::select! {
        () = shutdown.cancelled() => None,
        r = inner.parts.step_ups.create(&c, cap) => Some(r),
    };
    let Some(created) = created else {
        // A row the create may still have written stays waiting; the next start abandons it.
        oidc.forget(c.id);
        return Err(ApiError::ShuttingDown);
    };
    if let Err(e) = created {
        // `begin` holds the device code and no poller will ever release it.
        oidc.forget(c.id);
        return Err(match e {
            StoreError::Constraint("step_up_open") => ApiError::Exhausted {
                reason: "open_challenges",
                retry_after: None,
            },
            e => e.into(),
        });
    }
    let job = Job {
        challenge: c.clone(),
        principal: s.principal,
        comment: s.comment,
    };
    if !inner.pollers.spawn(Arc::clone(&inner), job) {
        let _ = inner.parts.step_ups.cancel(c.id, inner.clock.now()).await;
        oidc.forget(c.id);
        return Err(ApiError::ShuttingDown);
    }
    inner.parts.notifier.notify(ApprovalEvent::StepUpStarted {
        approval: c.approval_id,
        principal: c.principal_id,
        decision: c.decision,
    });
    Ok((c, start))
}

/// The answer to a device-flow start the IdP refused; nothing was stored (R86).
pub(crate) fn begin_error(e: &StepUpError) -> ApiError {
    match e {
        StepUpError::IdpUnavailable => ApiError::IdpUnavailable,
        StepUpError::MethodUnavailable | StepUpError::PrincipalDisabled => {
            ApiError::Approval(Refusal::StepUpUnavailable)
        }
        StepUpError::Expired => ApiError::Approval(Refusal::Expired),
        _ => ApiError::Internal,
    }
}
