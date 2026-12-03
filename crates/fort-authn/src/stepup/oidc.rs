//! The OIDC device-flow step-up (design/03 §3.5–§3.6, design/05 §3.4). Device codes live in
//! memory only, keyed by challenge id: a restart loses them and their challenges expire (S-12).
//! Every error ends the step-up without a proof.

use std::collections::{BTreeMap, HashMap};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use async_trait::async_trait;
use fort_config::approvals::{StepUpConfig, StepUpOidc};
use fort_config::auth::{AuthConfig, OidcIssuer, StepUpFreshness};
use fort_core::approval::{
    BindingDigest, ChallengeId, ChallengeState, StepUpChallenge, StepUpMethod,
};
use fort_core::clock::Clock;
use fort_core::identity::{IssuerName, PrincipalId, PrincipalKind};
use fort_core::stepup::{
    DeviceStart, OidcStepUp, PrincipalOidc, StepUpBinding, StepUpError, StepUpEvidence, StepUpProof,
};
use fort_core::time::TimestampMs;
use fort_store::repos::IdentityRepo;
use zeroize::Zeroizing;

use super::check::{self, Ctx};
use super::device::{self, DEVICE_GRANT, Poll};
use crate::config::{IssuerSettings, OidcConfigError};
use crate::oidc::OidcAuthenticator;
use crate::oidc::discovery::IdpClient;
use crate::oidc::jwks::IssuerKeys;

/// The widest clock skew a step-up token gets (design/03 §3.6).
const MAX_SKEW: Duration = Duration::from_secs(30);
/// What `slow_down` adds to the interval (RFC 8628 §3.5).
const SLOW_DOWN: Duration = Duration::from_secs(5);
/// Most device codes held at once.
const MAX_HELD: usize = 10_000;
/// Parameters Fort sets itself.
const RESERVED: [&str; 3] = ["client_id", "scope", "nonce"];

/// How the poller waits between rounds; tests replace it so that no test sleeps.
#[async_trait]
pub(crate) trait Pause: Send + Sync {
    /// Returns after `d`.
    async fn wait(&self, d: Duration);
}

/// The production pause.
struct TokioPause;

#[async_trait]
impl Pause for TokioPause {
    async fn wait(&self, d: Duration) {
        tokio::time::sleep(d).await;
    }
}

/// One issuer as the step-up uses it.
pub(crate) struct StepUpIssuer {
    /// The config handle.
    pub(crate) name: IssuerName,
    /// What proves a sign-in fresh here.
    pub(crate) freshness: StepUpFreshness,
    /// The issuer's settings, with `client_id` and `audience` set to the step-up client.
    pub(crate) settings: Arc<IssuerSettings>,
    /// The authenticator's key cache for this issuer.
    pub(crate) keys: Arc<IssuerKeys>,
    /// A client with the step-up `http_timeout`.
    pub(crate) http: IdpClient,
    /// `acr_values`, `extra_params` and `step_up_params`, merged.
    pub(crate) params: BTreeMap<String, String>,
    /// `min(auth.clock_skew, 30 s)`.
    pub(crate) skew: Duration,
    /// `auth.max_token_lifetime`.
    pub(crate) max_lifetime: Duration,
    /// This issuer's step-up client secret, if its IdP needs one (SPA-456); never logged.
    pub(crate) client_secret: Option<Zeroizing<String>>,
}

/// A device code waiting for its human. `Debug` hides the code.
struct Held {
    device_code: Zeroizing<String>,
    issuer: usize,
    /// Who began, for what: `await_proof` must name the same.
    principal: PrincipalId,
    binding_digest: BindingDigest,
    token_endpoint: String,
    interval: Duration,
    deadline: TimestampMs,
    /// Which `begin` this is, so a poller never adopts a later one.
    ticket: u64,
    polling: bool,
}

impl std::fmt::Debug for Held {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Held")
            .field("device_code", &"[redacted]")
            .field("deadline", &self.deadline)
            .finish_non_exhaustive()
    }
}

/// Device codes held, and `begin`s still waiting on the IdP (by ticket).
#[derive(Default)]
struct Slots {
    held: HashMap<ChallengeId, Held>,
    starting: HashMap<ChallengeId, u64>,
}

/// Implements core `OidcStepUp` over the configured issuers.
pub struct OidcDeviceFlow {
    issuers: Vec<StepUpIssuer>,
    step_up: StepUpOidc,
    repo: Arc<dyn IdentityRepo>,
    clock: Arc<dyn Clock>,
    slots: Mutex<Slots>,
    tickets: AtomicU64,
    pause: Arc<dyn Pause>,
}

impl std::fmt::Debug for OidcDeviceFlow {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let names: Vec<&str> = self.issuers.iter().map(|i| i.name.as_str()).collect();
        f.debug_struct("OidcDeviceFlow")
            .field("issuers", &names)
            .field("held", &self.slots().held.len())
            .finish_non_exhaustive()
    }
}

/// Adds `(k, v)` unless a parameter of that name (any case) is reserved or already set to
/// another value.
fn merge(
    params: &mut BTreeMap<String, String>,
    issuer: &str,
    k: &str,
    v: &str,
) -> Result<(), OidcConfigError> {
    let conflict = || OidcConfigError::StepUpParamConflict(issuer.to_owned(), k.to_owned());
    if RESERVED.iter().any(|r| r.eq_ignore_ascii_case(k)) {
        return Err(conflict());
    }
    match params.iter().find(|(have, _)| have.eq_ignore_ascii_case(k)) {
        Some((_, have)) if have != v => Err(conflict()),
        Some(_) => Ok(()),
        None => {
            params.insert(k.to_owned(), v.to_owned());
            Ok(())
        }
    }
}

/// `i`'s step-up device client (design/03 §3.5, SPA-326): its own `step_up_client_id`, else
/// `step_up.oidc.client_id` (`global`) when `i` is the default issuer, else its `client_id`.
pub(crate) fn step_up_client(i: &OidcIssuer, global: Option<&str>) -> String {
    match (&i.step_up_client_id, global) {
        (Some(own), _) => own.clone(),
        (None, Some(g)) if super::secrets::uses_global_client(i) => g.to_owned(),
        (None, _) => i.client_id.clone(),
    }
}

impl OidcDeviceFlow {
    /// A device flow over `[auth]`'s issuers, verifying with `authn`'s key caches. Each issuer's
    /// step-up client is its own `step_up_client_id`, else `step_up.oidc.client_id` for the
    /// default issuer, else its `client_id` (design/03 §3.5). A parameter set twice with
    /// different values refuses to start (`StepUpParamConflict`).
    pub fn new(
        authn: &OidcAuthenticator,
        auth: &AuthConfig,
        step_up: &StepUpConfig,
    ) -> Result<Self, OidcConfigError> {
        let o = &step_up.oidc;
        let skew = authn.settings().clock_skew.min(MAX_SKEW);
        let mut issuers = Vec::with_capacity(auth.oidc.issuers.len());
        for i in &auth.oidc.issuers {
            let bad = || OidcConfigError::InvalidIssuer(i.name.clone());
            let name = IssuerName::new(i.name.clone()).map_err(|_| bad())?;
            let (base, keys) = authn.issuer_parts(&name).ok_or_else(bad)?;
            let client_id = step_up_client(i, o.client_id.as_deref());
            let mut settings = (*base).clone();
            settings.client_id.clone_from(&client_id);
            settings.audience = client_id;
            settings.console_client_id = None;
            settings.http_timeout = o.http_timeout.get();
            let mut params = BTreeMap::new();
            if !o.acr_values.is_empty() {
                merge(&mut params, &i.name, "acr_values", &o.acr_values)?;
            }
            for (k, v) in o.extra_params.iter().chain(&i.step_up_params) {
                merge(&mut params, &i.name, k, v)?;
            }
            issuers.push(StepUpIssuer {
                name,
                freshness: i.step_up_freshness,
                http: IdpClient::new(&settings)?,
                settings: Arc::new(settings),
                keys,
                params,
                skew,
                max_lifetime: authn.settings().max_token_lifetime,
                client_secret: super::secrets::load(&super::secrets::source_of(
                    i,
                    o.client_secret_path.as_deref(),
                ))?,
            });
        }
        Ok(Self {
            issuers,
            step_up: o.clone(),
            repo: authn.repo(),
            clock: authn.clock(),
            slots: Mutex::new(Slots::default()),
            tickets: AtomicU64::new(0),
            pause: Arc::new(TokioPause),
        })
    }

    /// The same flow, waiting through `pause` (tests drive time with it).
    #[cfg(test)]
    pub(crate) fn with_pause(mut self, pause: Arc<dyn Pause>) -> Self {
        self.pause = pause;
        self
    }

    /// The configured issuers' count (used by start-up logging).
    pub fn issuer_count(&self) -> usize {
        self.issuers.len()
    }

    /// The configured challenge ceiling.
    pub fn challenge_max_ttl(&self) -> Duration {
        self.step_up.challenge_max_ttl.get()
    }

    /// The token check and proof, at the flow's clock, for a challenge's issuer.
    #[cfg(test)]
    pub(crate) async fn check(
        &self,
        id_token: &str,
        c: &StepUpChallenge,
        p: &PrincipalOidc,
    ) -> Result<StepUpProof, StepUpError> {
        let i = self.issuer_of(c)?;
        self.prove(i, c, p, id_token).await
    }

    fn slots(&self) -> MutexGuard<'_, Slots> {
        self.slots.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The challenge's issuer: an OIDC method naming a configured issuer.
    fn issuer_of(&self, c: &StepUpChallenge) -> Result<usize, StepUpError> {
        let StepUpMethod::OidcDevice { issuer } = &c.method else {
            return Err(StepUpError::MethodUnavailable);
        };
        self.issuers
            .iter()
            .position(|i| &i.name == issuer)
            .ok_or(StepUpError::MethodUnavailable)
    }

    /// The challenge is the caller's and bound to what it names.
    fn own(c: &StepUpChallenge, p: &PrincipalOidc) -> Result<(), StepUpError> {
        if c.principal_id != p.principal {
            return Err(StepUpError::NotChallenger);
        }
        let binding = StepUpBinding {
            approval_id: c.approval_id,
            grant_hash: c.grant_hash,
            decision: c.decision,
            grant_scope: c.scope,
            principal: c.principal_id,
        };
        if binding.digest() == c.binding_digest {
            Ok(())
        } else {
            Err(StepUpError::BindingMismatch)
        }
    }

    /// The principal is an enabled OIDC user of issuer `i`, as `p` says.
    async fn eligible(&self, i: usize, p: &PrincipalOidc) -> Result<(), StepUpError> {
        let row = self
            .repo
            .get_principal(&p.principal)
            .await
            .map_err(|_| StepUpError::Internal)?
            .ok_or(StepUpError::MethodUnavailable)?;
        if row.kind != PrincipalKind::User {
            return Err(StepUpError::MethodUnavailable);
        }
        if row.disabled_at.is_some() {
            return Err(StepUpError::PrincipalDisabled);
        }
        let issuer = &self
            .issuers
            .get(i)
            .ok_or(StepUpError::Internal)?
            .settings
            .issuer;
        if row.oidc_iss.as_ref() != Some(&p.issuer)
            || row.oidc_sub.as_deref() != Some(p.subject.as_str())
            || *issuer != p.issuer
        {
            return Err(StepUpError::MethodUnavailable);
        }
        Ok(())
    }

    /// Checks the ID token and builds the proof; the principal must still be enabled.
    async fn prove(
        &self,
        i: usize,
        c: &StepUpChallenge,
        p: &PrincipalOidc,
        id_token: &str,
    ) -> Result<StepUpProof, StepUpError> {
        Self::own(c, p)?;
        let issuer = self.issuers.get(i).ok_or(StepUpError::Internal)?;
        let ctx = Ctx {
            issuer,
            challenge: c,
            principal: p,
            step_up: &self.step_up,
            clock: self.clock.as_ref(),
        };
        let checked = check::check(id_token, &ctx).await?;
        self.eligible(i, p).await?;
        Ok(StepUpProof {
            challenge: Some(c.id),
            method: c.method.clone(),
            principal: c.principal_id,
            binding_digest: c.binding_digest,
            verified_at: checked.now,
            auth_time: checked.auth_time,
            groups: checked.groups,
            evidence: StepUpEvidence::Oidc {
                issuer: issuer.settings.issuer.clone(),
                subject: p.subject.clone(),
                id_token_sha256: checked.id_token_sha256,
                nonce_echoed: checked.nonce_echoed,
                acr: checked.acr,
            },
        })
    }

    /// A new ticket for `id`, replacing any earlier `begin`'s; released when the guard drops.
    fn reserve(&self, id: ChallengeId) -> Result<Release<'_>, StepUpError> {
        let ticket = self.tickets.fetch_add(1, Ordering::Relaxed);
        let mut slots = self.slots();
        if slots.starting.len() >= MAX_HELD && !slots.starting.contains_key(&id) {
            return Err(StepUpError::Internal);
        }
        slots.starting.insert(id, ticket);
        Ok(Release {
            flow: self,
            id,
            ticket,
            starting: true,
        })
    }

    /// This `begin`'s device code is still held (no `forget`, no later `begin`).
    fn still_held(&self, id: ChallengeId, ticket: u64) -> bool {
        self.slots()
            .held
            .get(&id)
            .is_some_and(|h| h.ticket == ticket)
    }

    /// Polls until tokens, a final answer or the deadline.
    async fn poll(
        &self,
        c: &StepUpChallenge,
        p: &PrincipalOidc,
        i: usize,
        ticket: u64,
    ) -> Result<StepUpProof, StepUpError> {
        let issuer = self.issuers.get(i).ok_or(StepUpError::Internal)?;
        let (code, url, mut interval, deadline) = {
            let slots = self.slots();
            let h = slots.held.get(&c.id).ok_or(StepUpError::Expired)?;
            let code = Zeroizing::new(h.device_code.as_str().to_owned());
            (code, h.token_endpoint.clone(), h.interval, h.deadline)
        };
        let mut unavailable = false;
        loop {
            let now = self.clock.now();
            let Some(left) = deadline.duration_since(now).filter(|d| !d.is_zero()) else {
                return Err(if unavailable {
                    StepUpError::IdpUnavailable
                } else {
                    StepUpError::Expired
                });
            };
            self.pause.wait(interval.min(left)).await;
            if !self.still_held(c.id, ticket) {
                return Err(StepUpError::Expired);
            }
            if self.clock.now() >= deadline {
                continue;
            }
            let mut form = vec![
                ("grant_type", DEVICE_GRANT),
                ("device_code", code.as_str()),
                ("client_id", issuer.settings.client_id.as_str()),
            ];
            if let Some(secret) = &issuer.client_secret {
                form.push(("client_secret", secret.as_str()));
            }
            match device::poll_result(issuer.http.post_form(&url, &form).await) {
                Poll::Tokens(id_token) => {
                    let proof = self.prove(i, c, p, &id_token).await?;
                    // Forgotten, or past the deadline, while the token was fetched or checked.
                    if !self.still_held(c.id, ticket) || self.clock.now() >= deadline {
                        return Err(StepUpError::Expired);
                    }
                    return Ok(proof);
                }
                Poll::Pending => unavailable = false,
                Poll::SlowDown => interval = interval.saturating_add(SLOW_DOWN),
                Poll::Denied => return Err(StepUpError::IdpDenied),
                Poll::Expired => return Err(StepUpError::Expired),
                Poll::Retry => unavailable = true,
                Poll::Fail => return Err(StepUpError::IdpUnavailable),
            }
        }
    }
}

/// Removes this ticket's entry, held (`Release`) or starting (`Reserve`), however the call
/// ends, including when its future is dropped.
struct Release<'a> {
    flow: &'a OidcDeviceFlow,
    id: ChallengeId,
    ticket: u64,
    starting: bool,
}

impl Drop for Release<'_> {
    fn drop(&mut self) {
        let mut slots = self.flow.slots();
        if self.starting {
            if slots.starting.get(&self.id) == Some(&self.ticket) {
                slots.starting.remove(&self.id);
            }
        } else if slots
            .held
            .get(&self.id)
            .is_some_and(|h| h.ticket == self.ticket)
        {
            slots.held.remove(&self.id);
        }
    }
}

#[async_trait]
impl OidcStepUp for OidcDeviceFlow {
    async fn begin(
        &self,
        c: &StepUpChallenge,
        principal: &PrincipalOidc,
    ) -> Result<DeviceStart, StepUpError> {
        Self::own(c, principal)?;
        if c.state != ChallengeState::Waiting || self.clock.now() >= c.expires_at {
            return Err(StepUpError::Expired);
        }
        let i = self.issuer_of(c)?;
        self.eligible(i, principal).await?;
        let issuer = self.issuers.get(i).ok_or(StepUpError::Internal)?;
        // Reserve before the network calls, so a `forget` meanwhile cancels this `begin`.
        let reserved = self.reserve(c.id)?;
        let ticket = reserved.ticket;
        let unavailable = |_| StepUpError::IdpUnavailable;
        let endpoints = issuer.http.endpoints().await.map_err(unavailable)?;
        let form = device::device_request(issuer, c, &self.step_up);
        let (status, body) = issuer
            .http
            .post_form(&endpoints.device, &form)
            .await
            .map_err(unavailable)?;
        if status != 200 {
            return Err(StepUpError::IdpUnavailable);
        }
        let min_poll = self.step_up.min_poll_interval.get();
        let (start, device_code) = device::parse_start(&body, &issuer.http, min_poll)?;
        let now = self.clock.now();
        let deadline = c
            .expires_at
            .min(now.saturating_add(start.expires_in))
            .min(now.saturating_add(self.challenge_max_ttl()));
        let mut slots = self.slots();
        if slots.starting.get(&c.id) != Some(&ticket) {
            // Forgotten, or overtaken by a later `begin`, while the IdP answered; a later
            // `begin`'s reservation is left alone.
            return Err(StepUpError::Expired);
        }
        slots.starting.remove(&c.id);
        // Codes nobody is waiting on any more go; the rest are capped (fail closed).
        slots.held.retain(|_, h| h.polling || now < h.deadline);
        if slots.held.len() >= MAX_HELD && !slots.held.contains_key(&c.id) {
            return Err(StepUpError::Internal);
        }
        let held = Held {
            device_code,
            issuer: i,
            principal: c.principal_id,
            binding_digest: c.binding_digest,
            token_endpoint: endpoints.token,
            interval: start.interval,
            deadline,
            ticket,
            polling: false,
        };
        slots.held.insert(c.id, held);
        drop(slots);
        tracing::info!(challenge = %c.id, issuer = %issuer.name, "step-up device flow started");
        Ok(start)
    }

    async fn await_proof(
        &self,
        c: &StepUpChallenge,
        principal: &PrincipalOidc,
    ) -> Result<StepUpProof, StepUpError> {
        Self::own(c, principal)?;
        if c.state != ChallengeState::Waiting {
            return Err(StepUpError::Expired);
        }
        let (i, ticket) = {
            let mut slots = self.slots();
            let h = slots.held.get_mut(&c.id).ok_or(StepUpError::Expired)?;
            if h.principal != c.principal_id || h.binding_digest != c.binding_digest {
                return Err(StepUpError::BindingMismatch);
            }
            if h.polling {
                return Err(StepUpError::Internal);
            }
            h.polling = true;
            (h.issuer, h.ticket)
        };
        let _release = Release {
            flow: self,
            id: c.id,
            ticket,
            starting: false,
        };
        let res = self.poll(c, principal, i, ticket).await;
        if let Err(e) = &res {
            tracing::info!(challenge = %c.id, error = %e, "step-up device flow ended without a proof");
        }
        res
    }

    fn forget(&self, id: ChallengeId) {
        let mut slots = self.slots();
        slots.held.remove(&id);
        slots.starting.remove(&id);
    }
}

#[cfg(test)]
#[path = "client_tests.rs"]
mod client_tests;
