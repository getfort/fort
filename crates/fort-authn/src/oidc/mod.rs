//! The OIDC authenticator (design/05 §2.8, §3.1, §3.2; AUTH-001, -005, -006, -012).
//!
//! A bearer JWS is matched to its issuer by exact `iss`, verified against that issuer's cached
//! JWKS, checked, and resolved to an enabled principal. Every error refuses the call, except
//! that, once the daemon turns it on, a token the store resolved within the last 300 s keeps its
//! principal while state.db is unavailable (design/05 §4; `oidc/cache.rs`).

mod cache;
pub(crate) mod discovery;
pub(crate) mod groups;
mod id_token;
pub(crate) mod jwks;
mod resolve;
pub(crate) mod validate;

use std::sync::Arc;

use async_trait::async_trait;
use fort_core::clock::Clock;
use fort_core::identity::{
    AuthVia, Caller, CallerPrincipal, IssuerName, PrincipalId, PrincipalKind,
};
use fort_core::time::TimestampMs;
use fort_store::repos::IdentityRepo;
use fort_store::types::OrgId;
use tokio::task::JoinHandle;

pub use self::id_token::{IdTokenClaims, verify_id_token};

use self::cache::{TokenKey, VerifiedCache};
use self::discovery::IdpClient;
use self::jwks::IssuerKeys;
use self::validate::Limits;
use crate::config::{IssuerSettings, OidcConfigError, OidcSettings};
use crate::principal::{Authenticator, AuthnError, BearerToken, RequestCredentials, parse_bearer};

struct Issuer {
    settings: Arc<IssuerSettings>,
    keys: Arc<IssuerKeys>,
}

/// Authenticates OIDC bearer tokens. Local tokens and the admin socket are refused here
/// (M07b adds them).
pub struct OidcAuthenticator {
    settings: OidcSettings,
    issuers: Vec<Issuer>,
    repo: Arc<dyn IdentityRepo>,
    clock: Arc<dyn Clock>,
    org: OrgId,
    recent: VerifiedCache,
    /// Whether a store outage may fall back to `recent` ([`OidcAuthenticator::with_outage_cache`]).
    outage_cache: bool,
}

impl std::fmt::Debug for OidcAuthenticator {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OidcAuthenticator")
            .field("settings", &self.settings)
            .finish_non_exhaustive()
    }
}

impl OidcAuthenticator {
    /// Builds one HTTP client and key cache per issuer. Nothing is fetched yet: until the first
    /// refresh succeeds, every OIDC token is `Unavailable`.
    pub fn new(
        settings: OidcSettings,
        repo: Arc<dyn IdentityRepo>,
        clock: Arc<dyn Clock>,
        org: OrgId,
    ) -> Result<Self, OidcConfigError> {
        let issuers = settings
            .issuers
            .iter()
            .map(|s| {
                let settings = Arc::new(s.clone());
                let keys = IssuerKeys::new(IdpClient::new(s)?, settings.clone(), clock.clone());
                Ok(Issuer {
                    settings,
                    keys: Arc::new(keys),
                })
            })
            .collect::<Result<_, OidcConfigError>>()?;
        Ok(Self {
            settings,
            issuers,
            repo,
            clock,
            org,
            recent: VerifiedCache::default(),
            outage_cache: false,
        })
    }

    /// Turns on design/05 §4's outage grace: while state.db is unavailable (`Busy`, `Io`,
    /// `Full`), a token the store resolved within the last 300 s keeps its principal. Off by
    /// default, so every store error refuses. fortd turns it on: the same instance is in its
    /// identity service's `IdentityDeps.caches`, so every successful `DisablePrincipal` calls
    /// [`Self::forget_principal`] before returning (SPA-322). Without that, a principal
    /// disabled just before an outage could be served for up to 300 s.
    #[must_use]
    pub fn with_outage_cache(mut self) -> Self {
        self.outage_cache = true;
        self
    }

    /// Call after the daemon disabled `principal` (`DisablePrincipal`): no token of theirs is
    /// served from the outage cache afterwards, even if state.db goes down right away.
    pub fn forget_principal(&self, principal: PrincipalId) {
        self.recent.forget(principal);
    }

    /// Starts one background refresh loop per issuer (design/05 §3.2). Abort the handles to
    /// stop them.
    pub fn spawn_refresh(&self) -> Vec<JoinHandle<()>> {
        self.issuers
            .iter()
            .map(|i| tokio::spawn(i.keys.clone().run()))
            .collect()
    }

    /// Refreshes every issuer's keys once, now; returns how many succeeded. Failures keep the
    /// last good keys.
    pub async fn refresh_all(&self) -> usize {
        let mut ok = 0;
        for i in &self.issuers {
            if i.keys.refresh().await.is_ok() {
                ok += 1;
            }
        }
        ok
    }

    /// One issuer's settings and its shared key cache, for the step-up (M07c), which verifies
    /// with the same keys rather than keeping a second cache.
    pub(crate) fn issuer_parts(
        &self,
        name: &IssuerName,
    ) -> Option<(Arc<IssuerSettings>, Arc<IssuerKeys>)> {
        self.issuers
            .iter()
            .find(|i| &i.settings.name == name)
            .map(|i| (i.settings.clone(), i.keys.clone()))
    }

    /// The settings this authenticator was built from.
    pub(crate) fn settings(&self) -> &OidcSettings {
        &self.settings
    }

    /// The identity store.
    pub(crate) fn repo(&self) -> Arc<dyn IdentityRepo> {
        self.repo.clone()
    }

    /// The clock.
    pub(crate) fn clock(&self) -> Arc<dyn Clock> {
        self.clock.clone()
    }

    async fn authenticate_jws(&self, token: &str) -> Result<Caller, AuthnError> {
        let header = validate::header(token)?;
        let iss = validate::unverified_issuer(token)?;
        let issuer = self
            .issuers
            .iter()
            .find(|i| i.settings.issuer.as_str() == iss)
            .ok_or(AuthnError::UnknownIssuer)?;
        issuer.keys.usable()?;
        let key = issuer
            .keys
            .key_for(header.kid.as_deref(), header.alg)
            .await?;
        let now = self.clock.now();
        let limits = Limits {
            now: now.as_millis().div_euclid(1000),
            skew: self.settings.clock_skew,
            max_lifetime: self.settings.max_token_lifetime,
        };
        let s = &issuer.settings;
        let verified = validate::verify(token, header.alg, &key, s, limits)?;
        let groups = groups::extract(&verified.claims, s);
        let request_groups = groups.of_request();
        groups::check_required(&request_groups, s)?;
        let exp = TimestampMs::from_millis(verified.exp.saturating_mul(1000));
        let id = self
            .resolve_or_recent(token, &verified, s, &groups, now)
            .await?;
        Ok(Caller {
            principal: CallerPrincipal::Principal {
                id,
                kind: PrincipalKind::User,
            },
            via: AuthVia::Oidc {
                issuer: s.name.clone(),
            },
            groups: request_groups,
            credential_expires_at: Some(exp),
        })
    }

    /// The store's answer, remembered for an outage; during an outage, the remembered one.
    async fn resolve_or_recent(
        &self,
        token: &str,
        verified: &validate::Verified,
        s: &IssuerSettings,
        groups: &groups::Groups,
        now: TimestampMs,
    ) -> Result<PrincipalId, AuthnError> {
        let exp = TimestampMs::from_millis(verified.exp.saturating_mul(1000));
        let key = TokenKey::of(token);
        let lookup = self.recent.begin();
        match resolve::resolve(self.repo.as_ref(), &self.org, verified, s, groups, now).await {
            Ok(id) => {
                let mono = self.clock.monotonic();
                self.recent.remember(key, id, exp, mono, lookup);
                Ok(id)
            }
            Err(resolve::ResolveError::StoreDown) if !self.outage_cache => {
                Err(AuthnError::Unavailable)
            }
            Err(resolve::ResolveError::StoreDown) => {
                let mono = self.clock.monotonic();
                let id = self
                    .recent
                    .get(key, self.clock.now(), mono)
                    .ok_or(AuthnError::Unavailable)?;
                tracing::warn!(principal = %id, "state.db unavailable; caller verified by the store within 300 s");
                Ok(id)
            }
            Err(resolve::ResolveError::Disabled(id)) => {
                // None of this principal's tokens may be served from the cache any more.
                self.recent.forget(id);
                Err(AuthnError::Disabled)
            }
            Err(resolve::ResolveError::Refused(e)) => Err(e),
        }
    }
}

#[async_trait]
impl Authenticator for OidcAuthenticator {
    async fn authenticate(&self, req: &RequestCredentials<'_>) -> Result<Caller, AuthnError> {
        let RequestCredentials::Bearer { header, .. } = req else {
            return Err(AuthnError::Invalid);
        };
        match parse_bearer(header)? {
            BearerToken::Jws(token) => self.authenticate_jws(token).await,
            BearerToken::LocalToken(_) => Err(AuthnError::Invalid),
        }
    }
}
