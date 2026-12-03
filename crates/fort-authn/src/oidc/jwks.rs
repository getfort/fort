//! The last-good JWKS of one issuer (design/05 §3.2, AUTH-006): refreshed on a schedule, one
//! forced refetch per 30 s on an unknown `kid`, refused once older than `jwks_max_stale`.

use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use fort_core::clock::Clock;
use fort_core::time::MonotonicInstant;
use jsonwebtoken::jwk::{
    AlgorithmParameters, EllipticCurve, Jwk, JwkSet, KeyAlgorithm, KeyOperations, PublicKeyUse,
};
use jsonwebtoken::{Algorithm, DecodingKey};

use super::discovery::{FetchError, IdpClient};
use crate::AuthnError;
use crate::config::IssuerSettings;

/// Most keys accepted in one JWKS.
const MAX_KEYS: usize = 50;
/// Unknown-`kid` refetches are at most this frequent.
const FORCED_REFETCH_EVERY: Duration = Duration::from_secs(30);
/// `Cache-Control: max-age` is honoured within these bounds.
const MAX_AGE_BOUNDS: (Duration, Duration) = (Duration::from_mins(5), Duration::from_hours(24));
/// Backoff after failures: 5 s doubling to 5 min.
const BACKOFF: (Duration, Duration) = (Duration::from_secs(5), Duration::from_mins(5));

/// One verification key.
#[derive(Clone)]
struct Key {
    kid: Option<String>,
    /// The JWK's `alg`, when it names one.
    alg: Option<Algorithm>,
    decoding: DecodingKey,
}

impl Key {
    fn from_jwk(jwk: &Jwk) -> Option<Self> {
        if jwk
            .common
            .public_key_use
            .as_ref()
            .is_some_and(|u| *u != PublicKeyUse::Signature)
            || jwk
                .common
                .key_operations
                .as_ref()
                .is_some_and(|ops| !ops.contains(&KeyOperations::Verify))
            || matches!(jwk.algorithm, AlgorithmParameters::OctetKey(_))
        {
            return None;
        }
        let alg = match (jwk.common.key_algorithm, &jwk.algorithm) {
            (Some(a), _) => Some(signing_alg(a)?),
            // Without `alg`, an EC key's curve fixes it (P-256 is ES256, P-384 is ES384).
            (None, AlgorithmParameters::EllipticCurve(ec)) => Some(match ec.curve {
                EllipticCurve::P256 => Algorithm::ES256,
                EllipticCurve::P384 => Algorithm::ES384,
                _ => return None,
            }),
            (None, _) => None,
        };
        Some(Self {
            kid: jwk.common.key_id.clone(),
            alg,
            decoding: DecodingKey::from_jwk(jwk).ok()?,
        })
    }

    /// The key's type and `alg` agree with the header's `alg`.
    fn fits(&self, alg: Algorithm) -> bool {
        self.alg
            .map_or(self.decoding.family() == alg.family(), |a| a == alg)
    }
}

#[derive(Default)]
struct State {
    keys: Vec<Key>,
    last_ok: Option<MonotonicInstant>,
    last_forced: Option<MonotonicInstant>,
    max_age: Option<Duration>,
    failures: u32,
}

/// The key cache of one issuer.
pub(crate) struct IssuerKeys {
    client: IdpClient,
    settings: Arc<IssuerSettings>,
    clock: Arc<dyn Clock>,
    state: Mutex<State>,
    /// Serialises fetches, so concurrent unknown-`kid` tokens cause one refetch.
    fetching: tokio::sync::Mutex<()>,
}

impl IssuerKeys {
    pub(crate) fn new(
        client: IdpClient,
        settings: Arc<IssuerSettings>,
        clock: Arc<dyn Clock>,
    ) -> Self {
        Self {
            client,
            settings,
            clock,
            state: Mutex::new(State::default()),
            fetching: tokio::sync::Mutex::new(()),
        }
    }

    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Fetches discovery and the JWKS. On success the new set replaces the old one (a removed
    /// key stops validating); on failure the last good set stays.
    pub(crate) async fn refresh(&self) -> Result<(), FetchError> {
        let _one = self.fetching.lock().await;
        self.fetch().await
    }

    async fn fetch(&self) -> Result<(), FetchError> {
        let fetched = self
            .client
            .fetch_keys()
            .await
            .and_then(|(set, age)| Ok((parse(&set).ok_or(FetchError::Invalid)?, age)));
        let mut st = self.state();
        match fetched {
            Ok((keys, age)) => {
                st.keys = keys;
                st.max_age = age;
                st.last_ok = Some(self.clock.monotonic());
                st.failures = 0;
                Ok(())
            }
            Err(e) => {
                st.failures = st.failures.saturating_add(1);
                tracing::warn!(issuer = %self.settings.name, error = %e, "JWKS refresh failed; keeping the last good set");
                Err(e)
            }
        }
    }

    /// `Unavailable` if no fetch ever succeeded, or the last success is older than
    /// `jwks_max_stale` (fail closed; AUTH-006). [`Self::next_delay`] leaves room for a full fetch
    /// within that age, and settings refuse a limit under max(1 min, 4 × `http_timeout`), so a
    /// healthy IdP never goes stale.
    pub(crate) fn usable(&self) -> Result<(), AuthnError> {
        let now = self.clock.monotonic();
        match self.state().last_ok {
            Some(ok) if now.saturating_duration_since(ok) <= self.settings.jwks_max_stale => Ok(()),
            _ => Err(AuthnError::Unavailable),
        }
    }

    /// An unknown-`kid` refetch is allowed now (none in the last 30 s).
    fn may_force(&self, now: MonotonicInstant) -> bool {
        self.state()
            .last_forced
            .is_none_or(|t| now.saturating_duration_since(t) >= FORCED_REFETCH_EVERY)
    }

    /// The key for this header. An unknown `kid` causes one forced refetch, at most one per
    /// 30 s; a token without `kid` needs exactly one key that fits its `alg`.
    pub(crate) async fn key_for(
        &self,
        kid: Option<&str>,
        alg: Algorithm,
    ) -> Result<DecodingKey, AuthnError> {
        if let Some(k) = self.find(kid, alg) {
            return Ok(k);
        }
        let Some(kid) = kid else {
            return Err(AuthnError::Invalid);
        };
        // Refuse at once when the budget is spent, rather than queue behind a fetch: a forged
        // token with a random `kid` costs nothing to send.
        if !self.may_force(self.clock.monotonic()) {
            return Err(AuthnError::Invalid);
        }
        let _one = self.fetching.lock().await;
        if let Some(k) = self.find(Some(kid), alg) {
            return Ok(k);
        }
        let now = self.clock.monotonic();
        if !self.may_force(now) {
            return Err(AuthnError::Invalid);
        }
        self.state().last_forced = Some(now);
        // A failed refetch keeps the last good set; the token is refused either way.
        let _ = self.fetch().await;
        self.usable()?;
        self.find(Some(kid), alg).ok_or(AuthnError::Invalid)
    }

    fn find(&self, kid: Option<&str>, alg: Algorithm) -> Option<DecodingKey> {
        let st = self.state();
        if kid.is_some() {
            let mut same = st.keys.iter().filter(|k| k.kid.as_deref() == kid);
            return same.find(|k| k.fits(alg)).map(|k| k.decoding.clone());
        }
        let mut fit = st.keys.iter().filter(|k| k.fits(alg));
        let (one, more) = (fit.next(), fit.next());
        one.filter(|_| more.is_none()).map(|k| k.decoding.clone())
    }

    /// The wait before the next scheduled refresh: `jwks_refresh`, shortened by `max-age` (taken
    /// within [5 min, 24 h]) so a removed key stops validating within `jwks_refresh`, and by half
    /// of what `jwks_max_stale` leaves after a slowest fetch (at least 5 s) so the keys never age out while the IdP is up; after
    /// failures, 5 s doubling to 5 min.
    pub(crate) fn next_delay(&self) -> Duration {
        let st = self.state();
        if st.failures > 0 {
            let doubled = BACKOFF
                .0
                .saturating_mul(1 << st.failures.saturating_sub(1).min(16));
            return doubled.min(BACKOFF.1);
        }
        let refresh = self.settings.jwks_refresh;
        // A refresh may take 2 × `http_timeout` (discovery, then JWKS) and must finish in time.
        let fetch = self.settings.http_timeout.saturating_mul(2);
        let fresh = (self.settings.jwks_max_stale.saturating_sub(fetch) / 2).max(BACKOFF.0);
        st.max_age
            .map_or(refresh, |a| {
                a.clamp(MAX_AGE_BOUNDS.0, MAX_AGE_BOUNDS.1).min(refresh)
            })
            .min(fresh)
    }

    /// The refresh loop: runs until the task is aborted.
    pub(crate) async fn run(self: Arc<Self>) {
        loop {
            let _ = self.refresh().await;
            tokio::time::sleep(self.next_delay()).await;
        }
    }
}

/// A JWK `alg` that signs; `None` for encryption algorithms and HMAC.
fn signing_alg(a: KeyAlgorithm) -> Option<Algorithm> {
    use {Algorithm as A, KeyAlgorithm as K};
    Some(match a {
        K::RS256 => A::RS256,
        K::RS384 => A::RS384,
        K::RS512 => A::RS512,
        K::PS256 => A::PS256,
        K::PS384 => A::PS384,
        K::PS512 => A::PS512,
        K::ES256 => A::ES256,
        K::ES384 => A::ES384,
        K::EdDSA => A::EdDSA,
        _ => return None,
    })
}

/// The usable signing keys of a JWKS; `None` when it holds more than 50 keys.
fn parse(set: &JwkSet) -> Option<Vec<Key>> {
    (set.keys.len() <= MAX_KEYS).then(|| set.keys.iter().filter_map(Key::from_jwk).collect())
}

#[cfg(test)]
#[path = "jwks_tests.rs"]
mod tests;
