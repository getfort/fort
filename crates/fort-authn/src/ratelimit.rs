//! The failed-authentication limit and the router (design/05 §2.8 steps 2–6): the
//! `auth.failed_auth_limit`th failure from a peer IP in 60 s locks it out for 60 s (T-10), and
//! [`Authenticators`] routes each request by shape to OIDC, local tokens or the admin socket.

use std::collections::HashMap;
use std::hash::Hash;
use std::net::IpAddr;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use async_trait::async_trait;
use fort_core::clock::Clock;
use fort_core::identity::Caller;
use fort_core::time::MonotonicInstant;

use crate::peercred::AdminPeers;
use crate::principal::{Authenticator, AuthnError, BearerToken, RequestCredentials};
use crate::tokens::{LocalTokens, parse_bearer_local};

const WINDOW: Duration = Duration::from_mins(1);
const LOCKOUT: Duration = Duration::from_mins(1);
/// Most peers tracked; at the cap, the oldest unlocked peer is dropped, and a locked one only
/// when every peer is locked (the one whose lock ends first), so an attacker with many
/// addresses cannot push out their own lockout (SPA-344).
pub const MAX_PEERS: usize = 10_000;

/// One key's counting window; also the local attempt budgets' (`local::budget`).
#[derive(Clone, Copy, Debug)]
pub(crate) struct Window {
    pub(crate) start: MonotonicInstant,
    pub(crate) failures: u32,
    pub(crate) locked_until: Option<MonotonicInstant>,
}

/// Failed authentications per peer IP (`auth.failed_auth_limit`, default 30 per minute).
pub struct FailureLimiter {
    limit: u32,
    clock: Arc<dyn Clock>,
    peers: Mutex<HashMap<IpAddr, Window>>,
}

impl FailureLimiter {
    /// `limit` failures per minute per peer IP (validated by the config, 5–1,000).
    pub fn new(limit: u32, clock: Arc<dyn Clock>) -> Self {
        Self {
            limit: limit.max(1),
            clock,
            peers: Mutex::new(HashMap::new()),
        }
    }

    fn peers(&self) -> MutexGuard<'_, HashMap<IpAddr, Window>> {
        self.peers.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// True while `ip` is locked out.
    fn locked(&self, ip: IpAddr) -> bool {
        let now = self.clock.monotonic();
        self.peers()
            .get(&ip)
            .and_then(|w| w.locked_until)
            .is_some_and(|until| now < until)
    }

    /// Counts one failure of `ip`; the `limit`th in the window locks it.
    fn failed(&self, ip: IpAddr) {
        let now = self.clock.monotonic();
        let mut peers = self.peers();
        if !peers.contains_key(&ip) && peers.len() >= MAX_PEERS {
            evict_one(&mut peers, now);
        }
        let fresh = |locked_until| Window {
            start: now,
            failures: 0,
            locked_until,
        };
        let w = peers.entry(ip).or_insert(fresh(None));
        if now.saturating_duration_since(w.start) >= WINDOW {
            *w = fresh(w.locked_until.filter(|until| now < *until));
        }
        w.failures = w.failures.saturating_add(1);
        if w.failures >= self.limit {
            w.locked_until = Some(now.saturating_add(LOCKOUT));
        }
    }
}

/// Drops one entry to make room: the unlocked one (no lock, or a lock that has ended) whose
/// window started first; when every entry is locked, the one whose lock ends first. A locked
/// entry is never dropped while an unlocked one exists (SPA-344).
pub(crate) fn evict_one<K: Clone + Eq + Hash>(
    peers: &mut HashMap<K, Window>,
    now: MonotonicInstant,
) {
    let locked = |w: &Window| w.locked_until.is_some_and(|until| now < until);
    let unlocked = peers
        .iter()
        .filter(|(_, w)| !locked(w))
        .min_by_key(|(_, w)| w.start)
        .map(|(k, _)| k.clone());
    let victim = unlocked.or_else(|| {
        peers
            .iter()
            .min_by_key(|(_, w)| w.locked_until)
            .map(|(k, _)| k.clone())
    });
    if let Some(k) = victim {
        peers.remove(&k);
    }
}

/// Every way in, routed by the request's shape (design/05 §2.8). A route that is not set up
/// refuses with `Invalid`.
pub struct Authenticators {
    oidc: Option<Arc<dyn Authenticator>>,
    tokens: Option<Arc<LocalTokens>>,
    admin: Option<Arc<AdminPeers>>,
    limiter: FailureLimiter,
}

impl Authenticators {
    /// The router over the configured authenticators.
    pub fn new(
        oidc: Option<Arc<dyn Authenticator>>,
        tokens: Option<Arc<LocalTokens>>,
        admin: Option<Arc<AdminPeers>>,
        limiter: FailureLimiter,
    ) -> Self {
        Self {
            oidc,
            tokens,
            admin,
            limiter,
        }
    }

    async fn bearer(
        &self,
        req: &RequestCredentials<'_>,
        header: &str,
    ) -> Result<Caller, AuthnError> {
        match (parse_bearer_local(header)?, &self.oidc, &self.tokens) {
            (BearerToken::Jws(_), Some(o), _) => o.authenticate(req).await,
            (BearerToken::LocalToken(t), _, Some(l)) => l.verify(t).await,
            _ => Err(AuthnError::Invalid),
        }
    }
}

/// Every failed authentication counts (design/05 §2.8 step 6), missing credentials included;
/// only the server's own refusals (locked, unavailable, busy) do not.
fn counts(e: AuthnError) -> bool {
    !matches!(
        e,
        AuthnError::RateLimited | AuthnError::Unavailable | AuthnError::Busy
    )
}

#[async_trait]
impl Authenticator for Authenticators {
    async fn authenticate(&self, req: &RequestCredentials<'_>) -> Result<Caller, AuthnError> {
        match req {
            RequestCredentials::Bearer { header, peer } => {
                let ip = peer.ip();
                if self.limiter.locked(ip) {
                    return Err(AuthnError::RateLimited);
                }
                let out = self.bearer(req, header).await;
                if let Err(e) = &out
                    && counts(*e)
                {
                    self.limiter.failed(ip);
                }
                out
            }
            RequestCredentials::UnixPeer { .. } => match &self.admin {
                Some(a) => a.authenticate(req).await,
                None => Err(AuthnError::Invalid),
            },
        }
    }
}

#[cfg(test)]
#[path = "ratelimit_tests.rs"]
mod tests;
