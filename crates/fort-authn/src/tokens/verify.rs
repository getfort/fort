//! [`LocalTokens`] verification (design/05 §2.4, §3.3): shape, pepper, cache, prefix lookup, row
//! and owner checks, then argon2 (4 at once, 2 s wait). Every failure is `Invalid` (AUTH-007).

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use async_trait::async_trait;
use fort_core::clock::Clock;
use fort_core::identity::{AuthVia, Caller, CallerPrincipal, PrincipalKind, TokenId};
use fort_core::ledger::SystemRecord;
use fort_core::time::TimestampMs;
use fort_store::StoreError;
use fort_store::repos::IdentityRepo;
use fort_store::types::{StoredToken, TokenInfo};
use zeroize::Zeroizing;

use super::cache::{Entry, VerifiedCache};
use super::hash::{self, Pepper, PepperState};
use super::workers::{HashWorkers, WorkerError};
use super::{format, parse_bearer_local};
use crate::principal::{Authenticator, AuthnError, BearerToken, RequestCredentials};

const ARGON2_PERMITS: usize = 4;
const PERMIT_WAIT: Duration = Duration::from_secs(2);
const TOUCH_EVERY: Duration = Duration::from_mins(5);

/// Local service-account tokens: verification ([`Authenticator`]), revocation and issuing.
pub struct LocalTokens {
    pub(super) repo: Arc<dyn IdentityRepo>,
    pub(super) clock: Arc<dyn Clock>,
    pub(super) pepper: Option<Arc<Pepper>>,
    workers: HashWorkers,
    cache: Mutex<VerifiedCache>,
    touched: Mutex<HashMap<TokenId, TimestampMs>>,
    argon2_runs: AtomicU64,
    /// Held from counting a principal's active tokens through the insert (`issue`).
    pub(super) issue_lock: tokio::sync::Mutex<()>,
    #[cfg(test)]
    pub(crate) hooks: tests_hooks::Hooks,
}

impl LocalTokens {
    /// Verifier and issuer over `repo`; a [`PepperState::Disabled`] pepper refuses every token
    /// with `Unavailable`.
    pub fn new(repo: Arc<dyn IdentityRepo>, clock: Arc<dyn Clock>, pepper: PepperState) -> Self {
        Self::with_workers(
            repo,
            clock,
            pepper,
            HashWorkers::new(ARGON2_PERMITS, PERMIT_WAIT),
        )
    }

    /// As [`LocalTokens::new`], hashing on a shared pool (fortd shares it with local password
    /// sign-in, so the two together never exceed one bound).
    pub fn with_workers(
        repo: Arc<dyn IdentityRepo>,
        clock: Arc<dyn Clock>,
        pepper: PepperState,
        workers: HashWorkers,
    ) -> Self {
        let pepper = match pepper {
            PepperState::Ready(p) => Some(Arc::new(p)),
            PepperState::Disabled => None,
        };
        Self {
            repo,
            clock,
            pepper,
            workers,
            cache: Mutex::new(VerifiedCache::default()),
            touched: Mutex::new(HashMap::new()),
            argon2_runs: AtomicU64::new(0),
            issue_lock: tokio::sync::Mutex::new(()),
            #[cfg(test)]
            hooks: tests_hooks::Hooks::default(),
        }
    }

    fn cache(&self) -> MutexGuard<'_, VerifiedCache> {
        self.cache.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The caller of `token`, or why not. Never returns a partly verified caller.
    pub async fn verify(&self, token: &str) -> Result<Caller, AuthnError> {
        let Some((prefix, secret)) = format::split(token) else {
            return Err(AuthnError::Invalid);
        };
        let Some(pepper) = self.pepper.clone() else {
            return Err(AuthnError::Unavailable);
        };
        let now = self.clock.now();
        let key = hash::cache_key(&pepper, token);
        if let Some(k) = &key
            && let Some(e) = self.cache().get(k, now)
        {
            return Ok(caller(&e));
        }
        let epoch = self.cache().epoch();
        let stored = self.repo.find_token_by_prefix(&prefix).await;
        let stored = stored.map_err(|_| AuthnError::Unavailable)?;
        let stored = stored.ok_or(AuthnError::Invalid)?;
        self.check_row(&stored, &pepper, now).await?;
        #[cfg(test)]
        self.hooks.after_lookup().await;
        self.argon2(pepper, secret, &stored).await?;
        let info = &stored.info;
        let entry = Entry {
            token_id: info.id,
            principal_id: info.principal_id,
            expires_at: info.expires_at,
            inserted_at: now,
        };
        let verified = caller(&entry);
        if let Some(k) = key {
            self.cache().insert(k, entry, epoch);
        }
        self.touch(&info.id, now).await;
        Ok(verified)
    }

    /// Revoked, expired, hashed under another pepper, or an owner that is missing, disabled
    /// (AUTH-012) or not a service account: `Invalid`. A store error is `Unavailable`.
    async fn check_row(
        &self,
        t: &StoredToken,
        pepper: &Pepper,
        now: TimestampMs,
    ) -> Result<(), AuthnError> {
        if t.info.revoked_at.is_some() || t.info.expires_at <= now || t.pepper_id != pepper.id() {
            return Err(AuthnError::Invalid);
        }
        let owner = self.repo.get_principal(&t.info.principal_id).await;
        let owner = owner.map_err(|_| AuthnError::Unavailable)?;
        let owner = owner.ok_or(AuthnError::Invalid)?;
        if owner.disabled_at.is_some() || owner.kind != PrincipalKind::ServiceAccount {
            return Err(AuthnError::Invalid);
        }
        Ok(())
    }

    /// argon2 under a permit, off the async threads: `Busy` after 2 s without a permit.
    async fn argon2(
        &self,
        pepper: Arc<Pepper>,
        secret: &str,
        t: &StoredToken,
    ) -> Result<(), AuthnError> {
        let permit = self.workers.permit().await.map_err(|e| match e {
            WorkerError::Busy => AuthnError::Busy,
            WorkerError::Unavailable => AuthnError::Unavailable,
        })?;
        self.argon2_runs.fetch_add(1, Ordering::SeqCst);
        #[cfg(test)]
        let gauge = self.hooks.enter();
        let secret = Zeroizing::new(secret.to_owned());
        let phc = t.phc_hash.clone();
        // The permit moves into the blocking task, so a cancelled request still counts until
        // its argon2 run ends.
        let ok = tokio::task::spawn_blocking(move || {
            let ok = hash::verify(&pepper, &secret, &phc);
            #[cfg(test)]
            gauge();
            drop(permit);
            ok
        })
        .await
        .map_err(|_| AuthnError::Unavailable)?;
        if ok { Ok(()) } else { Err(AuthnError::Invalid) }
    }

    /// Writes `last_used_at` when the last write for this token is 5 min old or more. A store
    /// error is logged and ignored: this is bookkeeping, not enforcement.
    async fn touch(&self, id: &TokenId, now: TimestampMs) {
        let due = {
            let mut t = self.touched.lock().unwrap_or_else(PoisonError::into_inner);
            let due = t
                .get(id)
                .is_none_or(|last| now.duration_since(*last).is_none_or(|d| d >= TOUCH_EVERY));
            if due {
                t.insert(*id, now);
            }
            due
        };
        if due && let Err(e) = self.repo.touch_token(id, now).await {
            tracing::debug!(token_id = %id, error = %e, "token last_used_at not written");
        }
    }

    /// Drops every cached verification of token `id`.
    pub fn evict_token(&self, id: &TokenId) {
        self.cache().evict_token(id);
    }

    /// Drops every cached verification of principal `id` (`DisablePrincipal`,
    /// `DeleteServiceAccount`), before those RPCs return (AUTH-007).
    pub fn evict_principal(&self, id: &fort_core::PrincipalId) {
        self.cache().evict_principal(id);
    }

    /// `RevokeToken`: revokes in the store, then evicts the token's cached verifications, then
    /// returns, so every later request sees the revocation (AUTH-007). The cache is evicted even
    /// when the store refuses.
    pub async fn revoke(
        &self,
        id: &TokenId,
        at: TimestampMs,
        rec: SystemRecord,
    ) -> Result<TokenInfo, StoreError> {
        let out = self.repo.revoke_token(id, at, rec).await;
        self.evict_token(id);
        out
    }

    #[cfg(test)]
    pub(crate) fn argon2_runs(&self) -> u64 {
        self.argon2_runs.load(Ordering::SeqCst)
    }

    #[cfg(test)]
    pub(crate) fn cached(&self) -> usize {
        self.cache().len()
    }
}

fn caller(e: &Entry) -> Caller {
    let (id, kind) = (e.principal_id, PrincipalKind::ServiceAccount);
    Caller {
        principal: CallerPrincipal::Principal { id, kind },
        via: AuthVia::LocalToken { token: e.token_id },
        groups: vec![],
        credential_expires_at: Some(e.expires_at),
    }
}

#[async_trait]
impl Authenticator for LocalTokens {
    async fn authenticate(&self, req: &RequestCredentials<'_>) -> Result<Caller, AuthnError> {
        match req {
            RequestCredentials::Bearer { header, .. } => match parse_bearer_local(header)? {
                BearerToken::LocalToken(t) => self.verify(t).await,
                BearerToken::Jws(_) => Err(AuthnError::Invalid),
            },
            RequestCredentials::UnixPeer { .. } => Err(AuthnError::Invalid),
        }
    }
}

/// Test-only instrumentation: the argon2 concurrency gauge and a pause after the store lookup.
#[cfg(test)]
pub(crate) mod tests_hooks {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU32, Ordering::SeqCst};

    use tokio::sync::Semaphore;

    /// `pause` = `(reached, release)`: a verification adds a permit to `reached` after its
    /// lookup, then waits for one from `release`.
    #[derive(Debug, Default)]
    pub(crate) struct Hooks {
        pub(crate) in_flight: Arc<AtomicU32>,
        pub(crate) max_in_flight: AtomicU32,
        pub(crate) pause: std::sync::Mutex<Option<(Arc<Semaphore>, Arc<Semaphore>)>>,
    }

    impl Hooks {
        /// Raises the gauge; the returned closure lowers it.
        pub(crate) fn enter(&self) -> impl FnOnce() + Send + use<> {
            let now = self.in_flight.fetch_add(1, SeqCst) + 1;
            self.max_in_flight.fetch_max(now, SeqCst);
            let gauge = self.in_flight.clone();
            move || {
                gauge.fetch_sub(1, SeqCst);
            }
        }

        pub(crate) async fn after_lookup(&self) {
            let pause = self.pause.lock().ok().and_then(|mut p| p.take());
            if let Some((reached, release)) = pause {
                reached.add_permits(1);
                if let Ok(p) = release.acquire().await {
                    p.forget();
                }
            }
        }
    }
}
