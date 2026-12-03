//! [`LocalAuth`]: local password sign-in and the local session authority (design/18 §§2–3,
//! AUTH-014…018). Sign-in charges both attempt budgets before any hash, runs exactly one
//! argon2 verification per attempt (a dummy one for any miss) and answers every failure with
//! the same `Invalid`. Setup and password change are in `setup.rs`.

use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use fort_core::ActorRef;
use fort_core::clock::Clock;
use fort_core::identity::{PrincipalId, PrincipalKind};
use fort_core::local_auth::{
    CredentialEpoch, LocalAuthError, LocalPassword, LocalSessionAuthority, LocalSessionHandle,
    LocalSessionId, LocalSessionStatus, LocalUsername,
};
use fort_core::time::TimestampMs;
use fort_store::StoreError;
use fort_store::repos::{IdentityRepo, LocalAccountRepo};
use fort_store::types::{
    LocalAccount, LocalAccountState, LocalEpochGuard, LocalTemporaryExchange, OrgId, PhcHash,
    SetupTicketHash,
};
use tokio_util::sync::CancellationToken;
use zeroize::Zeroizing;

use super::budget::Budgets;
use super::sessions::{Record, Registry, Ticket, key_of};
use super::{LocalSessionVerifier, VerifiedLocalCaller};
use crate::AuthnError;
use crate::tokens::{HashWorkers, Pepper, WorkerError, phc_hash, phc_verify, random32};

/// Longest username accepted as input, in bytes (`LocalUsername` allows 63).
pub const MAX_USERNAME_BYTES: usize = 63;
/// Setup tickets last at most this long, and never past the temporary password's expiry.
pub const SETUP_TTL: Duration = Duration::from_mins(10);
/// A well-formed verifier no password matches; misses verify against it, so a miss costs one
/// argon2 run like a hit.
const DUMMY_PHC: &str = "$argon2id$v=19$m=19456,t=2,p=1$AAAAAAAAAAAAAAAAAAAAAA$\
                         AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

/// The bounds `LocalAuth` runs under (from `[auth.local]` and `[console]`).
#[derive(Clone, Copy, Debug)]
pub struct LocalLimits {
    /// Attempts per account per minute.
    pub account_per_minute: u32,
    /// Attempts per source (IPv6 by /64) per minute.
    pub source_per_minute: u32,
    /// How long a spent budget stays closed.
    pub cooldown: Duration,
    /// Local sessions held at once.
    pub max_sessions: usize,
    /// Local sessions per person.
    pub max_sessions_per_principal: usize,
    /// Absolute session lifetime.
    pub session_max: Duration,
}

/// A new normal session. The handle is the cookie's secret; `ended` is cancelled when the
/// session ends for any reason.
#[derive(Debug)]
pub struct LocalLogin {
    /// The session secret.
    pub handle: LocalSessionHandle,
    /// Who and until when.
    pub status: LocalSessionStatus,
    /// Cancelled when the session ends.
    pub ended: CancellationToken,
}

/// A setup-only session after a temporary password (AUTH-015).
#[derive(Debug)]
pub struct SetupLogin {
    /// The setup ticket's secret (the `__Host-fort_setup` cookie).
    pub handle: SetupHandle,
    /// When the ticket expires.
    pub expires_at: TimestampMs,
}

/// A setup ticket's 32-byte secret. `Debug` never shows it.
pub struct SetupHandle(Zeroizing<[u8; 32]>);

impl SetupHandle {
    /// From the cookie's bytes.
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(Zeroizing::new(bytes))
    }

    /// The bytes, for the cookie.
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl std::fmt::Debug for SetupHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SetupHandle([redacted])")
    }
}

/// What a successful sign-in grants.
#[derive(Debug)]
pub enum LoginOutcome {
    /// A normal session (permanent password).
    Session(LocalLogin),
    /// Setup only (temporary password, exchanged once).
    Setup(SetupLogin),
}

/// Local password sign-in, setup, change and the session authority.
pub struct LocalAuth {
    pub(super) org: OrgId,
    pub(super) accounts: Arc<dyn LocalAccountRepo>,
    pub(super) identity: Arc<dyn IdentityRepo>,
    pub(super) clock: Arc<dyn Clock>,
    pub(super) pepper: Arc<Pepper>,
    pub(super) workers: HashWorkers,
    pub(super) budgets: Budgets,
    pub(super) registry: Arc<Registry>,
    session_max: Duration,
}

impl std::fmt::Debug for LocalAuth {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LocalAuth")
            .field("org", &self.org)
            .field("pepper", &self.pepper)
            .finish_non_exhaustive()
    }
}

/// Which credential a sign-in checks.
enum Target {
    Permanent(PhcHash),
    Temporary(PhcHash),
}

impl LocalAuth {
    /// The provider for `org`.
    #[allow(
        clippy::too_many_arguments,
        reason = "the M25b gate 2 signature (impl-plan §1)"
    )]
    pub fn new(
        org: OrgId,
        accounts: Arc<dyn LocalAccountRepo>,
        identity: Arc<dyn IdentityRepo>,
        clock: Arc<dyn Clock>,
        pepper: Pepper,
        workers: HashWorkers,
        limits: LocalLimits,
    ) -> Self {
        let budgets = Budgets::new(
            clock.clone(),
            limits.source_per_minute,
            limits.account_per_minute,
            limits.cooldown,
        );
        Self {
            org,
            accounts,
            identity,
            clock,
            pepper: Arc::new(pepper),
            workers,
            budgets,
            registry: Arc::new(Registry::new(
                limits.max_sessions,
                limits.max_sessions_per_principal,
            )),
            session_max: limits.session_max,
        }
    }

    /// Signs in with a username and password from `source`. Every failure is `Invalid`, apart
    /// from the server's own refusals (`RateLimited`, `Busy`, `Unavailable`).
    pub async fn login(
        &self,
        username: &str,
        password: &LocalPassword,
        source: IpAddr,
    ) -> Result<LoginOutcome, LocalAuthError> {
        if username.len() > MAX_USERNAME_BYTES {
            return Err(LocalAuthError::Invalid);
        }
        if !self.budgets.charge(source, username) {
            return Err(LocalAuthError::RateLimited);
        }
        let now = self.clock.now();
        let account = match LocalUsername::new(username.to_owned()) {
            Ok(u) => self
                .accounts
                .find_local(&self.org, &u)
                .await
                .map_err(down)?,
            Err(_) => None,
        };
        let target = match &account {
            Some(a) => self.target(a, now).await?,
            None => None,
        };
        let (phc, eligible) = match &target {
            Some(Target::Permanent(p) | Target::Temporary(p)) => (p.clone(), true),
            None => (PhcHash(DUMMY_PHC.to_owned()), false),
        };
        let matched = self.verify_hash(password, phc).await?;
        let (Some(a), Some(target), true, true) = (account, target, matched, eligible) else {
            return Err(LocalAuthError::Invalid);
        };
        // The hash took time: every deadline is checked again, and the write uses this time.
        let now = self.clock.now();
        if matches!(target, Target::Temporary(_))
            && a.temporary_expires_at.is_none_or(|exp| now >= exp)
        {
            return Err(LocalAuthError::Invalid);
        }
        match target {
            Target::Permanent(_) => Ok(LoginOutcome::Session(self.start(
                a.principal_id,
                a.credential_epoch,
                now,
            )?)),
            Target::Temporary(_) => self.exchange(&a, now).await.map(LoginOutcome::Setup),
        }
    }

    /// Ends the session at `handle` now (the console removed its entry). The console's store
    /// alone chooses which sessions to evict; this only follows it.
    pub fn release(&self, handle: &LocalSessionHandle) {
        self.registry.end(&key_of(handle.as_bytes()));
    }

    /// Ends every session and setup ticket of `principal` before returning (a disable, a
    /// reset or a revocation elsewhere; AUTH-016).
    pub fn revoke_principal(&self, principal: &PrincipalId) {
        self.registry.revoke_principal(principal);
    }

    /// The credential this account may sign in with now, or `None` (a refusal).
    async fn target(
        &self,
        a: &LocalAccount,
        now: TimestampMs,
    ) -> Result<Option<Target>, LocalAuthError> {
        if !self.enabled_local(&a.principal_id).await? || a.pepper_id != self.pepper.id() {
            return Ok(None);
        }
        let Some(phc) = a.password_phc.clone() else {
            return Ok(None);
        };
        Ok(match a.state {
            LocalAccountState::Active => Some(Target::Permanent(phc)),
            LocalAccountState::SetupRequired
                if a.temporary_exchanged_at.is_none()
                    && a.temporary_expires_at.is_some_and(|exp| now < exp) =>
            {
                Some(Target::Temporary(phc))
            }
            _ => None,
        })
    }

    /// True if `principal` exists, is a local user and is not disabled (AUTH-012).
    pub(super) async fn enabled_local(
        &self,
        principal: &PrincipalId,
    ) -> Result<bool, LocalAuthError> {
        let p = self.identity.get_principal(principal).await.map_err(down)?;
        Ok(p.is_some_and(|p| p.kind == PrincipalKind::LocalUser && p.disabled_at.is_none()))
    }

    /// Exchanges a verified temporary password for a setup ticket, once (AUTH-015).
    async fn exchange(
        &self,
        a: &LocalAccount,
        now: TimestampMs,
    ) -> Result<SetupLogin, LocalAuthError> {
        let secret = random32().map_err(|_| LocalAuthError::Unavailable)?;
        let key = key_of(&secret);
        let cap = now.saturating_add(SETUP_TTL);
        let expires_at = a.temporary_expires_at.map_or(cap, |exp| exp.min(cap));
        let unit = LocalTemporaryExchange {
            guard: guard(a, now),
            ticket_hash: SetupTicketHash(key),
            expires_at,
        };
        self.accounts
            .exchange_temporary(&unit)
            .await
            .map_err(|e| refused(&e))?;
        let ticket = Ticket {
            principal: a.principal_id,
            username: a.username.clone(),
            epoch: a.credential_epoch,
            created_at: now,
            expires_at,
        };
        self.registry.insert_ticket(key, ticket);
        Ok(SetupLogin {
            handle: SetupHandle::from_bytes(*secret),
            expires_at,
        })
    }

    /// A new normal session for `principal` at `epoch`.
    pub(super) fn start(
        &self,
        principal: PrincipalId,
        epoch: CredentialEpoch,
        now: TimestampMs,
    ) -> Result<LocalLogin, LocalAuthError> {
        let secret = random32().map_err(|_| LocalAuthError::Unavailable)?;
        let id = LocalSessionId::from_ulid(ulid::Ulid::generate());
        let expires_at = now.saturating_add(self.session_max);
        let ended = CancellationToken::new();
        let rec = Record {
            id,
            principal,
            epoch,
            expires_at,
            ended: ended.clone(),
        };
        // Full: refuse rather than end anyone's live session (the console chooses victims).
        if !self.registry.insert(key_of(&secret), rec, now) {
            return Err(LocalAuthError::Busy);
        }
        Ok(LocalLogin {
            handle: LocalSessionHandle::from_bytes(*secret),
            status: LocalSessionStatus {
                id,
                principal,
                credential_epoch: epoch,
                expires_at,
            },
            ended,
        })
    }

    /// One argon2 verification under a worker permit.
    pub(super) async fn verify_hash(
        &self,
        password: &LocalPassword,
        phc: PhcHash,
    ) -> Result<bool, LocalAuthError> {
        let pepper = self.pepper.clone();
        let secret = Zeroizing::new(password.as_str().to_owned());
        self.workers
            .run(move || phc_verify(&pepper, &secret, &phc))
            .await
            .map_err(busy)
    }

    /// One argon2 hash under a worker permit.
    pub(super) async fn hash(&self, password: &LocalPassword) -> Result<PhcHash, LocalAuthError> {
        let pepper = self.pepper.clone();
        let secret = Zeroizing::new(password.as_str().to_owned());
        self.workers
            .run(move || phc_hash(&pepper, &secret))
            .await
            .map_err(busy)?
            .map_err(|_| LocalAuthError::Unavailable)
    }

    /// The live record at `handle` whose account is still active at its epoch and whose
    /// principal is enabled; anything else ends it. A store error denies.
    pub(super) async fn current(
        &self,
        handle: &LocalSessionHandle,
    ) -> Result<(Record, LocalAccount), LocalAuthError> {
        let key = key_of(handle.as_bytes());
        let rec = self.registry.session(&key).ok_or(LocalAuthError::Invalid)?;
        if rec.expires_at <= self.clock.now() {
            self.registry.end(&key);
            return Err(LocalAuthError::Invalid);
        }
        let account = self
            .accounts
            .get_local(&self.org, &rec.principal)
            .await
            .map_err(down)?
            .filter(|a| a.state == LocalAccountState::Active && a.credential_epoch == rec.epoch);
        let Some(account) = account else {
            self.registry.end(&key);
            return Err(LocalAuthError::Invalid);
        };
        if !self.enabled_local(&rec.principal).await? {
            self.registry.end(&key);
            return Err(LocalAuthError::Invalid);
        }
        Ok((rec, account))
    }
}

#[async_trait]
impl LocalSessionVerifier for LocalAuth {
    async fn verify(&self, handle: &LocalSessionHandle) -> Result<VerifiedLocalCaller, AuthnError> {
        let (rec, _) = self.current(handle).await.map_err(authn)?;
        self.registry
            .mint(&key_of(handle.as_bytes()), rec.epoch)
            .ok_or(AuthnError::Invalid)
    }
}

#[async_trait]
impl LocalSessionAuthority for LocalAuth {
    async fn status(
        &self,
        handle: &LocalSessionHandle,
    ) -> Result<LocalSessionStatus, LocalAuthError> {
        let (rec, _) = self.current(handle).await?;
        Ok(LocalSessionStatus {
            id: rec.id,
            principal: rec.principal,
            credential_epoch: rec.epoch,
            expires_at: rec.expires_at,
        })
    }

    async fn end(&self, handle: &LocalSessionHandle) -> Result<(), LocalAuthError> {
        self.registry.end(&key_of(handle.as_bytes()));
        Ok(())
    }
}

/// The compare-and-swap guard for `a` at its current epoch, acting as that person.
pub(super) fn guard(a: &LocalAccount, now: TimestampMs) -> LocalEpochGuard {
    LocalEpochGuard {
        org_id: a.org_id.clone(),
        principal_id: a.principal_id,
        expected_epoch: a.credential_epoch,
        by: ActorRef::principal(a.principal_id),
        now,
    }
}

/// A read failed: deny as unavailable (ENF-011).
pub(super) fn down(_: StoreError) -> LocalAuthError {
    LocalAuthError::Unavailable
}

/// A guarded write refused (lost a race, stale epoch): `Invalid`; anything else is unavailable.
pub(super) fn refused(e: &StoreError) -> LocalAuthError {
    match e {
        StoreError::Conflict | StoreError::NotFound | StoreError::Constraint(_) => {
            LocalAuthError::Invalid
        }
        _ => LocalAuthError::Unavailable,
    }
}

fn busy(e: WorkerError) -> LocalAuthError {
    match e {
        WorkerError::Busy => LocalAuthError::Busy,
        WorkerError::Unavailable => LocalAuthError::Unavailable,
    }
}

fn authn(e: LocalAuthError) -> AuthnError {
    match e {
        LocalAuthError::Invalid => AuthnError::Invalid,
        LocalAuthError::Unavailable => AuthnError::Unavailable,
        LocalAuthError::Busy => AuthnError::Busy,
        LocalAuthError::RateLimited => AuthnError::RateLimited,
    }
}
