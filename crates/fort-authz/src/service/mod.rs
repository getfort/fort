//! The `IdentityService` logic (design/05 §2.14, §3.10). Every change runs under one identity
//! write lock, in one order: validate, the guards (last admin, escalation, role rules), the
//! outbox backlog check, one `IdentityRepo` write with its `system` record (RBAC-006), the
//! cache evictions, then the authorisation rebuild (RBAC-012).
//!
//! Every change goes through one private `mutate` path: the change's closure validates,
//! runs the guards, checks the backlog and makes its one write; `mutate` then marks the
//! disabled set, evicts the caches and rebuilds, in that order, before it returns.
//!
//! **Cancellation.** Once a write has committed, the evictions and the rebuild must still run,
//! so a caller must not drop a mutating method's future: `fort-api` runs each in a spawned
//! task. Only `start()` runs outside a request.

mod bindings;
mod enabled;
mod principals;
mod roles;
mod slack;
mod tokens;

use std::collections::BTreeSet;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::time::Duration;

use fort_authn::tokens::IssueError;
use fort_authn::{LocalTokens, OidcAuthenticator, SlackLinker};
use fort_config::auth::AuthConfig;
use fort_core::identity::{PermissionCheck, PrincipalKind, Scope, TokenId};
use fort_core::{Clock, OrgId, PrincipalId};
use fort_store::StoreError;
use fort_store::repos::{IdentityRepo, LedgerOutboxRepo};
use fort_store::types::{AuthzSnapshot, BindingSubject, Page, PrincipalFilter, Role};
use fort_warden_policy::AuthzIr;
use fort_warden_policy::authz_ir::{BindingIr, Subject};
use tokio::sync::Mutex;

pub use bindings::{StaleBinding, SubjectInput};
pub use enabled::EnabledOnly;
pub use principals::WhoAmI;

use crate::authorizer::{Authorizer, AuthzError};
use crate::catalogue::BUILTIN_ROLES;
use crate::records::Change;

/// Outbox rows past which changes are refused (design/05 §3.10).
const BACKLOG_ROWS: u64 = 1_000;
/// Oldest outbox row past which changes are refused.
const BACKLOG_AGE: Duration = Duration::from_mins(1);
/// The page every full listing reads.
const PAGE: u32 = 500;

/// Caches of verified credentials, evicted before a revoke, disable or delete returns
/// (AUTH-007, decision 6 of M07e's plan).
pub trait AuthnCaches: Send + Sync {
    /// Drops every cached verification of token `id`.
    fn evict_token(&self, id: &TokenId);
    /// Drops every cached verification of principal `id`.
    fn evict_principal(&self, id: &PrincipalId);
}

impl AuthnCaches for LocalTokens {
    fn evict_token(&self, id: &TokenId) {
        Self::evict_token(self, id);
    }

    fn evict_principal(&self, id: &PrincipalId) {
        Self::evict_principal(self, id);
    }
}

/// Local sessions are not a cache of credentials, but they hold authority the same way: a
/// disable, delete or revoke ends every session and setup ticket of the principal before it
/// returns (AUTH-016, design/18 §3). Local accounts have no tokens.
impl AuthnCaches for fort_authn::local::LocalAuth {
    fn evict_token(&self, _id: &TokenId) {}

    fn evict_principal(&self, id: &PrincipalId) {
        self.revoke_principal(id);
    }
}

impl AuthnCaches for OidcAuthenticator {
    fn evict_token(&self, _id: &TokenId) {}

    fn evict_principal(&self, id: &PrincipalId) {
        self.forget_principal(*id);
    }
}

/// What the service runs against; fortd's `wiring::api` (M08i) builds it, sharing `slack`
/// with the Slack app so a code begun here completes there.
pub struct IdentityDeps {
    /// The org.
    pub org: OrgId,
    /// The identity tables.
    pub repo: Arc<dyn IdentityRepo>,
    /// The outbox's backlog (design/05 §3.10).
    pub outbox: Arc<dyn LedgerOutboxRepo>,
    /// The authoriser this service rebuilds.
    pub authz: Arc<Authorizer>,
    /// Issues and revokes local tokens.
    pub tokens: Arc<LocalTokens>,
    /// Starts Slack links.
    pub slack: Arc<dyn SlackLinker>,
    /// Every credential cache to evict (the local tokens' and the OIDC authenticator's).
    pub caches: Vec<Arc<dyn AuthnCaches>>,
    /// The time.
    pub clock: Arc<dyn Clock>,
    /// `[auth]`: the issuers and the last-admin window.
    pub auth: AuthConfig,
    /// Local accounts, for local people's usernames in principal views (design/18 §3);
    /// `None` with `auth.local` off.
    pub local: Option<Arc<dyn fort_store::repos::LocalAccountRepo>>,
}

/// Why a change or a read was refused. Never carries a token, a hash or a code.
#[derive(thiserror::Error, Debug, Clone, PartialEq, Eq)]
pub enum ServiceError {
    /// A field is malformed; `reason` is a stable sub-reason.
    #[error("invalid {field}: {reason}")]
    Invalid {
        /// The request field.
        field: &'static str,
        /// e.g. `unknown_issuer`.
        reason: &'static str,
    },
    /// No such principal, token, role or binding.
    #[error("not found")]
    NotFound,
    /// The service-account name is taken.
    #[error("already exists")]
    AlreadyExists,
    /// The change would leave no global admin (RBAC-007).
    #[error("last admin")]
    LastAdmin,
    /// The caller would hand out power it lacks (RBAC-008).
    #[error("escalation")]
    Escalation,
    /// Built-in roles are immutable (RBAC-001).
    #[error("builtin role immutable")]
    BuiltinRole,
    /// The role is still bound by these bindings, sorted (RBAC-011).
    #[error("role in use")]
    RoleInUse(Vec<fort_core::identity::BindingId>),
    /// The target is not in a state the change needs, e.g. `token_limit`.
    #[error("precondition: {0}")]
    Precondition(&'static str),
    /// The ledger outbox is behind; nothing was written.
    #[error("ledger backlog")]
    LedgerBacklog,
    /// Token issue is unavailable (no usable pepper).
    #[error("token authentication unavailable")]
    Unavailable,
    /// The store failed.
    #[error("store: {0}")]
    Store(StoreError),
}

impl From<StoreError> for ServiceError {
    fn from(e: StoreError) -> Self {
        match e {
            StoreError::NotFound => Self::NotFound,
            e => Self::Store(e),
        }
    }
}

impl From<AuthzError> for ServiceError {
    fn from(e: AuthzError) -> Self {
        match e {
            AuthzError::LastAdmin => Self::LastAdmin,
            AuthzError::Escalation => Self::Escalation,
            AuthzError::BuiltinRoleImmutable => Self::BuiltinRole,
            AuthzError::RoleInUse => Self::RoleInUse(vec![]),
            AuthzError::TooManyRoles => Self::Precondition("role_limit"),
            AuthzError::UnknownPermission(_) => Self::Invalid {
                field: "role.permissions",
                reason: "unknown_permission",
            },
            AuthzError::InvalidRole(reason) => Self::Invalid {
                field: "role",
                reason,
            },
            AuthzError::NotImplemented { .. } | AuthzError::Store => Self::Store(StoreError::Io),
        }
    }
}

impl From<IssueError> for ServiceError {
    fn from(e: IssueError) -> Self {
        match e {
            IssueError::NotAServiceAccount => Self::Precondition("not_a_service_account"),
            IssueError::Disabled => Self::Precondition("principal_disabled"),
            IssueError::TokenLimit => Self::Precondition("token_limit"),
            IssueError::InvalidTtl => Self::Invalid {
                field: "ttl",
                reason: "invalid_ttl",
            },
            IssueError::DescriptionTooLong => Self::Invalid {
                field: "description",
                reason: "description_too_long",
            },
            IssueError::Unavailable => Self::Unavailable,
            IssueError::Store(e) => e.into(),
        }
    }
}

/// The result of a service call.
pub type Res<T> = Result<T, ServiceError>;

/// The identity service. One per daemon; its lock serialises every change.
pub struct IdentityService {
    d: IdentityDeps,
    lock: Mutex<()>,
    revision: AtomicU64,
    stale: AtomicBool,
    disabled: Arc<RwLock<BTreeSet<PrincipalId>>>,
}

impl std::fmt::Debug for IdentityService {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IdentityService")
            .field("org", &self.d.org)
            .field("stale", &self.stale.load(Ordering::SeqCst))
            .finish_non_exhaustive()
    }
}

impl IdentityService {
    /// A service over `d`; call [`Self::start`] before serving.
    pub fn new(d: IdentityDeps) -> Self {
        Self {
            d,
            lock: Mutex::new(()),
            revision: AtomicU64::new(0),
            stale: AtomicBool::new(false),
            disabled: Arc::new(RwLock::new(BTreeSet::new())),
        }
    }

    /// The permission check the API must use (`ApiDeps.authz`): the authoriser, with every
    /// disabled principal holding nothing.
    pub fn permission_check(&self) -> Arc<dyn PermissionCheck> {
        Arc::new(EnabledOnly::new(
            self.d.authz.clone(),
            self.disabled.clone(),
        ))
    }

    /// Start-up (design/15 §3.1 step 6): rewrites outdated built-in roles, one `role_put`
    /// each (RBAC-001), loads the disabled principals, then builds the first set. Returns the
    /// roles rewritten.
    pub async fn start(&self) -> Res<u32> {
        let _guard = self.lock.lock().await;
        let stored = self.d.repo.list_roles(&self.d.org).await?;
        let mut cat = Vec::with_capacity(BUILTIN_ROLES.len());
        for (name, perms) in BUILTIN_ROLES {
            let name = fort_core::identity::RoleName::new(name).map_err(|_| AuthzError::Store)?;
            let description = stored
                .iter()
                .find(|r| r.name == name)
                .map(|r| r.description.clone());
            cat.push(Role {
                name,
                description: description.unwrap_or_default(),
                permissions: stored_order(perms),
                builtin: true,
            });
        }
        let change = Change {
            caller: None,
            at: self.d.clock.now(),
        };
        let mut recs = Vec::with_capacity(cat.len());
        for r in &cat {
            let previous = stored
                .iter()
                .find(|s| s.name == r.name)
                .map(|s| s.permissions.clone());
            recs.push((
                r.name.clone(),
                change.role_put(&r.name, r.permissions.clone(), previous)?,
            ));
        }
        let first = recs
            .first()
            .map(|(_, d)| d.clone())
            .ok_or(AuthzError::Store)?;
        // Every catalogue role has its record; `first` only satisfies the callback's type.
        let rec = |r: &Role| {
            recs.iter()
                .find(|(n, _)| *n == r.name)
                .map_or_else(|| first.clone(), |(_, d)| d.clone())
        };
        let changed = self
            .d
            .repo
            .sync_builtin_roles(&self.d.org, &cat, &rec)
            .await?;
        self.load_disabled().await?;
        self.rebuild_locked().await;
        Ok(changed)
    }

    async fn load_disabled(&self) -> Res<()> {
        let f = PrincipalFilter {
            org: self.d.org.clone(),
            kind: None,
            include_disabled: true,
        };
        let mut out = BTreeSet::new();
        let mut page = Page::first(PAGE);
        loop {
            let got = self.d.repo.list_principals(&f, page.clone()).await?;
            out.extend(
                got.items
                    .iter()
                    .filter(|p| p.disabled_at.is_some())
                    .map(|p| p.id),
            );
            match got.next {
                Some(next) => page.after = Some(next),
                None => break,
            }
        }
        *self.disabled.write().map_err(|_| poisoned())? = out;
        Ok(())
    }

    /// Refuses a change that would mark the disabled set while its lock is poisoned: the mark
    /// could not be made, so nothing is written (fail closed).
    fn disabled_writable(&self) -> Res<()> {
        if self.disabled.is_poisoned() {
            return Err(poisoned());
        }
        Ok(())
    }

    /// Marks `id` disabled (or not) for [`EnabledOnly`] at once. A poisoned lock is an error,
    /// never recovered: [`EnabledOnly`] then refuses every principal.
    fn mark(&self, id: PrincipalId, disabled: bool) -> Res<()> {
        let mut set = self.disabled.write().map_err(|_| poisoned())?;
        if disabled {
            set.insert(id);
        } else {
            set.remove(&id);
        }
        Ok(())
    }

    /// The one path of every change (design/05 §3.10). Under the identity write lock, `f`
    /// validates, runs the guards, calls [`Self::backlog_ok`] and makes its one write, so a
    /// guard and its write are atomic (RBAC-007). Once `f` has written, the disabled set is
    /// marked, the caches are evicted and then the set is rebuilt, all before this returns
    /// (AUTH-007, RBAC-012). An error from `f` means its change was not written (a bind's
    /// placeholder user may stand, with its record: it grants nothing).
    pub(super) async fn mutate<T>(&self, f: impl AsyncFnOnce() -> Res<(T, After)>) -> Res<T> {
        let _guard = self.lock.lock().await;
        let (out, after) = f().await?;
        let marked = after.mark.map_or(Ok(()), |(id, d)| self.mark(id, d));
        for c in &self.d.caches {
            if let Some(id) = &after.evict_principal {
                c.evict_principal(id);
            }
            if let Some(id) = &after.evict_token {
                c.evict_token(id);
            }
        }
        if after.rebuild {
            self.rebuild_locked().await;
        }
        marked.map(|()| out)
    }

    /// The backlog check every change here makes (design/05 §3.10), for a local-account change
    /// made outside this service (M25d): the same fail-closed rule, so no path creates or
    /// recovers a person while the ledger is behind.
    ///
    /// # Errors
    /// `LedgerBacklog` when the outbox is behind, or the backlog cannot be read.
    pub async fn check_backlog(&self) -> Res<()> {
        self.backlog_ok().await
    }

    /// Refuses a change while the outbox is behind (design/05 §3.10); a read error refuses too.
    async fn backlog_ok(&self) -> Res<()> {
        let b = self.d.outbox.backlog().await?;
        let now = self.d.clock.now();
        let old = b
            .oldest_at
            .is_some_and(|t| now.saturating_sub(BACKLOG_AGE) > t);
        if b.count > BACKLOG_ROWS || old {
            return Err(ServiceError::LedgerBacklog);
        }
        Ok(())
    }

    /// Rebuilds the authorisation set from the store, under the identity write lock so an older
    /// snapshot can never be swapped in after a newer one. On any failure the previous set
    /// stays, an `error` is logged, and handouts are refused until a rebuild succeeds (RBAC-012).
    pub async fn rebuild(&self) {
        let _guard = self.lock.lock().await;
        self.rebuild_locked().await;
    }

    /// [`Self::rebuild`], for a caller that holds the identity write lock.
    async fn rebuild_locked(&self) {
        let ok = match self.d.repo.authz_snapshot(&self.d.org).await {
            Ok(snap) => {
                let revision = self
                    .revision
                    .fetch_add(1, Ordering::SeqCst)
                    .saturating_add(1);
                self.d.authz.rebuild(&ir_of(snap, revision)).is_ok()
            }
            Err(e) => {
                tracing::error!(error = %e, "authorisation snapshot unreadable; the previous set stays");
                false
            }
        };
        self.stale.store(!ok, Ordering::SeqCst);
    }

    /// True while the active set may differ from the stored one.
    fn stale(&self) -> bool {
        self.stale.load(Ordering::SeqCst) || self.d.authz.degraded()
    }

    /// Whether authorisation is degraded, for `Health` (design/05 §3.10): the last rebuild failed,
    /// because the store's snapshot couldn't be read or the engine refused it, so the active set
    /// may differ from the stored one. Cleared by the next successful rebuild.
    pub fn degraded(&self) -> bool {
        self.stale()
    }

    /// A change by `caller`, now.
    fn change<'a>(&self, caller: &'a fort_core::identity::Caller) -> Change<'a> {
        Change {
            caller: Some(caller),
            at: self.d.clock.now(),
        }
    }

    /// The time.
    fn now(&self) -> fort_core::TimestampMs {
        self.d.clock.now()
    }
}

/// What a committed change asks of [`IdentityService::mutate`] once its write is in.
#[derive(Debug, Default)]
pub(super) struct After {
    /// Marks the principal disabled (`true`) or enabled for [`EnabledOnly`].
    pub(super) mark: Option<(PrincipalId, bool)>,
    /// Evicts the principal from every cache.
    pub(super) evict_principal: Option<PrincipalId>,
    /// Evicts the token from every cache.
    pub(super) evict_token: Option<TokenId>,
    /// Rebuilds the authorisation set.
    pub(super) rebuild: bool,
}

impl After {
    /// Nothing written: no follow-up.
    pub(super) fn nothing() -> Self {
        Self::default()
    }

    /// A change to roles, bindings or principals: rebuild.
    pub(super) fn rebuild() -> Self {
        Self {
            rebuild: true,
            ..Self::default()
        }
    }
}

/// The error of a poisoned disabled-set lock.
fn poisoned() -> ServiceError {
    tracing::error!("disabled-principal set lock poisoned; identity change refused");
    ServiceError::Store(StoreError::Io)
}

/// Permissions in the order the stores keep them (by name), so an unchanged built-in role
/// compares equal.
fn stored_order(perms: &[fort_core::identity::Permission]) -> Vec<fort_core::identity::Permission> {
    let mut out = perms.to_vec();
    out.sort_by_key(ToString::to_string);
    out.dedup();
    out
}

/// The authorisation input of a snapshot.
fn ir_of(snap: AuthzSnapshot, revision: u64) -> AuthzIr {
    let roles = snap
        .roles
        .into_iter()
        .map(|r| (r.name, r.permissions.into_iter().collect()))
        .collect();
    let bindings = snap
        .bindings
        .into_iter()
        .map(|b| BindingIr {
            id: b.id,
            subject: match b.subject {
                BindingSubject::Principal {
                    id,
                    kind: PrincipalKind::User | PrincipalKind::LocalUser,
                } => Subject::User(id),
                BindingSubject::Principal {
                    id,
                    kind: PrincipalKind::ServiceAccount,
                } => Subject::ServiceAccount(id),
                BindingSubject::Group(g) => Subject::Group(g),
            },
            role: b.role,
            scope: b.scope,
        })
        .collect();
    AuthzIr {
        revision,
        projects: snap.projects.into_iter().collect(),
        roles,
        bindings,
    }
}

/// A binding at `scope` names a live project, or is global.
fn live(scope: &Scope, projects: &BTreeSet<fort_core::ProjectId>) -> bool {
    match scope {
        Scope::Global => true,
        Scope::Project(p) => projects.contains(p),
    }
}

#[cfg(test)]
mod tests;
