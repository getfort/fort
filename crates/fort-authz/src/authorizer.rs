//! [`Authorizer`]: implements the core `PermissionCheck` seam (R78) over the policy engine's
//! human model (design/05 §2.13). Fail closed: an error, an engine failure or a missing set is a
//! deny.

use std::collections::BTreeSet;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, RwLock};

use fort_core::ProjectId;
use fort_core::identity::{AuthzTarget, Caller, Permission, PermissionCheck, ProjectSet, Scope};
use fort_warden_policy::authz_ir::{AuthzIr, AuthzPrincipal, AuthzRequest, AuthzResource};
use fort_warden_policy::{LoadedAuthz, PolicyEngine, PolicyError};

use crate::targets::{GLOBAL_PROBE, applies, principal_of, resource_of};

/// The determining policy of a break-glass allow made without a loaded set.
const BREAK_GLASS: &str = "builtin:break-glass";

/// Why a check was denied.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DenyCause {
    /// No binding grants the permission on the target (RBAC-002, Cedar's default deny).
    NotPermitted,
    /// The engine failed or no set could be loaded; logged at `error`.
    EngineError,
    /// Authorisation is not built yet (M1 skeleton; no longer produced).
    NotImplemented,
}

/// The result of one [`Authorizer::check`].
#[must_use]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AuthzOutcome {
    /// Allowed by these policies (`binding:<id>` or `builtin:break-glass`), sorted.
    Allowed {
        /// The determining policies.
        determining: Vec<String>,
    },
    /// Denied.
    Denied(DenyCause),
}

impl AuthzOutcome {
    /// True only for [`AuthzOutcome::Allowed`].
    pub const fn is_allowed(&self) -> bool {
        matches!(self, Self::Allowed { .. })
    }
}

/// Errors of the identity guards and role rules (M07d), used by the services (M07e).
#[derive(thiserror::Error, Debug, Clone, PartialEq, Eq)]
pub enum AuthzError {
    /// The change would leave no global admin (RBAC-007).
    #[error("last admin")]
    LastAdmin,
    /// The caller would grant powers it does not hold (`PERMISSION_DENIED escalation`, R64).
    #[error("escalation")]
    Escalation,
    /// Not built yet.
    #[error("not implemented: {what}")]
    NotImplemented {
        /// The missing piece.
        what: &'static str,
    },
    /// A role names a permission outside the catalogue (RBAC-011); carries the text.
    #[error("unknown permission: {0}")]
    UnknownPermission(String),
    /// Built-in roles cannot be changed or deleted (RBAC-001).
    #[error("builtin role immutable")]
    BuiltinRoleImmutable,
    /// A custom role or a binding breaks a rule of §2.12 (`reserved_name`,
    /// `description_too_long`, `no_permissions`, `reserved_scope`).
    #[error("invalid role: {0}")]
    InvalidRole(&'static str),
    /// More than 100 custom roles.
    #[error("too many roles")]
    TooManyRoles,
    /// The role is still bound (RBAC-011).
    #[error("role in use")]
    RoleInUse,
    /// The store failed, so the guard could not decide (fail closed).
    #[error("store unavailable")]
    Store,
}

/// One loaded set and the live projects it was built from (the probe excluded).
struct Snapshot {
    loaded: LoadedAuthz,
    projects: BTreeSet<ProjectId>,
}

/// Decides every human and service-account request through the policy engine's
/// `authorize`. Its set is rebuilt and swapped after every identity change (RBAC-012).
pub struct Authorizer {
    engine: Arc<dyn PolicyEngine>,
    current: RwLock<Option<Arc<Snapshot>>>,
    degraded: AtomicBool,
}

impl std::fmt::Debug for Authorizer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Authorizer")
            .field("engine", &self.engine.id())
            .field("degraded", &self.degraded())
            .finish_non_exhaustive()
    }
}

impl Authorizer {
    /// An authoriser over `engine` with no set loaded: until the first [`Self::rebuild`]
    /// succeeds only break-glass is allowed, so a broken install can be repaired (§2.13).
    pub fn new(engine: Arc<dyn PolicyEngine>) -> Self {
        Self {
            engine,
            current: RwLock::new(None),
            degraded: AtomicBool::new(false),
        }
    }

    /// Loads `ir` (plus the probe project) and swaps it in only if loading succeeds. A binding
    /// scoped to the probe is dropped: it would read as global, so, like a binding to a deleted
    /// project, it matches nothing (§2.12). A failed rebuild keeps the previous set, marks the
    /// authoriser degraded and logs at `error` (RBAC-012).
    pub fn rebuild(&self, ir: &AuthzIr) -> Result<(), PolicyError> {
        let mut with_probe = ir.clone();
        with_probe
            .bindings
            .retain(|b| b.scope != Scope::Project(GLOBAL_PROBE));
        with_probe.projects.insert(GLOBAL_PROBE);
        let loaded = match self.engine.load_authz(&with_probe) {
            Ok(loaded) => loaded,
            Err(e) => {
                self.degraded.store(true, Ordering::SeqCst);
                tracing::error!(
                    error = %e,
                    revision = ir.revision,
                    "authorisation rebuild failed; the previous set stays active"
                );
                return Err(e);
            }
        };
        let mut projects = ir.projects.clone();
        projects.remove(&GLOBAL_PROBE);
        let snapshot = Arc::new(Snapshot { loaded, projects });
        let Ok(mut slot) = self.current.write() else {
            self.degraded.store(true, Ordering::SeqCst);
            tracing::error!("authorisation lock poisoned; the set was not swapped");
            return Err(PolicyError::Internal("authorizer lock poisoned".to_owned()));
        };
        *slot = Some(snapshot);
        self.degraded.store(false, Ordering::SeqCst);
        Ok(())
    }

    /// True after a failed rebuild, until one succeeds (for `Health`).
    pub fn degraded(&self) -> bool {
        self.degraded.load(Ordering::SeqCst)
    }

    /// Whether `caller` holds `perm` on `target`. Every evaluation uses one snapshot of the set.
    /// For `AnyProject`, an engine error on any evaluation before an allow is a deny.
    pub fn check(&self, caller: &Caller, perm: Permission, target: AuthzTarget) -> AuthzOutcome {
        let snap = match self.snapshot() {
            Ok(snap) => snap,
            Err(cause) => return AuthzOutcome::Denied(cause),
        };
        let principal = principal_of(caller);
        let at = |r| self.decide(snap.as_deref(), &principal, perm, r);
        match target {
            AuthzTarget::System => at(resource_of(perm, &Scope::Global)),
            AuthzTarget::Project(p) => at(AuthzResource::Project(p)),
            AuthzTarget::AnyProject => {
                let global = at(resource_of(perm, &Scope::Global));
                let not_permitted = AuthzOutcome::Denied(DenyCause::NotPermitted);
                if global != not_permitted || !perm.resource_kinds().project {
                    return global;
                }
                for p in snap.iter().flat_map(|s| s.projects.iter()) {
                    let o = at(AuthzResource::Project(*p));
                    if o != not_permitted {
                        return o;
                    }
                }
                global
            }
        }
    }

    /// The projects on which `caller` holds `perm`: `All` when held globally. Every evaluation
    /// uses one snapshot of the set; an engine error on any of them gives the empty set.
    pub fn allowed_projects(&self, caller: &Caller, perm: Permission) -> ProjectSet {
        let none = ProjectSet::Some(BTreeSet::new());
        let Ok(snap) = self.snapshot() else {
            return none;
        };
        let principal = principal_of(caller);
        let at = |r| self.decide(snap.as_deref(), &principal, perm, r);
        match at(resource_of(perm, &Scope::Global)) {
            AuthzOutcome::Allowed { .. } => return ProjectSet::All,
            AuthzOutcome::Denied(DenyCause::NotPermitted) if perm.resource_kinds().project => {}
            AuthzOutcome::Denied(_) => return none,
        }
        let mut held = BTreeSet::new();
        for p in snap.iter().flat_map(|s| s.projects.iter()) {
            match at(AuthzResource::Project(*p)) {
                AuthzOutcome::Allowed { .. } => held.insert(*p),
                AuthzOutcome::Denied(DenyCause::NotPermitted) => false,
                AuthzOutcome::Denied(_) => return none,
            };
        }
        ProjectSet::Some(held)
    }

    /// Whether `caller` holds `perm` at `scope` (the escalation guards, §3.9). A permission
    /// that cannot apply at the scope is not held.
    pub fn holds_at(&self, caller: &Caller, perm: Permission, scope: &Scope) -> bool {
        self.missing_at(caller, [(perm, *scope)]).is_empty()
    }

    /// The pairs `caller` does not hold, all decided against one snapshot of the set, so a
    /// rebuild in between never lets two revisions together grant what neither does. A
    /// poisoned lock misses every pair (fail closed).
    pub(crate) fn missing_at(
        &self,
        caller: &Caller,
        pairs: impl IntoIterator<Item = (Permission, Scope)>,
    ) -> Vec<(Permission, Scope)> {
        let (snap, p) = (self.snapshot(), principal_of(caller));
        let held = |&(perm, scope): &(Permission, Scope)| {
            snap.as_ref().is_ok_and(|s| {
                let r = resource_of(perm, &scope);
                self.decide(s.as_deref(), &p, perm, r).is_allowed()
            })
        };
        pairs.into_iter().filter(|pair| !held(pair)).collect()
    }

    /// One engine question against `snap`, failing closed.
    fn decide(
        &self,
        snap: Option<&Snapshot>,
        p: &AuthzPrincipal,
        perm: Permission,
        r: AuthzResource,
    ) -> AuthzOutcome {
        match snap {
            _ if !applies(perm, &r) => AuthzOutcome::Denied(DenyCause::NotPermitted),
            Some(s) => self.ask(&s.loaded, p, perm, r),
            // Nothing has ever loaded: break-glass only, so the system can be repaired.
            None if *p == AuthzPrincipal::BreakGlass => AuthzOutcome::Allowed {
                determining: vec![BREAK_GLASS.to_owned()],
            },
            None => AuthzOutcome::Denied(DenyCause::EngineError),
        }
    }

    /// The current set; a poisoned lock is an engine error.
    fn snapshot(&self) -> Result<Option<Arc<Snapshot>>, DenyCause> {
        self.current.read().map(|slot| slot.clone()).map_err(|_| {
            tracing::error!("authorisation lock poisoned; denied");
            DenyCause::EngineError
        })
    }

    /// Asks the engine; any engine error is a deny logged at `error`.
    fn ask(
        &self,
        loaded: &LoadedAuthz,
        p: &AuthzPrincipal,
        perm: Permission,
        r: AuthzResource,
    ) -> AuthzOutcome {
        let request = AuthzRequest {
            principal: p.clone(),
            permission: perm,
            resource: r,
        };
        let verdict = self.engine.authorize(loaded, &request);
        if let Some(failure) = verdict.error {
            tracing::error!(?failure, permission = %perm, "authorisation engine error; denied");
            return AuthzOutcome::Denied(DenyCause::EngineError);
        }
        if verdict.is_allowed() {
            AuthzOutcome::Allowed {
                determining: verdict.determining,
            }
        } else {
            AuthzOutcome::Denied(DenyCause::NotPermitted)
        }
    }
}

impl PermissionCheck for Authorizer {
    fn check(&self, caller: &Caller, perm: Permission, target: AuthzTarget) -> bool {
        Authorizer::check(self, caller, perm, target).is_allowed()
    }

    fn allowed_projects(&self, caller: &Caller, perm: Permission) -> ProjectSet {
        Authorizer::allowed_projects(self, caller, perm)
    }
}

#[cfg(test)]
#[path = "authorizer_tests.rs"]
mod tests;
