//! The engine-neutral input and call of human authorization (design/05 §2.6): built by
//! `fort-authz` from `IdentityRepo::authz_snapshot`, decided by [`crate::PolicyEngine::authorize`].

use std::collections::{BTreeMap, BTreeSet};

use fort_core::identity::{BindingId, Permission, RoleName, Scope};
use fort_core::ids::GroupKey;
use fort_core::{EngineId, PrincipalId, ProjectId};

use crate::engine::EngineFailure;

/// Every role and binding, as one immutable snapshot.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuthzIr {
    /// Increments on every identity change.
    pub revision: u64,
    /// The known projects.
    pub projects: BTreeSet<ProjectId>,
    /// Built-in and custom roles.
    pub roles: BTreeMap<RoleName, BTreeSet<Permission>>,
    /// Sorted by id.
    pub bindings: Vec<BindingIr>,
}

/// One role binding.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BindingIr {
    /// Its id.
    pub id: BindingId,
    /// Who it binds.
    pub subject: Subject,
    /// The role.
    pub role: RoleName,
    /// Where it applies.
    pub scope: Scope,
}

/// The subject of a binding.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Subject {
    /// A human.
    User(PrincipalId),
    /// A service account.
    ServiceAccount(PrincipalId),
    /// An IdP group.
    Group(GroupKey),
}

/// One authorization question.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuthzRequest {
    /// Who asks.
    pub principal: AuthzPrincipal,
    /// For what.
    pub permission: Permission,
    /// On what.
    pub resource: AuthzResource,
}

/// The caller as the engine sees it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AuthzPrincipal {
    /// A human with their current groups.
    User {
        /// The principal.
        id: PrincipalId,
        /// Their IdP groups.
        groups: Vec<GroupKey>,
    },
    /// A service account.
    ServiceAccount {
        /// The principal.
        id: PrincipalId,
    },
    /// The break-glass admin.
    BreakGlass,
}

/// What a request is about.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AuthzResource {
    /// The whole system.
    System,
    /// One project.
    Project(ProjectId),
}

/// The engine's answer; `error` set ⇒ `allowed` is false (fail closed).
#[derive(Clone, Debug, PartialEq, Eq)]
#[must_use]
pub struct AuthzVerdict {
    /// Whether the request is allowed.
    pub allowed: bool,
    /// `binding:<id>` or `builtin:break-glass`, sorted.
    pub determining: Vec<String>,
    /// The deciding engine.
    pub engine: EngineId,
    /// Set when the engine failed.
    pub error: Option<EngineFailure>,
}

impl AuthzVerdict {
    /// True only if allowed and the engine did not fail: callers decide on this, never on
    /// `allowed` alone.
    pub fn is_allowed(&self) -> bool {
        self.allowed && self.error.is_none()
    }

    /// A refusal because the engine failed.
    pub fn error(engine: EngineId, failure: EngineFailure) -> Self {
        Self {
            allowed: false,
            determining: Vec::new(),
            engine,
            error: Some(failure),
        }
    }
}
