//! A [`Caller`] as the engine's principal, and a scope as the engine's resource (design/05
//! §2.13).

use fort_core::ProjectId;
use fort_core::identity::{Caller, CallerPrincipal, Permission, PrincipalKind, Scope};
use fort_warden_policy::authz_ir::{AuthzPrincipal, AuthzResource};
use ulid::Ulid;

/// The reserved probe project (the nil ULID, which no real project gets). It is always in the
/// loaded set, under System, and no binding to it is accepted (`bind_role`) or loaded
/// (`Authorizer::rebuild`), so a permission held on it is held globally. It answers "holds
/// globally" for project-only permissions, which Cedar's schema does not allow on `System`.
pub const GLOBAL_PROBE: ProjectId = ProjectId::from_ulid(Ulid(0));

/// The engine principal of `caller`: a user keeps the groups of this request's verified token
/// (or proof).
pub fn principal_of(caller: &Caller) -> AuthzPrincipal {
    match caller.principal {
        CallerPrincipal::BreakGlass => AuthzPrincipal::BreakGlass,
        CallerPrincipal::Principal {
            id,
            kind: PrincipalKind::User,
        } => AuthzPrincipal::User {
            id,
            groups: caller.groups.clone(),
        },
        CallerPrincipal::Principal {
            id,
            kind: PrincipalKind::LocalUser,
        } => AuthzPrincipal::User {
            id,
            groups: Vec::new(),
        },
        CallerPrincipal::Principal {
            id,
            kind: PrincipalKind::ServiceAccount,
        } => AuthzPrincipal::ServiceAccount { id },
    }
}

/// The resource that stands for `scope` when asking about `perm`: at global scope `System` if
/// the permission applies to the system, else [`GLOBAL_PROBE`]; a project scope is that project.
pub fn resource_of(perm: Permission, scope: &Scope) -> AuthzResource {
    match scope {
        Scope::Global if perm.resource_kinds().system => AuthzResource::System,
        Scope::Global => AuthzResource::Project(GLOBAL_PROBE),
        Scope::Project(p) => AuthzResource::Project(*p),
    }
}

/// True if `perm` can be asked on `resource` at all (its resource kinds, §2.11).
pub fn applies(perm: Permission, resource: &AuthzResource) -> bool {
    let kinds = perm.resource_kinds();
    match resource {
        AuthzResource::System => kinds.system,
        AuthzResource::Project(_) => kinds.project,
    }
}
