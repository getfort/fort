//! The built-in roles and the rules for custom roles (design/05 §2.11–§2.12, RBAC-001,
//! RBAC-011). The permission catalogue itself is `fort_core::identity::Permission`.

use std::collections::BTreeSet;

use fort_core::identity::{Permission, RoleName, Scope};
use fort_warden_policy::authz_ir::BindingIr;

use crate::authorizer::AuthzError;

use Permission::{
    AgentsCreate, AgentsDelete, AgentsRead, AgentsRestart, AgentsStop, ApprovalsDecide,
    ApprovalsRead, IdentitiesRead, LedgerRead, PolicyApply, PolicyRead, ProjectsRead,
    ProvidersRead, SystemRead, ToolsManage, ToolsRead,
};

/// At most this many custom roles (§2.12).
pub const MAX_CUSTOM_ROLES: usize = 100;
/// A custom role's description is at most this many characters (§2.12).
pub const MAX_DESCRIPTION_CHARS: usize = 256;

#[rustfmt::skip]
const OPERATOR: &[Permission] = &[
    ProjectsRead, AgentsRead, AgentsCreate, AgentsDelete, AgentsRestart, AgentsStop, ToolsRead,
    ToolsManage, PolicyRead, PolicyApply, ApprovalsRead, ApprovalsDecide, LedgerRead,
    ProvidersRead,
];
#[rustfmt::skip]
const APPROVER: &[Permission] = &[
    ApprovalsRead, ApprovalsDecide, AgentsRead, ToolsRead, LedgerRead, ProjectsRead,
];
#[rustfmt::skip]
const VIEWER: &[Permission] = &[
    ProjectsRead, AgentsRead, ToolsRead, PolicyRead, ApprovalsRead, LedgerRead, ProvidersRead,
    IdentitiesRead, SystemRead,
];

/// The four built-in roles, exactly architecture §D (immutable, undeletable).
pub const BUILTIN_ROLES: [(&str, &[Permission]); 4] = [
    ("admin", &Permission::ALL),
    ("operator", OPERATOR),
    ("approver", APPROVER),
    ("viewer", VIEWER),
];

/// The name of the built-in `admin` role.
pub const ADMIN: &str = "admin";

/// The permissions of the built-in role `name`, if it is one.
pub fn builtin_role(name: &RoleName) -> Option<BTreeSet<Permission>> {
    BUILTIN_ROLES
        .iter()
        .find(|(n, _)| *n == name.as_str())
        .map(|(_, perms)| perms.iter().copied().collect())
}

/// True if `name` is a built-in role.
pub fn is_builtin(name: &str) -> bool {
    BUILTIN_ROLES.iter().any(|(n, _)| *n == name)
}

/// Parses a role's permission list: `resource:*` expands to every catalogue permission of that
/// resource. The first unknown entry, in input order, is `UnknownPermission` naming it
/// (RBAC-011); an empty result is `InvalidRole("no_permissions")`.
pub fn parse_permissions(input: &[String]) -> Result<BTreeSet<Permission>, AuthzError> {
    let mut out = BTreeSet::new();
    for item in input {
        if let Some(resource) = item.strip_suffix(":*") {
            let prefix = format!("{resource}:");
            let expanded: Vec<Permission> = Permission::ALL
                .into_iter()
                .filter(|p| p.as_str().starts_with(&prefix))
                .collect();
            if expanded.is_empty() {
                return Err(AuthzError::UnknownPermission(item.clone()));
            }
            out.extend(expanded);
        } else {
            let p = item
                .parse::<Permission>()
                .map_err(|_| AuthzError::UnknownPermission(item.clone()))?;
            out.insert(p);
        }
    }
    if out.is_empty() {
        return Err(AuthzError::InvalidRole("no_permissions"));
    }
    Ok(out)
}

/// Checks a custom role being put (RBAC-011). `existing_custom` counts the stored custom roles
/// other than `name`, so replacing a role never trips the limit.
pub fn check_custom_role(
    name: &RoleName,
    description: &str,
    perms: &BTreeSet<Permission>,
    existing_custom: usize,
) -> Result<(), AuthzError> {
    check_role_change(name)?;
    if name.as_str().starts_with("builtin") || name.as_str().starts_with("arc-") {
        return Err(AuthzError::InvalidRole("reserved_name"));
    }
    if description.chars().count() > MAX_DESCRIPTION_CHARS {
        return Err(AuthzError::InvalidRole("description_too_long"));
    }
    if perms.is_empty() {
        return Err(AuthzError::InvalidRole("no_permissions"));
    }
    if existing_custom >= MAX_CUSTOM_ROLES {
        return Err(AuthzError::TooManyRoles);
    }
    Ok(())
}

/// `PutRole` and `DeleteRole` refuse a built-in role (RBAC-001).
pub fn check_role_change(name: &RoleName) -> Result<(), AuthzError> {
    if is_builtin(name.as_str()) {
        return Err(AuthzError::BuiltinRoleImmutable);
    }
    Ok(())
}

/// `DeleteRole`: a built-in role, or a custom role any binding still names, is refused
/// (RBAC-011). M07e calls this under its identity write lock; the store's foreign key backs it.
pub fn check_role_delete(name: &RoleName, bindings: &[BindingIr]) -> Result<(), AuthzError> {
    check_role_change(name)?;
    if bindings.iter().any(|b| &b.role == name) {
        return Err(AuthzError::RoleInUse);
    }
    Ok(())
}

/// True if a binding of `perms` at a project scope would grant anything (§2.12,
/// `role_grants_nothing_at_project_scope`): the rule lives in `fort-core`, shared with the CLI.
pub use fort_core::identity::role_grants_at_project_scope;

/// The permissions a binding of `perms` actually grants at `scope`: all of them globally, only
/// the project-applicable ones at a project (RBAC-009). The generated policy grants exactly
/// these, and the escalation guards check only these.
pub fn granted_at(perms: &BTreeSet<Permission>, scope: &Scope) -> BTreeSet<Permission> {
    match scope {
        Scope::Global => perms.clone(),
        Scope::Project(_) => perms
            .iter()
            .copied()
            .filter(|p| p.resource_kinds().project)
            .collect(),
    }
}

#[cfg(test)]
#[path = "catalogue_tests.rs"]
mod tests;
