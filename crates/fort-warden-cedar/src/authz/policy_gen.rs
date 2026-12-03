//! Human-authorization policies (design/05 §2.13): one `permit` per binding, whose action list
//! is the role's permissions expanded, plus `builtin:break-glass`. Roles are neither entities
//! nor action groups, so role edits never touch the schema. There are no `forbid` policies;
//! default deny is Cedar's (RBAC-002).

use std::collections::HashSet;

use cedar_policy::{Entity, Policy, PolicyId, PolicySet};
use fort_core::identity::{Permission, Scope};
use fort_warden_policy::PolicyError;
use fort_warden_policy::authz_ir::{AuthzIr, BindingIr, Subject};

use super::schema_gen::{
    NAMESPACE, action_uid, group_uid, project_uid, service_account_uid, system_uid, user_uid,
};
use crate::tools::policy_gen::string_literal;

/// The id of the break-glass policy.
pub(crate) const BREAK_GLASS_ID: &str = "builtin:break-glass";

/// One generated policy: its id and text.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct GeneratedPolicy {
    /// `binding:<id>` or `builtin:break-glass`.
    pub(crate) id: String,
    /// The Cedar text.
    pub(crate) text: String,
}

/// Every policy of `ir`, in binding order, then break-glass.
///
/// A binding to a project missing from `ir.projects` (a deleted project) gives no policy: an
/// absent entity would not stop `Project::"<id>" in Project::"<id>"`, so the binding must not
/// exist in the set (design/05 §2.12, stale bindings match nothing). A project binding grants
/// only the role's project-applicable permissions (RBAC-009); one with none gives no policy.
pub(crate) fn generate(ir: &AuthzIr) -> Result<Vec<GeneratedPolicy>, PolicyError> {
    let mut out = Vec::with_capacity(ir.bindings.len() + 1);
    for b in &ir.bindings {
        if let Some(policy) = binding_policy(ir, b)? {
            out.push(policy);
        }
    }
    out.push(GeneratedPolicy {
        id: BREAK_GLASS_ID.to_owned(),
        text: format!(
            "@id({})\npermit (principal is {NAMESPACE}::BreakGlass, action, resource);",
            string_literal(BREAK_GLASS_ID)
        ),
    });
    Ok(out)
}

fn binding_policy(ir: &AuthzIr, b: &BindingIr) -> Result<Option<GeneratedPolicy>, PolicyError> {
    let perms = ir.roles.get(&b.role).ok_or_else(|| {
        PolicyError::Internal(format!("binding {} names unknown role {}", b.id, b.role))
    })?;
    let resource = match &b.scope {
        Scope::Global => system_uid()?,
        Scope::Project(p) if ir.projects.contains(p) => project_uid(p)?,
        Scope::Project(_) => return Ok(None),
    };
    let granted: Vec<Permission> = perms
        .iter()
        .copied()
        .filter(|p| matches!(b.scope, Scope::Global) || p.resource_kinds().project)
        .collect();
    if granted.is_empty() {
        return Ok(None);
    }
    let principal = match &b.subject {
        Subject::User(id) => format!("principal == {}", user_uid(id)?),
        Subject::ServiceAccount(id) => format!("principal == {}", service_account_uid(id)?),
        Subject::Group(g) => format!("principal in {}", group_uid(g)?),
    };
    let actions = granted
        .into_iter()
        .map(|p| action_uid(p).map(|a| a.to_string()))
        .collect::<Result<Vec<_>, _>>()?
        .join(", ");
    let id = format!("binding:{}", b.id);
    let text = format!(
        "@id({})\n@fort_role({})\npermit (\n  {principal},\n  action in [{actions}],\n  resource in {resource}\n);",
        string_literal(&id),
        string_literal(b.role.as_str()),
    );
    Ok(Some(GeneratedPolicy { id, text }))
}

/// Parses `generated` into one set, each policy under its own id.
pub(crate) fn policy_set(generated: &[GeneratedPolicy]) -> Result<PolicySet, PolicyError> {
    let mut set = PolicySet::new();
    for g in generated {
        let policy = Policy::parse(Some(PolicyId::new(&g.id)), &g.text)
            .map_err(|e| PolicyError::Validation(format!("{}: {e}", g.id)))?;
        set.add(policy)
            .map_err(|e| PolicyError::Validation(format!("{}: {e}", g.id)))?;
    }
    Ok(set)
}

/// `System::"fort"` and every project of `ir` in it.
pub(crate) fn static_entities(ir: &AuthzIr) -> Result<Vec<Entity>, PolicyError> {
    let system = system_uid()?;
    let mut out = vec![Entity::new_no_attrs(system.clone(), HashSet::new())];
    for p in &ir.projects {
        out.push(Entity::new_no_attrs(
            project_uid(p)?,
            HashSet::from([system.clone()]),
        ));
    }
    Ok(out)
}
