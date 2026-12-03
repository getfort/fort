//! The static Cedar schema for human authorization (design/05 §2.13), generated from the
//! permission catalogue, and the entity ids its policies and requests use.

use std::fmt::Write as _;
use std::str::FromStr;

use cedar_policy::{EntityId, EntityTypeName, EntityUid};
use fort_core::PrincipalId;
use fort_core::ProjectId;
use fort_core::identity::{GroupKey, Permission};
use fort_warden_policy::PolicyError;

/// The human-authorization namespace.
pub(crate) const NAMESPACE: &str = "Fort::Authz";

/// Every principal type an action applies to.
const PRINCIPALS: &str = "[User, ServiceAccount, BreakGlass]";

/// Renders the schema: the six entity types and one action per catalogue permission, whose
/// resources are the permission's resource kinds (§2.11). It changes only with the catalogue.
pub(crate) fn schema_text() -> String {
    let mut out = String::new();
    let _ = writeln!(out, "namespace {NAMESPACE} {{");
    out.push_str("  entity System;\n");
    out.push_str("  entity Project in [System];\n");
    out.push_str("  entity Group;\n");
    out.push_str("  entity User in [Group];\n");
    out.push_str("  entity ServiceAccount;\n");
    out.push_str("  entity BreakGlass;\n");
    for p in Permission::ALL {
        let kinds = p.resource_kinds();
        let resources = match (kinds.project, kinds.system) {
            (true, true) => "[Project, System]",
            (true, false) => "[Project]",
            _ => "[System]",
        };
        let _ = writeln!(
            out,
            "  action \"{p}\" appliesTo {{ principal: {PRINCIPALS}, resource: {resources}, context: {{}} }};"
        );
    }
    out.push_str("}\n");
    out
}

fn uid(kind: &str, id: &str) -> Result<EntityUid, PolicyError> {
    let ty = EntityTypeName::from_str(&format!("{NAMESPACE}::{kind}"))
        .map_err(|e| PolicyError::Internal(e.to_string()))?;
    Ok(EntityUid::from_type_name_and_id(ty, EntityId::new(id)))
}

/// `Action::"<permission>"`.
pub(crate) fn action_uid(p: Permission) -> Result<EntityUid, PolicyError> {
    uid("Action", p.as_str())
}

/// `System::"fort"`, the one system resource.
pub(crate) fn system_uid() -> Result<EntityUid, PolicyError> {
    uid("System", "fort")
}

/// `Project::"<ProjectId>"`.
pub(crate) fn project_uid(id: &ProjectId) -> Result<EntityUid, PolicyError> {
    uid("Project", &id.to_string())
}

/// `Group::"<issuer URL>#<name>"` (RBAC-010: the issuer is part of the key). `%` and `#` in
/// the issuer are percent-encoded, so the first `#` always ends the issuer and two different
/// keys never share an id (an issuer may contain `#`, a name may too).
pub(crate) fn group_uid(g: &GroupKey) -> Result<EntityUid, PolicyError> {
    let issuer = g.issuer.as_str().replace('%', "%25").replace('#', "%23");
    uid("Group", &format!("{issuer}#{}", g.name))
}

/// `User::"<PrincipalId>"`.
pub(crate) fn user_uid(id: &PrincipalId) -> Result<EntityUid, PolicyError> {
    uid("User", &id.to_string())
}

/// `ServiceAccount::"<PrincipalId>"`.
pub(crate) fn service_account_uid(id: &PrincipalId) -> Result<EntityUid, PolicyError> {
    uid("ServiceAccount", &id.to_string())
}

/// `BreakGlass::"local"`.
pub(crate) fn break_glass_uid() -> Result<EntityUid, PolicyError> {
    uid("BreakGlass", "local")
}
