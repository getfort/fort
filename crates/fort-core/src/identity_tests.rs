use std::collections::BTreeSet;

use ulid::Ulid;

use super::{
    Permission, ProjectSet, RoleName, Scope, ServiceAccountName, TokenPrefix,
    role_grants_at_project_scope,
};
use crate::ids::ProjectId;

#[test]
fn permission_catalogue_is_the_23_of_design_05() {
    let texts: BTreeSet<&str> = Permission::ALL.iter().map(|p| p.as_str()).collect();
    assert_eq!(texts.len(), 23);
    for p in Permission::ALL {
        assert_eq!(p.to_string().parse::<Permission>().unwrap(), p);
        let json = serde_json::to_string(&p).unwrap();
        assert_eq!(json, format!("\"{}\"", p.as_str()));
        assert_eq!(serde_json::from_str::<Permission>(&json).unwrap(), p);
    }
    assert!("agents:*".parse::<Permission>().is_err());
    assert!(serde_json::from_str::<Permission>("\"Agents:Read\"").is_err());
}

#[test]
fn global_only_permissions_match_design_05_2_11() {
    let global: BTreeSet<&str> = Permission::ALL
        .iter()
        .filter(|p| p.global_only())
        .map(|p| p.as_str())
        .collect();
    let expected = [
        "projects:create",
        "identities:read",
        "identities:manage",
        "roles:manage",
        "system:read",
        "system:admin",
    ];
    assert_eq!(global, expected.into_iter().collect());
    assert!(Permission::LedgerRead.resource_kinds().system);
    assert!(Permission::LedgerRead.resource_kinds().project);
}

#[test]
fn scope_text_form() {
    let id = ProjectId::from_ulid(Ulid::from_parts(1 << 40, u128::MAX));
    let scope = Scope::Project(id);
    assert_eq!(scope.to_string(), format!("project:{id}"));
    assert_eq!(scope.to_string().parse::<Scope>().unwrap(), scope);
    assert_eq!("global".parse::<Scope>().unwrap(), Scope::Global);
    let lower = format!("project:{}", id.to_lowercase());
    for bad in ["", "Global", "project:", "project:x", lower.as_str()] {
        assert!(bad.parse::<Scope>().is_err(), "{bad}");
    }
}

#[test]
fn identity_names_validate() {
    assert!(RoleName::new("approver").is_ok());
    assert!(RoleName::new("a").is_err());
    assert!(RoleName::new("1admin").is_err());
    assert!(ServiceAccountName::new("ci-bot").is_ok());
    assert!(ServiceAccountName::new("a".repeat(64)).is_err());
    assert!(TokenPrefix::new("abcdefgh23").is_ok());
    assert!(TokenPrefix::new("abcdefgh18").is_err());
    assert!(TokenPrefix::new("abcdefgh2").is_err());
}

#[test]
fn project_set_contains() {
    let a = ProjectId::from_ulid(Ulid::from_parts(1, 1));
    let b = ProjectId::from_ulid(Ulid::from_parts(1, 2));
    assert!(ProjectSet::All.contains(&a));
    let some = ProjectSet::Some([a].into_iter().collect());
    assert!(some.contains(&a));
    assert!(!some.contains(&b));
}

#[test]
fn a_role_grants_something_at_a_project_only_through_a_project_permission() {
    let set = |p: &[Permission]| -> BTreeSet<Permission> { p.iter().copied().collect() };
    assert!(role_grants_at_project_scope(&set(&[
        Permission::SystemRead,
        Permission::AgentsRead
    ])));
    // Only global-only permissions (the system's): a project binding grants nothing.
    assert!(!role_grants_at_project_scope(&set(&[
        Permission::SystemRead,
        Permission::RolesManage
    ])));
    assert!(!role_grants_at_project_scope(&set(&[])));
    // It is exactly "some permission is not global-only", for every permission on its own.
    for p in Permission::ALL {
        assert_eq!(
            role_grants_at_project_scope(&set(&[p])),
            !p.global_only(),
            "{p}"
        );
    }
}
