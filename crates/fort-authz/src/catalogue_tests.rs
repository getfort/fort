use std::collections::BTreeSet;

use fort_core::identity::{Permission as P, RoleName, Scope};
use fort_warden_policy::authz_ir::{BindingIr, Subject};

use super::*;

fn role(name: &str) -> RoleName {
    RoleName::new(name).unwrap()
}

fn set(perms: &[P]) -> BTreeSet<P> {
    perms.iter().copied().collect()
}

fn strings(items: &[&str]) -> Vec<String> {
    items.iter().map(|s| (*s).to_owned()).collect()
}

#[test]
fn rbac_001_builtin_roles_exact() {
    // contract: RBAC-001 (R-01: design/05 §2.11 and architecture §D, written out)
    use P::*;
    #[rustfmt::skip]
    let expected = [
        ("admin", P::ALL.to_vec()),
        ("operator", vec![
            ProjectsRead, AgentsRead, AgentsCreate, AgentsDelete, AgentsRestart, AgentsStop,
            ToolsRead, ToolsManage, PolicyRead, PolicyApply, ApprovalsRead, ApprovalsDecide,
            LedgerRead, ProvidersRead,
        ]),
        ("approver", vec![
            ApprovalsRead, ApprovalsDecide, AgentsRead, ToolsRead, LedgerRead, ProjectsRead,
        ]),
        ("viewer", vec![
            ProjectsRead, AgentsRead, ToolsRead, PolicyRead, ApprovalsRead, LedgerRead,
            ProvidersRead, IdentitiesRead, SystemRead,
        ]),
    ];
    assert_eq!(BUILTIN_ROLES.len(), expected.len());
    for (name, perms) in expected {
        assert_eq!(builtin_role(&role(name)), Some(set(&perms)), "{name}");
        assert!(is_builtin(name));
    }
    assert_eq!(builtin_role(&role("admin")).unwrap().len(), 23);
    assert_eq!(builtin_role(&role("ledger-auditor")), None);
    assert!(!is_builtin("ledger-auditor"));
}

#[test]
fn rbac_001_builtin_roles_immutable() {
    // contract: RBAC-001 (R-01: PutRole admin / DeleteRole viewer → builtin_role_immutable)
    for (name, _) in BUILTIN_ROLES {
        assert_eq!(
            check_role_change(&role(name)),
            Err(AuthzError::BuiltinRoleImmutable)
        );
        assert_eq!(
            check_role_delete(&role(name), &[]),
            Err(AuthzError::BuiltinRoleImmutable)
        );
        assert_eq!(
            check_custom_role(&role(name), "", &set(&[P::AgentsRead]), 0),
            Err(AuthzError::BuiltinRoleImmutable)
        );
    }
    assert_eq!(check_role_change(&role("auditor")), Ok(()));
}

#[test]
fn rbac_011_custom_role_rules() {
    // contract: RBAC-011 (R-08)
    let parse = |items: &[&str]| parse_permissions(&strings(items));
    let unknown = |s: &str| Err(AuthzError::UnknownPermission(s.to_owned()));
    assert_eq!(parse(&["agents:*", "nope:read"]), unknown("nope:read"));
    assert_eq!(parse(&["nope:*"]), unknown("nope:*"));
    assert_eq!(parse(&["ledger:read", "agents:fly"]), unknown("agents:fly"));
    let agents = parse(&["agents:*"]).unwrap();
    assert_eq!(agents.len(), 5);
    assert!(agents.iter().all(|p| p.as_str().starts_with("agents:")));
    assert_eq!(
        parse(&["ledger:read", "agents:*", "ledger:read"])
            .unwrap()
            .len(),
        6
    );
    assert_eq!(parse(&[]), Err(AuthzError::InvalidRole("no_permissions")));
    let (perms, none, bad) = (
        set(&[P::LedgerRead]),
        BTreeSet::new(),
        AuthzError::InvalidRole,
    );
    #[rustfmt::skip]
    let rows = [
        ("auditor", "reads".to_owned(), &perms, 0, Ok(())),
        ("builtin-x", String::new(), &perms, 0, Err(bad("reserved_name"))),
        ("builtinx", String::new(), &perms, 0, Err(bad("reserved_name"))),
        ("arc-ops", String::new(), &perms, 0, Err(bad("reserved_name"))),
        ("auditor", "é".repeat(257), &perms, 0, Err(bad("description_too_long"))),
        ("auditor", "é".repeat(256), &perms, 0, Ok(())),
        ("auditor", String::new(), &none, 0, Err(bad("no_permissions"))),
        ("auditor", String::new(), &perms, 99, Ok(())),
        ("auditor", String::new(), &perms, 100, Err(AuthzError::TooManyRoles)),
    ];
    for (name, description, perms, existing, want) in rows {
        let got = check_custom_role(&role(name), &description, perms, existing);
        assert_eq!(got, want, "{name} {existing}");
    }
    assert!(role_grants_at_project_scope(&set(&[
        P::SystemRead,
        P::AgentsRead
    ])));
    assert!(!role_grants_at_project_scope(&set(&[
        P::SystemRead,
        P::RolesManage
    ])));
}

#[test]
fn rbac_011_bound_role_not_deletable() {
    // contract: RBAC-011
    let auditor = role("auditor");
    let bound = BindingIr {
        id: "01JA0000000000000000000101".parse().unwrap(),
        subject: Subject::User("01JA0000000000000000000011".parse().unwrap()),
        role: auditor.clone(),
        scope: Scope::Global,
    };
    let other = BindingIr {
        role: role("other"),
        ..bound.clone()
    };
    assert_eq!(
        check_role_delete(&auditor, &[other.clone(), bound]),
        Err(AuthzError::RoleInUse)
    );
    assert_eq!(check_role_delete(&auditor, &[other]), Ok(()));
}
