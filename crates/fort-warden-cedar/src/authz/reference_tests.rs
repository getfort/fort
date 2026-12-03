//! R-02: Cedar `authorize` against a set-logic reference over random roles, bindings, groups
//! and requests (RBAC-002).

use std::collections::{BTreeMap, BTreeSet};

use fort_core::identity::{GroupKey, Permission as P, RoleName, Scope};
use fort_core::{PrincipalId, ProjectId};
use fort_warden_policy::authz_ir::{
    AuthzIr, AuthzPrincipal, AuthzRequest, AuthzResource, BindingIr, Subject,
};
use fort_warden_policy::{EngineFailure, PolicyEngine};
use proptest::prelude::*;

use super::tests::{CORP, OTHER, binding, group, id, role};
use crate::CedarEngine;

/// Projects 1–3 are live; project 4 was deleted (its bindings are stale).
const LIVE: u64 = 3;

fn project(n: u64) -> ProjectId {
    id(n)
}

fn groups() -> Vec<GroupKey> {
    vec![
        group(CORP, "a"),
        group(CORP, "b"),
        group(OTHER, "a"),
        group(OTHER, "b"),
    ]
}

fn subject() -> impl Strategy<Value = Subject> {
    prop_oneof![
        (0..3_u64).prop_map(|n| Subject::User(id(40 + n))),
        (0..2_u64).prop_map(|n| Subject::ServiceAccount(id(50 + n))),
        (0..4_usize).prop_map(|n| Subject::Group(groups()[n].clone())),
    ]
}

fn scope() -> impl Strategy<Value = Scope> {
    prop_oneof![
        Just(Scope::Global),
        (1..=4_u64).prop_map(|n| Scope::Project(project(n)))
    ]
}

fn perms() -> impl Strategy<Value = BTreeSet<P>> {
    proptest::sample::subsequence(P::ALL.to_vec(), 1..=8).prop_map(|v| v.into_iter().collect())
}

fn principal() -> impl Strategy<Value = AuthzPrincipal> {
    prop_oneof![
        ((0..3_u64), proptest::sample::subsequence(groups(), 0..=3)).prop_map(|(n, groups)| {
            AuthzPrincipal::User {
                id: id::<PrincipalId>(40 + n),
                groups,
            }
        }),
        (0..2_u64).prop_map(|n| AuthzPrincipal::ServiceAccount { id: id(50 + n) }),
        Just(AuthzPrincipal::BreakGlass),
    ]
}

fn resource() -> impl Strategy<Value = AuthzResource> {
    prop_oneof![
        Just(AuthzResource::System),
        (1..=4_u64).prop_map(|n| AuthzResource::Project(project(n))),
    ]
}

fn ir() -> impl Strategy<Value = AuthzIr> {
    proptest::collection::vec(perms(), 1..=6).prop_flat_map(|role_perms| {
        let n = role_perms.len();
        let roles: BTreeMap<RoleName, BTreeSet<P>> = role_perms
            .into_iter()
            .enumerate()
            .map(|(i, p)| (role(&format!("r{i}")), p))
            .collect();
        proptest::collection::vec((subject(), 0..n, scope()), 0..=12).prop_map(move |bs| {
            let bindings = bs
                .into_iter()
                .enumerate()
                .map(|(i, (s, r, sc))| binding(500 + i as u64, s, &format!("r{r}"), sc))
                .collect();
            AuthzIr {
                revision: 1,
                projects: (1..=LIVE).map(project).collect(),
                roles: roles.clone(),
                bindings,
            }
        })
    })
}

fn subject_matches(s: &Subject, p: &AuthzPrincipal) -> bool {
    match (s, p) {
        (Subject::User(a), AuthzPrincipal::User { id, .. })
        | (Subject::ServiceAccount(a), AuthzPrincipal::ServiceAccount { id }) => a == id,
        (Subject::Group(g), AuthzPrincipal::User { groups, .. }) => groups.contains(g),
        _ => false,
    }
}

/// allowed ⇔ break-glass, or ∃ binding whose subject matches, whose role holds the permission,
/// and whose scope covers the resource: global covers System and every live project; a project
/// scope covers only that project, only while it is live, and only for project permissions.
fn reference(ir: &AuthzIr, r: &AuthzRequest) -> bool {
    if r.principal == AuthzPrincipal::BreakGlass {
        return true;
    }
    ir.bindings.iter().any(|b: &BindingIr| {
        subject_matches(&b.subject, &r.principal)
            && ir.roles[&b.role].contains(&r.permission)
            && match (&b.scope, &r.resource) {
                (Scope::Global, AuthzResource::System) => true,
                (Scope::Global, AuthzResource::Project(p)) => ir.projects.contains(p),
                (Scope::Project(s), AuthzResource::Project(p)) => {
                    s == p && ir.projects.contains(p) && r.permission.resource_kinds().project
                }
                (Scope::Project(_), AuthzResource::System) => false,
            }
    })
}

fn applies(perm: P, r: &AuthzResource) -> bool {
    let kinds = perm.resource_kinds();
    match r {
        AuthzResource::System => kinds.system,
        AuthzResource::Project(_) => kinds.project,
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(200))]

    #[test]
    fn rbac_002_cedar_matches_reference(
        ir in ir(),
        asks in proptest::collection::vec(
            (principal(), proptest::sample::select(P::ALL.to_vec()), resource()),
            1..=12,
        ),
    ) {
        // contract: RBAC-002
        let loaded = CedarEngine.load_authz(&ir).unwrap();
        for (principal, permission, resource) in asks {
            let r = AuthzRequest { principal, permission, resource };
            let v = CedarEngine.authorize(&loaded, &r);
            if applies(permission, &r.resource) {
                prop_assert_eq!(v.error, None);
                prop_assert_eq!(v.is_allowed(), reference(&ir, &r), "{:?}", r);
            } else {
                prop_assert_eq!(v.error, Some(EngineFailure::Request));
                prop_assert!(!v.is_allowed());
            }
        }
    }
}
