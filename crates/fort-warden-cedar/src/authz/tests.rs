//! The design/05 §7.4 RBAC matrix through Cedar, and the human model's fail-closed paths.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use fort_core::identity::{BindingId, GroupKey, IssuerUrl, Permission as P, RoleName, Scope};
use fort_core::{PrincipalId, ProjectId};
use fort_warden_policy::authz_ir::{
    AuthzIr, AuthzPrincipal, AuthzRequest, AuthzResource, AuthzVerdict, BindingIr, Subject,
};
use fort_warden_policy::{EngineFailure, LoadedAuthz, PolicyEngine};

use crate::CedarEngine;
use crate::authz::policy_gen::generate;
use crate::authz::schema_gen::group_uid;

pub(crate) const CORP: &str = "https://login.acme.com/realms/acme";
pub(crate) const OTHER: &str = "https://idp.other.example";

/// A ULID-typed id numbered `n` (`n` < 10^22).
pub(crate) fn id<T: std::str::FromStr>(n: u64) -> T
where
    T::Err: std::fmt::Debug,
{
    format!("01JA{n:022}").parse().unwrap()
}

/// The probe project `fort-authz` adds for global-scope checks of project-only permissions.
pub(crate) fn probe() -> ProjectId {
    "00000000000000000000000000".parse().unwrap()
}

pub(crate) fn group(issuer: &str, name: &str) -> GroupKey {
    GroupKey::new(IssuerUrl::new(issuer).unwrap(), name).unwrap()
}

pub(crate) fn role(name: &str) -> RoleName {
    RoleName::new(name).unwrap()
}

/// The four built-in roles, written out per design/05 §2.11.
#[rustfmt::skip]
pub(crate) fn builtin_roles() -> BTreeMap<RoleName, BTreeSet<P>> {
    use P::*;
    BTreeMap::from([
        (role("admin"), P::ALL.into_iter().collect()),
        (role("operator"), BTreeSet::from([
            ProjectsRead, AgentsRead, AgentsCreate, AgentsDelete, AgentsRestart, AgentsStop,
            ToolsRead, ToolsManage, PolicyRead, PolicyApply, ApprovalsRead, ApprovalsDecide,
            LedgerRead, ProvidersRead,
        ])),
        (role("approver"), BTreeSet::from([
            ApprovalsRead, ApprovalsDecide, AgentsRead, ToolsRead, LedgerRead, ProjectsRead,
        ])),
        (role("viewer"), BTreeSet::from([
            ProjectsRead, AgentsRead, ToolsRead, PolicyRead, ApprovalsRead, LedgerRead,
            ProvidersRead, IdentitiesRead, SystemRead,
        ])),
    ])
}

pub(crate) fn binding(n: u64, subject: Subject, role_name: &str, scope: Scope) -> BindingIr {
    BindingIr {
        id: id::<BindingId>(n),
        subject,
        role: role(role_name),
        scope,
    }
}

struct Matrix {
    ir: AuthzIr,
    p1: ProjectId,
    p2: ProjectId,
    who: BTreeMap<&'static str, AuthzPrincipal>,
}

fn user(n: u64, groups: Vec<GroupKey>) -> (PrincipalId, AuthzPrincipal) {
    let id = id::<PrincipalId>(n);
    (id, AuthzPrincipal::User { id, groups })
}

/// The §7.4 fixture; dave (disabled, refused before Cedar) has no row here.
#[allow(clippy::too_many_lines, reason = "one §7.4 principal per line")]
fn matrix() -> Matrix {
    let (p1, p2) = (id::<ProjectId>(1), id::<ProjectId>(2));
    let mut roles = builtin_roles();
    roles.insert(
        role("ledger-auditor"),
        BTreeSet::from([P::LedgerRead, P::LedgerExport]),
    );
    let (_, alice) = user(11, vec![group(CORP, "sre-oncall")]);
    let (bob_id, bob) = user(12, vec![]);
    let (_, carol) = user(13, vec![group(CORP, "support")]);
    let (ci_id, boot_id) = (id::<PrincipalId>(14), id::<PrincipalId>(15));
    let (_, erin) = user(17, vec![]);
    let (_, frank) = user(18, vec![group(OTHER, "sre-oncall")]);
    let (_, gina) = user(19, vec![group(CORP, "audit")]);
    let (henry_id, henry) = user(20, vec![]);
    let (corp, sa) = (|n| Subject::Group(group(CORP, n)), Subject::ServiceAccount);
    #[rustfmt::skip]
    let bindings = vec![
        binding(101, corp("sre-oncall"), "approver", Scope::Project(p1)),
        binding(102, Subject::User(bob_id), "operator", Scope::Global),
        binding(103, corp("support"), "viewer", Scope::Project(p2)),
        binding(104, sa(ci_id), "operator", Scope::Project(p1)),
        binding(105, sa(boot_id), "admin", Scope::Global),
        binding(109, corp("audit"), "ledger-auditor", Scope::Global),
        binding(110, Subject::User(henry_id), "viewer", Scope::Global),
    ];
    let who = BTreeMap::from([
        ("alice", alice),
        ("bob", bob),
        ("carol", carol),
        ("ci", AuthzPrincipal::ServiceAccount { id: ci_id }),
        ("boot", AuthzPrincipal::ServiceAccount { id: boot_id }),
        ("erin", erin),
        ("frank", frank),
        ("gina", gina),
        ("henry", henry),
        ("bg", AuthzPrincipal::BreakGlass),
    ]);
    let ir = AuthzIr {
        revision: 1,
        projects: BTreeSet::from([p1, p2, probe()]),
        roles,
        bindings,
    };
    Matrix { ir, p1, p2, who }
}

fn load(ir: &AuthzIr) -> LoadedAuthz {
    CedarEngine.load_authz(ir).unwrap()
}

fn ask(l: &LoadedAuthz, p: &AuthzPrincipal, perm: P, r: AuthzResource) -> AuthzVerdict {
    CedarEngine.authorize(
        l,
        &AuthzRequest {
            principal: p.clone(),
            permission: perm,
            resource: r,
        },
    )
}

fn binding_id(n: u64) -> String {
    format!("binding:{}", id::<BindingId>(n))
}

#[test]
fn rbac_002_matrix() {
    // contract: RBAC-002
    let m = matrix();
    let l = load(&m.ir);
    let (sys, p1, p2) = (
        AuthzResource::System,
        AuthzResource::Project(m.p1),
        AuthzResource::Project(m.p2),
    );
    // (row, principal, permission, resource, the determining binding of an allow)
    let rows: [(u32, &str, P, AuthzResource, Option<u64>); 25] = [
        (1, "alice", P::ApprovalsDecide, p1, Some(101)),
        (2, "alice", P::ApprovalsDecide, p2, None),
        (3, "alice", P::AgentsStop, p1, None),
        (4, "alice", P::PolicyRead, p1, None),
        (5, "bob", P::AgentsCreate, p2, Some(102)),
        (6, "bob", P::LedgerExport, p1, None),
        (7, "bob", P::RolesManage, sys, None),
        (8, "bob", P::SystemAdmin, sys, None),
        (9, "bob", P::PolicyApply, sys, Some(102)),
        (10, "carol", P::AgentsRead, p2, Some(103)),
        (11, "carol", P::AgentsRead, p1, None),
        (12, "carol", P::IdentitiesRead, sys, None),
        (13, "ci", P::PolicyApply, p1, Some(104)),
        (14, "ci", P::PolicyApply, sys, None),
        (15, "ci", P::ApprovalsDecide, p1, Some(104)),
        (16, "boot", P::RolesManage, sys, Some(105)),
        (18, "erin", P::AgentsRead, p1, None),
        (20, "frank", P::ApprovalsRead, p1, None),
        (21, "gina", P::LedgerExport, sys, Some(109)),
        (22, "gina", P::LedgerExport, p1, Some(109)),
        (23, "gina", P::AgentsRead, p1, None),
        (24, "henry", P::IdentitiesRead, sys, Some(110)),
        (25, "henry", P::IdentitiesManage, sys, None),
        (26, "henry", P::ProvidersRead, p2, Some(110)),
        (27, "bg", P::SystemAdmin, sys, None),
    ];
    for (row, who, perm, res, allow) in rows {
        let v = ask(&l, &m.who[who], perm, res);
        assert_eq!(v.error, None, "row {row}");
        if who == "bg" {
            assert!(v.is_allowed(), "row {row}");
            assert_eq!(
                v.determining,
                vec!["builtin:break-glass".to_owned()],
                "row {row}"
            );
            continue;
        }
        assert_eq!(
            v.is_allowed(),
            allow.is_some(),
            "row {row}: {who} {perm} {res:?}"
        );
        let expected: Vec<String> = allow.into_iter().map(binding_id).collect();
        assert_eq!(v.determining, expected, "row {row}");
    }
}

#[test]
fn rbac_004_project_binding_stays_in_project() {
    // contract: RBAC-004
    let m = matrix();
    let l = load(&m.ir);
    let alice = &m.who["alice"];
    assert!(ask(&l, alice, P::ApprovalsDecide, AuthzResource::Project(m.p1)).is_allowed());
    assert!(!ask(&l, alice, P::ApprovalsDecide, AuthzResource::Project(m.p2)).is_allowed());
    let ci = &m.who["ci"];
    assert!(ask(&l, ci, P::AgentsCreate, AuthzResource::Project(m.p1)).is_allowed());
    assert!(!ask(&l, ci, P::AgentsCreate, AuthzResource::Project(m.p2)).is_allowed());
    // A project binding never reaches the probe, so it never counts as holding globally; a
    // global binding does.
    let probe = AuthzResource::Project(probe());
    assert!(!ask(&l, alice, P::ApprovalsDecide, probe).is_allowed());
    assert!(!ask(&l, ci, P::AgentsCreate, probe).is_allowed());
    assert!(ask(&l, &m.who["bob"], P::AgentsCreate, probe).is_allowed());
    // An unknown project is not in System, so even a global binding does not reach it.
    let unknown = AuthzResource::Project(id::<ProjectId>(77));
    assert!(!ask(&l, &m.who["bob"], P::AgentsRead, unknown).is_allowed());
}

#[test]
fn rbac_004_stale_project_binding_matches_nothing() {
    // contract: RBAC-004
    let mut m = matrix();
    let gone = id::<ProjectId>(99);
    let stale = binding(199, Subject::User(id(17)), "operator", Scope::Project(gone));
    m.ir.bindings.push(stale);
    let text: String = generate(&m.ir)
        .unwrap()
        .into_iter()
        .map(|g| g.text)
        .collect();
    assert!(!text.contains(&binding_id(199)));
    let l = load(&m.ir);
    let erin = &m.who["erin"];
    assert!(!ask(&l, erin, P::AgentsRead, AuthzResource::Project(gone)).is_allowed());
    assert!(!ask(&l, erin, P::AgentsRead, AuthzResource::Project(m.p1)).is_allowed());
}

#[test]
fn rbac_009_global_only_never_at_project_scope() {
    // contract: RBAC-009
    let mut m = matrix();
    let global_only: BTreeSet<P> = P::ALL.into_iter().filter(|p| p.global_only()).collect();
    assert_eq!(global_only.len(), 6);
    let mut perms = global_only.clone();
    perms.insert(P::AgentsRead);
    m.ir.roles.insert(role("mixed"), perms);
    let mixed = binding(201, Subject::User(id(17)), "mixed", Scope::Project(m.p1));
    m.ir.bindings.push(mixed);
    let policy = generate(&m.ir)
        .unwrap()
        .into_iter()
        .find(|g| g.id == binding_id(201))
        .unwrap();
    for p in &global_only {
        assert!(!policy.text.contains(&format!("\"{p}\"")), "{p}");
    }
    let l = load(&m.ir);
    let erin = &m.who["erin"];
    for p in global_only {
        assert!(!ask(&l, erin, p, AuthzResource::System).is_allowed(), "{p}");
    }
    assert!(ask(&l, erin, P::AgentsRead, AuthzResource::Project(m.p1)).is_allowed());
    // matrix #12: carol's viewer @ P2 does not grant identities:read.
    let carol = &m.who["carol"];
    assert!(!ask(&l, carol, P::IdentitiesRead, AuthzResource::System).is_allowed());
}

#[test]
fn rbac_010_group_keyed_by_issuer() {
    // contract: RBAC-010
    let m = matrix();
    let l = load(&m.ir);
    let p1 = AuthzResource::Project(m.p1);
    // matrix #20: the same group name from another issuer does not match.
    assert!(!ask(&l, &m.who["frank"], P::ApprovalsRead, p1).is_allowed());
    let (_, corp_member) = user(30, vec![group(CORP, "sre-oncall")]);
    assert!(ask(&l, &corp_member, P::ApprovalsRead, p1).is_allowed());
    // A name that would collide without the issuer prefix does not either.
    let (_, odd) = user(
        31,
        vec![group(OTHER, "sre-oncall"), group(CORP, "sre-oncall#x")],
    );
    assert!(!ask(&l, &odd, P::ApprovalsRead, p1).is_allowed());
}

#[test]
fn rbac_010_group_ids_never_collide() {
    // contract: RBAC-010 (an issuer containing `#` cannot borrow another issuer's group)
    let mut m = matrix();
    let bound = group("https://idp.example#tenant", "admins");
    let lookalike = group("https://idp.example", "tenant#admins");
    let percent = group("https://idp.example%23tenant", "admins");
    for (a, b) in [
        (&bound, &lookalike),
        (&bound, &percent),
        (&lookalike, &percent),
    ] {
        assert_ne!(group_uid(a).unwrap(), group_uid(b).unwrap());
    }
    let admins = binding(401, Subject::Group(bound.clone()), "admin", Scope::Global);
    m.ir.bindings.push(admins);
    let l = load(&m.ir);
    let (_, member) = user(40, vec![bound]);
    assert!(ask(&l, &member, P::SystemAdmin, AuthzResource::System).is_allowed());
    for other in [lookalike, percent] {
        let (_, outsider) = user(41, vec![other]);
        assert!(!ask(&l, &outsider, P::SystemAdmin, AuthzResource::System).is_allowed());
    }
}

#[test]
fn stp_004_rbac() {
    // contract: STP-004
    let m = matrix();
    let l = load(&m.ir);
    let p1 = AuthzResource::Project(m.p1);
    let global = AuthzResource::Project(probe());
    let (bob, ci, alice) = (&m.who["bob"], &m.who["ci"], &m.who["alice"]);
    // StopAgent: agents:stop on the agent's project.
    assert!(ask(&l, bob, P::AgentsStop, p1).is_allowed());
    assert!(ask(&l, ci, P::AgentsStop, p1).is_allowed());
    assert!(!ask(&l, alice, P::AgentsStop, p1).is_allowed());
    // StopAll: agents:stop at global scope, asked on the probe (a project-only permission).
    assert!(ask(&l, bob, P::AgentsStop, global).is_allowed());
    assert!(!ask(&l, ci, P::AgentsStop, global).is_allowed());
    assert!(ask(&l, &m.who["bg"], P::AgentsStop, global).is_allowed());
    // Asking it on System is a request error, so the authorizer must never do that.
    let on_system = ask(&l, bob, P::AgentsStop, AuthzResource::System);
    assert_eq!(on_system.error, Some(EngineFailure::Request));
    assert!(!on_system.is_allowed());
    // ReleaseAgent / ReleaseAll: system:admin on System.
    assert!(ask(&l, &m.who["boot"], P::SystemAdmin, AuthzResource::System).is_allowed());
    assert!(!ask(&l, bob, P::SystemAdmin, AuthzResource::System).is_allowed());
}

#[test]
fn rbac_002_cedar_errors_fail_closed() {
    // contract: RBAC-002
    let m = matrix();
    let wrong = LoadedAuthz::new(CedarEngine.id(), 1, Arc::new(7_u8));
    let v = ask(&wrong, &m.who["bg"], P::SystemAdmin, AuthzResource::System);
    assert_eq!(v.error, Some(EngineFailure::Internal));
    assert!(!v.is_allowed());
    // A binding to a role the snapshot does not have fails the load (RBAC-012 keeps the old set).
    let mut bad = m.ir.clone();
    bad.bindings
        .push(binding(300, Subject::User(id(17)), "nope", Scope::Global));
    assert!(CedarEngine.load_authz(&bad).is_err());
}
