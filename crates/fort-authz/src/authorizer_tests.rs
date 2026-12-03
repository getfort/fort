use std::collections::BTreeSet;
use std::sync::atomic::Ordering;

use fort_core::identity::{AuthzTarget, Permission as P, ProjectSet};
use fort_warden_policy::authz_ir::{BindingIr, Subject};

use super::*;
use crate::tests::engine::SetEngine;
use crate::tests::fixture::matrix;

const BG: &str = "builtin:break-glass";

#[test]
fn rbac_012_failed_rebuild_keeps_previous() {
    // contract: RBAC-012 (R-09)
    let m = matrix();
    let p2 = AuthzTarget::Project(m.f.support().unwrap());
    let bob = m.caller("bob");
    assert!(m.authz.check(&bob, P::AgentsCreate, p2).is_allowed());
    assert!(!m.authz.degraded());

    let mut without_bob = m.ir.clone();
    without_bob.revision = 2;
    let bob_binding = m.f.get("bob").unwrap().bindings[0].id;
    without_bob.bindings.retain(|b| b.id != bob_binding);
    m.engine.load_fails.store(true, Ordering::SeqCst);
    assert!(m.authz.rebuild(&without_bob).is_err());
    assert!(m.authz.degraded());
    // The previous set still decides.
    assert!(m.authz.check(&bob, P::AgentsCreate, p2).is_allowed());

    m.engine.load_fails.store(false, Ordering::SeqCst);
    m.authz.rebuild(&without_bob).unwrap();
    assert!(!m.authz.degraded());
    assert_eq!(
        m.authz.check(&bob, P::AgentsCreate, p2),
        AuthzOutcome::Denied(DenyCause::NotPermitted)
    );
}

#[test]
fn rbac_002_engine_error_denies() {
    // contract: RBAC-002 (a runtime engine error denies everyone, break-glass included)
    let m = matrix();
    m.engine.authorize_fails.store(true, Ordering::SeqCst);
    for who in ["bob", "boot", "bg"] {
        for target in [AuthzTarget::System, AuthzTarget::AnyProject] {
            assert_eq!(
                m.authz.check(&m.caller(who), P::PolicyRead, target),
                AuthzOutcome::Denied(DenyCause::EngineError),
                "{who}"
            );
        }
        assert_eq!(
            m.authz.allowed_projects(&m.caller(who), P::AgentsRead),
            ProjectSet::Some(BTreeSet::new())
        );
    }
}

#[test]
fn rbac_002_one_failed_evaluation_denies_aggregates() {
    // contract: RBAC-002 (PermissionCheck: any error is false / the empty set)
    let m = matrix();
    let (p1, p2) = (m.f.sre().unwrap(), m.f.support().unwrap());
    let set_fault = |r: Option<AuthzResource>| *m.engine.fault_on.lock().unwrap() = r;
    // The global evaluation fails: nothing a later project allows may count.
    set_fault(Some(AuthzResource::Project(GLOBAL_PROBE)));
    let alice = m.caller("alice");
    assert_eq!(
        m.authz
            .check(&alice, P::ApprovalsDecide, AuthzTarget::AnyProject),
        AuthzOutcome::Denied(DenyCause::EngineError)
    );
    assert_eq!(
        m.authz.allowed_projects(&alice, P::ApprovalsDecide),
        ProjectSet::Some(BTreeSet::new())
    );
    // One project fails: carol's P2 allow does not survive an error on P1.
    set_fault(Some(AuthzResource::Project(p1)));
    let carol = m.caller("carol");
    assert_eq!(
        m.authz
            .check(&carol, P::AgentsRead, AuthzTarget::AnyProject),
        AuthzOutcome::Denied(DenyCause::EngineError)
    );
    assert_eq!(
        m.authz.allowed_projects(&carol, P::AgentsRead),
        ProjectSet::Some(BTreeSet::new())
    );
    // Without the fault both answer normally.
    set_fault(None);
    assert!(
        m.authz
            .check(&carol, P::AgentsRead, AuthzTarget::AnyProject)
            .is_allowed()
    );
    assert_eq!(
        m.authz.allowed_projects(&carol, P::AgentsRead),
        ProjectSet::Some(BTreeSet::from([p2]))
    );
}

#[test]
fn rbac_004_filtering_uses_one_snapshot() {
    // contract: RBAC-004 (a rebuild during filtering never mixes two revisions)
    let m = matrix();
    let (p1, p2) = (m.f.sre().unwrap(), m.f.support().unwrap());
    let erin = m.f.get("erin").unwrap();
    let viewer_at = |p| {
        let mut ir = m.ir.clone();
        ir.bindings.push(BindingIr {
            id: "01JA0000000000000000000601".parse().unwrap(),
            subject: Subject::User(erin.principal.as_ref().unwrap().id),
            role: "viewer".parse().unwrap(),
            scope: Scope::Project(p),
        });
        ir
    };
    let (only_p1, only_p2) = (viewer_at(p1), viewer_at(p2));
    let authz = Arc::new(Authorizer::new(m.engine.clone()));
    authz.rebuild(&only_p1).unwrap();
    // While P1 is being decided, the set is swapped for one that grants P2 only.
    let swap = Arc::clone(&authz);
    let run: crate::tests::engine::Hook = Box::new(move || swap.rebuild(&only_p2).unwrap());
    *m.engine.on_authorize.lock().unwrap() = Some((AuthzResource::Project(p1), run));
    let held = |a: &Authorizer| a.allowed_projects(&erin.caller, P::AgentsRead);
    assert_eq!(held(&authz), ProjectSet::Some(BTreeSet::from([p1])));
    assert_eq!(held(&authz), ProjectSet::Some(BTreeSet::from([p2])));
}

#[test]
fn rbac_004_probe_scoped_binding_matches_nothing() {
    // contract: RBAC-004 (a binding to the reserved probe id never reads as global)
    let m = matrix();
    let erin = m.f.get("erin").unwrap();
    let mut ir = m.ir.clone();
    ir.bindings.push(BindingIr {
        id: "01JA0000000000000000000602".parse().unwrap(),
        subject: Subject::User(erin.principal.as_ref().unwrap().id),
        role: "operator".parse().unwrap(),
        scope: Scope::Project(GLOBAL_PROBE),
    });
    m.authz.rebuild(&ir).unwrap();
    let ok = |perm, t| m.authz.check(&erin.caller, perm, t).is_allowed();
    assert!(!ok(P::AgentsStop, AuthzTarget::System));
    assert!(!ok(P::AgentsRead, AuthzTarget::AnyProject));
    let held = m.authz.allowed_projects(&erin.caller, P::AgentsRead);
    assert_eq!(held, ProjectSet::Some(BTreeSet::new()));
    assert!(
        !m.authz
            .holds_at(&erin.caller, P::AgentsCreate, &Scope::Global)
    );
}

#[test]
fn rbac_002_break_glass_when_nothing_loaded() {
    // contract: RBAC-002 (§2.13: no set has ever loaded → break-glass only)
    let m = matrix();
    let engine = SetEngine::shared();
    engine.load_fails.store(true, Ordering::SeqCst);
    let authz = Authorizer::new(engine);
    assert!(authz.rebuild(&m.ir).is_err());
    assert!(authz.degraded());
    let p1 = AuthzTarget::Project(m.f.sre().unwrap());
    for target in [AuthzTarget::System, p1, AuthzTarget::AnyProject] {
        assert_eq!(
            authz.check(&m.caller("bg"), P::SystemAdmin, AuthzTarget::System),
            AuthzOutcome::Allowed {
                determining: vec![BG.to_owned()]
            }
        );
        assert_eq!(
            authz.check(&m.caller("boot"), P::PolicyRead, target),
            AuthzOutcome::Denied(DenyCause::EngineError)
        );
    }
    assert!(authz.check(&m.caller("bg"), P::AgentsStop, p1).is_allowed());
    assert_eq!(
        authz.allowed_projects(&m.caller("bg"), P::AgentsRead),
        ProjectSet::All
    );
    assert_eq!(
        authz.allowed_projects(&m.caller("boot"), P::AgentsRead),
        ProjectSet::Some(BTreeSet::new())
    );
}

#[test]
fn rbac_004_any_project_and_allowed_projects() {
    // contract: RBAC-004
    let m = matrix();
    let (p1, p2) = (m.f.sre().unwrap(), m.f.support().unwrap());
    let ok = |who, perm, t| m.authz.check(&m.caller(who), perm, t).is_allowed();
    let held = |who, perm| m.authz.allowed_projects(&m.caller(who), perm);
    let (any, some) = (AuthzTarget::AnyProject, |s: &[_]| {
        ProjectSet::Some(s.iter().copied().collect())
    });
    assert!(ok("alice", P::ApprovalsDecide, any));
    assert_eq!(held("alice", P::ApprovalsDecide), some(&[p1]));
    assert!(!ok("alice", P::ApprovalsDecide, AuthzTarget::Project(p2)));
    assert_eq!(held("bob", P::AgentsRead), ProjectSet::All);
    assert!(!ok("erin", P::AgentsRead, any));
    assert_eq!(held("erin", P::AgentsRead), some(&[]));
    // A global-only permission: only a global binding counts, never a project one.
    assert!(!ok("carol", P::IdentitiesRead, any));
    assert!(ok("henry", P::IdentitiesRead, any));
    // A permission asked where it cannot apply is a plain deny, never sent to the engine.
    let boot = m.authz.check(
        &m.caller("boot"),
        P::IdentitiesRead,
        AuthzTarget::Project(p1),
    );
    assert_eq!(boot, AuthzOutcome::Denied(DenyCause::NotPermitted));
    let ci = m.caller("ci");
    assert!(m.authz.holds_at(&ci, P::AgentsCreate, &Scope::Project(p1)));
    assert!(!m.authz.holds_at(&ci, P::AgentsCreate, &Scope::Global));
}

#[test]
fn stp_004_stop_all_through_authorizer() {
    // contract: STP-004 (StopAll = agents:stop at global scope; ReleaseAll = system:admin)
    let m = matrix();
    let check = |who: &str, perm| m.authz.check(&m.caller(who), perm, AuthzTarget::System);
    // agents:stop is project-only: the System target is asked on the probe, which the set
    // engine (like Cedar's schema) would refuse on System itself.
    assert!(check("bob", P::AgentsStop).is_allowed());
    assert!(check("boot", P::AgentsStop).is_allowed());
    assert!(check("bg", P::AgentsStop).is_allowed());
    assert!(!check("ci", P::AgentsStop).is_allowed());
    assert!(!check("alice", P::AgentsStop).is_allowed());
    let p1 = AuthzTarget::Project(m.f.sre().unwrap());
    assert!(
        m.authz
            .check(&m.caller("ci"), P::AgentsStop, p1)
            .is_allowed()
    );
    assert!(check("boot", P::SystemAdmin).is_allowed());
    assert!(!check("bob", P::SystemAdmin).is_allowed());
}
