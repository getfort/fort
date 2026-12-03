use std::collections::BTreeSet;
use std::time::Duration;

use fort_core::identity::{BindingId, Permission as P, PrincipalKind, RoleName, Scope};
use fort_core::{ActorRef, OrgId, TimestampMs};
use fort_store::StoreError;
use fort_store::types::{Binding, BindingSubject};
use fort_testkit::fixtures::{CORP, FIXTURE_TIME};
use fort_testkit::{FakeStore, RbacFixture, rbac_matrix};
use fort_warden_policy::authz_ir::{BindingIr, Subject};

use super::*;
use crate::catalogue::builtin_role;
use crate::tests::fixture::{binding_ir, matrix};

const DAY: Duration = Duration::from_hours(24);
const WITHIN: Duration = Duration::from_hours(30 * 24);

fn admin_binding(n: u128, subject: BindingSubject) -> Binding {
    Binding {
        id: BindingId::from_ulid(ulid::Ulid::from_parts(9, n)),
        org_id: OrgId::default(),
        role: RoleName::new("admin").unwrap(),
        scope: Scope::Global,
        subject,
        created_at: FIXTURE_TIME,
        created_by: ActorRef::system(),
    }
}

fn sre_oncall() -> GroupKey {
    GroupKey::new(CORP.parse().unwrap(), "sre-oncall").unwrap()
}

fn store(f: &RbacFixture) -> FakeStore {
    let s = FakeStore::new();
    s.seed(f).unwrap();
    s
}

fn binding_of(f: &RbacFixture, who: &str) -> BindingId {
    f.get(who).unwrap().bindings[0].id
}

fn id_of(f: &RbacFixture, who: &str) -> PrincipalId {
    f.get(who).unwrap().principal.as_ref().unwrap().id
}

async fn check(s: &FakeStore, change: AdminChange, now: TimestampMs) -> Result<(), AuthzError> {
    last_admin(s, &OrgId::default(), &change, now, WITHIN).await
}

#[tokio::test]
#[allow(clippy::too_many_lines, reason = "one R-06 row per block")]
async fn rbac_007_last_admin() {
    // contract: RBAC-007 (R-06, except the concurrency row, which is M07e's write lock)
    use AdminChange::{DeleteServiceAccount as Delete, Disable, Unbind};
    let f = rbac_matrix().unwrap();
    let now = FIXTURE_TIME.saturating_add(DAY);
    let (boot, alice, ok) = (id_of(&f, "boot"), id_of(&f, "alice"), Ok(()));
    let (boot_b, bob_b) = (binding_of(&f, "boot"), binding_of(&f, "bob"));
    // boot is the sole global admin.
    let s = store(&f);
    let last = Err(AuthzError::LastAdmin);
    assert_eq!(check(&s, Unbind(boot_b), now).await, last);
    assert_eq!(check(&s, Disable(boot), now).await, last);
    assert_eq!(check(&s, Delete(boot), now).await, last);
    // Unbinding a non-admin binding, or disabling a non-admin, is fine.
    assert_eq!(check(&s, Unbind(bob_b), now).await, ok);
    assert_eq!(check(&s, Disable(id_of(&f, "bob")), now).await, ok);

    // A group admin binding counts while a member was seen within 30 days.
    let mut with_group = f.clone();
    let group_binding = admin_binding(1, BindingSubject::Group(sre_oncall()));
    with_group.principals[0]
        .bindings
        .push(group_binding.clone());
    let s = store(&with_group);
    let seen_2d = FIXTURE_TIME.saturating_add(2 * DAY);
    let seen_31d = FIXTURE_TIME.saturating_add(31 * DAY);
    assert_eq!(check(&s, Disable(boot), seen_2d).await, ok);
    assert_eq!(check(&s, Disable(boot), seen_31d).await, last);
    // Removing the group binding, or its only enabled member (alice; dave is disabled), with
    // boot still bound, is fine; with boot gone first, it is the last admin.
    assert_eq!(check(&s, Unbind(group_binding.id), seen_2d).await, ok);
    assert_eq!(check(&s, Disable(alice), seen_2d).await, ok);
    let mut group_only = with_group.clone();
    group_only.principals.iter_mut().for_each(|p| {
        p.bindings
            .retain(|b| b.role.as_str() != "admin" || b.id == group_binding.id);
    });
    let s = store(&group_only);
    assert_eq!(check(&s, Disable(alice), seen_2d).await, last);
    assert_eq!(check(&s, Unbind(group_binding.id), seen_2d).await, last);

    // A second direct admin keeps one.
    let mut two = f.clone();
    let henry = id_of(&f, "henry");
    let kind = PrincipalKind::User;
    two.principals[0].bindings.push(admin_binding(
        2,
        BindingSubject::Principal { id: henry, kind },
    ));
    let s = store(&two);
    assert_eq!(check(&s, Unbind(boot_b), now).await, ok);
    assert_eq!(check(&s, Disable(boot), now).await, ok);

    // A store failure cannot decide: fail closed.
    let s = store(&f);
    s.fail_next(StoreError::Busy);
    assert_eq!(check(&s, Unbind(bob_b), now).await, Err(AuthzError::Store));
}

fn custom(name: &str, perms: &[P]) -> (RoleName, BTreeSet<P>) {
    (
        RoleName::new(name).unwrap(),
        perms.iter().copied().collect(),
    )
}

#[test]
fn rbac_008_bind_and_put_role_escalation() {
    // contract: RBAC-008 (R-07)
    let m = matrix();
    let mut ir = m.ir.clone();
    // "operator with a roles:manage custom role": bob (operator @ global) also gets one.
    let (rm_name, rm) = custom("role-manager", &[P::RolesManage]);
    ir.roles.insert(rm_name.clone(), rm);
    let bob = m.f.get("bob").unwrap();
    let bob_id = bob.principal.as_ref().unwrap().id;
    ir.bindings.push(BindingIr {
        id: "01JA0000000000000000000801".parse().unwrap(),
        subject: Subject::User(bob_id),
        role: rm_name,
        scope: Scope::Global,
    });
    m.authz.rebuild(&ir).unwrap();
    let p1 = Scope::Project(m.f.sre().unwrap());
    let admin = builtin_role(&RoleName::new("admin").unwrap()).unwrap();
    let viewer = builtin_role(&RoleName::new("viewer").unwrap()).unwrap();
    let esc = Err(AuthzError::Escalation);

    assert_eq!(
        bind_role(&m.authz, &bob.caller, &admin, &Scope::Global),
        esc
    );
    // viewer contains the global-only identities:read and system:read, which a P1 binding
    // never grants, so they are not asked of bob (he holds neither).
    assert_eq!(bind_role(&m.authz, &bob.caller, &viewer, &p1), Ok(()));
    // The reserved probe project is no scope, even for a global admin.
    let probe = Scope::Project(crate::targets::GLOBAL_PROBE);
    let boot = m.caller("boot");
    let reserved = Err(AuthzError::InvalidRole("reserved_scope"));
    assert_eq!(bind_role(&m.authz, &boot, &viewer, &probe), reserved);
    assert_eq!(
        bind_role(&m.authz, &bob.caller, &viewer, &Scope::Global),
        esc
    );
    // A mixed role: at P1 only agents:stop is asked; at global, roles:manage too.
    let mixed: BTreeSet<P> = [P::AgentsStop, P::RolesManage].into_iter().collect();
    assert_eq!(bind_role(&m.authz, &bob.caller, &mixed, &p1), Ok(()));
    assert_eq!(
        bind_role(&m.authz, &bob.caller, &mixed, &Scope::Global),
        Ok(())
    );
    let ci = m.caller("ci");
    assert_eq!(bind_role(&m.authz, &ci, &mixed, &p1), Ok(()));
    assert_eq!(bind_role(&m.authz, &ci, &mixed, &Scope::Global), esc);
    // boot (admin) and break-glass bind anything.
    for who in ["boot", "bg"] {
        assert_eq!(
            bind_role(&m.authz, &m.caller(who), &admin, &Scope::Global),
            Ok(()),
            "{who}"
        );
    }
    // PutRole: every added permission held globally.
    let added: BTreeSet<P> = [P::AgentsStop, P::LedgerExport].into_iter().collect();
    assert_eq!(put_role(&m.authz, &bob.caller, &added), esc);
    let held: BTreeSet<P> = [P::AgentsStop, P::LedgerRead].into_iter().collect();
    assert_eq!(put_role(&m.authz, &bob.caller, &held), Ok(()));
    assert_eq!(put_role(&m.authz, &m.caller("boot"), &added), Ok(()));
}

#[test]
#[allow(clippy::too_many_lines, reason = "one R-07b row per block")]
fn rbac_008_issue_token_and_enable_escalation() {
    // contract: RBAC-008 (R-07b)
    let m = matrix();
    let mut ir = m.ir.clone();
    let (ia_name, ia) = custom("identity-admin", &[P::IdentitiesRead, P::IdentitiesManage]);
    ir.roles.insert(ia_name.clone(), ia);
    let erin = m.f.get("erin").unwrap();
    let erin_id = erin.principal.as_ref().unwrap().id;
    let p1 = m.f.sre().unwrap();
    let viewer_sa: PrincipalId = "01JA0000000000000000000777".parse().unwrap();
    for (n, subject, role, scope) in [
        (701, Subject::User(erin_id), ia_name.clone(), Scope::Global),
        (
            702,
            Subject::User(erin_id),
            RoleName::new("viewer").unwrap(),
            Scope::Project(p1),
        ),
        (
            703,
            Subject::ServiceAccount(viewer_sa),
            RoleName::new("viewer").unwrap(),
            Scope::Project(p1),
        ),
    ] {
        ir.bindings.push(BindingIr {
            id: format!("01JA0000000000000000000{n}").parse().unwrap(),
            subject,
            role,
            scope,
        });
    }
    m.authz.rebuild(&ir).unwrap();
    let esc = Err(AuthzError::Escalation);
    let sa = |id| TargetPrincipal {
        id,
        kind: PrincipalKind::ServiceAccount,
        last_groups: vec![],
    };

    // IssueToken{bootstrap-admin} (boot, admin @ global) → escalation.
    let boot = target_grants(
        &ir,
        &sa(m.f.get("boot").unwrap().principal.as_ref().unwrap().id),
    );
    assert_eq!(boot.roles, vec![RoleName::new("admin").unwrap()]);
    assert_eq!(hand_out(&m.authz, &erin.caller, &boot), esc);
    // A service account bound only to viewer @ P1, when erin also holds viewer @ P1 → allowed;
    // its global-only viewer permissions are not part of what it holds there.
    let viewer = target_grants(&ir, &sa(viewer_sa));
    assert!(!viewer.grants.iter().any(|(p, _)| p.global_only()));
    assert_eq!(viewer.roles, vec![RoleName::new("viewer").unwrap()]);
    assert_eq!(hand_out(&m.authz, &erin.caller, &viewer), Ok(()));
    // EnablePrincipal of a user holding admin through a group it was last seen in → escalation.
    let mut with_group_admin = ir.clone();
    with_group_admin.bindings.push(binding_ir(&admin_binding(
        3,
        BindingSubject::Group(sre_oncall()),
    )));
    let dave = TargetPrincipal {
        id: m.f.get("dave").unwrap().principal.as_ref().unwrap().id,
        kind: PrincipalKind::User,
        last_groups: vec![sre_oncall()],
    };
    let dave_grants = target_grants(&with_group_admin, &dave);
    assert!(
        dave_grants
            .grants
            .contains(&(P::SystemAdmin, Scope::Global))
    );
    assert_eq!(
        dave_grants.roles,
        vec![
            RoleName::new("admin").unwrap(),
            RoleName::new("approver").unwrap()
        ]
    );
    assert_eq!(hand_out(&m.authz, &erin.caller, &dave_grants), esc);
    // A system:admin caller, and break-glass, may hand out anything.
    for who in ["boot", "bg"] {
        assert_eq!(hand_out(&m.authz, &m.caller(who), &boot), Ok(()), "{who}");
        assert_eq!(
            hand_out(&m.authz, &m.caller(who), &dave_grants),
            Ok(()),
            "{who}"
        );
    }
    // A binding to a deleted project contributes nothing.
    let mut stale = ir.clone();
    stale.projects.remove(&p1);
    assert!(target_grants(&stale, &sa(viewer_sa)).grants.is_empty());
}

#[test]
fn rbac_008_hand_out_refused_while_degraded() {
    // contract: RBAC-008 (a failed rebuild must not let a stale snapshot understate the target)
    let m = matrix();
    let mut ir = m.ir.clone();
    let (ia_name, ia) = custom("identity-admin", &[P::IdentitiesManage, P::LedgerRead]);
    let (au_name, au) = custom("auditor", &[P::LedgerRead, P::LedgerExport]);
    ir.roles.insert(ia_name.clone(), ia);
    ir.roles.insert(au_name.clone(), au);
    let erin = m.f.get("erin").unwrap();
    let target: PrincipalId = "01JA0000000000000000000778".parse().unwrap();
    for (n, subject, role) in [
        (
            711,
            Subject::User(erin.principal.as_ref().unwrap().id),
            ia_name,
        ),
        (712, Subject::ServiceAccount(target), au_name.clone()),
    ] {
        ir.bindings.push(BindingIr {
            id: format!("01JA0000000000000000000{n}").parse().unwrap(),
            subject,
            role,
            scope: Scope::Global,
        });
    }
    m.authz.rebuild(&ir).unwrap();
    let sa = TargetPrincipal {
        id: target,
        kind: PrincipalKind::ServiceAccount,
        last_groups: vec![],
    };
    // erin lacks ledger:export, which the target holds: refused.
    assert_eq!(
        hand_out(&m.authz, &erin.caller, &target_grants(&ir, &sa)),
        Err(AuthzError::Escalation)
    );
    // ledger:export is removed from the target's role, but the rebuild fails: the active set
    // still grants it, so the narrower stored snapshot must not let erin through.
    let mut narrowed = ir.clone();
    narrowed.revision = 2;
    narrowed
        .roles
        .insert(au_name, BTreeSet::from([P::LedgerRead]));
    m.engine
        .load_fails
        .store(true, std::sync::atomic::Ordering::SeqCst);
    assert!(m.authz.rebuild(&narrowed).is_err());
    let stale = target_grants(&narrowed, &sa);
    assert_eq!(
        hand_out(&m.authz, &erin.caller, &stale),
        Err(AuthzError::Escalation)
    );
    // Exempt callers still may; once a rebuild succeeds, erin may too.
    assert_eq!(hand_out(&m.authz, &m.caller("boot"), &stale), Ok(()));
    m.engine
        .load_fails
        .store(false, std::sync::atomic::Ordering::SeqCst);
    m.authz.rebuild(&narrowed).unwrap();
    assert_eq!(hand_out(&m.authz, &erin.caller, &stale), Ok(()));
}

#[test]
fn rbac_010_local_cannot_assert_groups() {
    // contract: RBAC-010
    use fort_core::identity::{AuthVia, Caller, CallerPrincipal};
    use fort_core::local_auth::{CredentialEpoch, LocalSessionId};
    let m = matrix();
    let id = id_of(&m.f, "alice");
    let caller = Caller {
        principal: CallerPrincipal::Principal {
            id,
            kind: PrincipalKind::LocalUser,
        },
        via: AuthVia::LocalSession {
            session: LocalSessionId::from_ulid(ulid::Ulid(42)),
            credential_epoch: CredentialEpoch::new(1).unwrap(),
        },
        groups: vec![sre_oncall()],
        credential_expires_at: None,
    };
    assert!(
        matches!(crate::targets::principal_of(&caller), fort_warden_policy::authz_ir::AuthzPrincipal::User { groups, .. } if groups.is_empty())
    );
    let ir = matrix().ir;
    let target = TargetPrincipal {
        id,
        kind: PrincipalKind::LocalUser,
        last_groups: vec![sre_oncall()],
    };
    let got = target_grants(&ir, &target);
    assert!(got.grants.is_empty());
    let mut direct = ir;
    direct.bindings.push(BindingIr {
        id: BindingId::from_ulid(ulid::Ulid(999)),
        subject: Subject::User(id),
        role: RoleName::new("viewer").unwrap(),
        scope: Scope::Global,
    });
    assert!(!target_grants(&direct, &target).grants.is_empty());
}
