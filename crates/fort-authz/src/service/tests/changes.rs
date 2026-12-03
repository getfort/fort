//! The write path: one record per change, the backlog, the rebuild, the evictions and the
//! disabled set.

use std::collections::BTreeSet;
use std::sync::atomic::Ordering::SeqCst;
use std::time::Duration;

use fort_core::identity::{
    AuthzTarget, Permission as P, ProjectSet, RoleName, Scope, SlackTeamId, SlackUserId,
};
use fort_store::StoreError;
use fort_store::repos::IdentityRepo;
use fort_store::types::Role;
use fort_testkit::rbac_matrix;

use serde_json::json;

use super::support::{Evicted, Harness, break_glass, build, harness};
use crate::catalogue::builtin_role;
use crate::records::Change;
use crate::service::{ServiceError, SubjectInput};

/// Asserts the rows written since `from` are exactly `want`; returns the new count.
async fn wrote(h: &Harness, from: usize, want: &[&str]) -> usize {
    let got = h.changes_since(from).await;
    assert_eq!(got, want, "outbox rows since {from}");
    from + want.len()
}

fn strs(perms: &[&str]) -> Vec<String> {
    perms.iter().map(|p| (*p).to_owned()).collect()
}

#[tokio::test]
#[allow(clippy::too_many_lines, reason = "one block per change")]
async fn service_rbac_006_change_and_outbox_same_tx() {
    // contract: RBAC-006
    let h = harness().await;
    let (svc, admin, erin) = (&h.svc, h.admin(), h.id("erin"));
    let mut n = wrote(&h, 0, &[]).await;

    let sa = svc.create_service_account(&admin, "deployer", "Deployer");
    let sa = sa.await.unwrap();
    n = wrote(&h, n, &["service_account_created"]).await;
    let t = svc.issue_token(&admin, &sa.id, None, "ci".to_owned());
    let t = t.await.unwrap();
    n = wrote(&h, n, &["token_issued"]).await;
    let revoked = svc.revoke_token(&admin, &t.info.id).await.unwrap();
    assert!(revoked.revoked_at.is_some());
    n = wrote(&h, n, &["token_revoked"]).await;
    // A repeat returns the revoked token with no record (decision 3).
    assert_eq!(svc.revoke_token(&admin, &t.info.id).await, Ok(revoked));
    n = wrote(&h, n, &[]).await;

    let perms = strs(&["ledger:read"]);
    svc.put_role(&admin, "auditor", "", &perms).await.unwrap();
    n = wrote(&h, n, &["role_put"]).await;
    let sa_subject = SubjectInput::ServiceAccount(sa.id);
    let b = svc.bind(&admin, &sa_subject, "auditor", Scope::Global);
    let b = b.await.unwrap();
    n = wrote(&h, n, &["binding_added"]).await;
    svc.unbind(&admin, &b.id).await.unwrap();
    n = wrote(&h, n, &["binding_removed"]).await;
    svc.delete_role(&admin, "auditor").await.unwrap();
    n = wrote(&h, n, &["role_deleted"]).await;
    // An unseen OIDC subject: its placeholder, then the binding, each its own unit.
    let unseen = SubjectInput::Oidc {
        issuer_name: "corp".to_owned(),
        subject: "newcomer".to_owned(),
    };
    svc.bind(&admin, &unseen, "viewer", Scope::Global)
        .await
        .unwrap();
    n = wrote(&h, n, &["principal_created", "binding_added"]).await;

    svc.disable(&admin, &erin).await.unwrap();
    n = wrote(&h, n, &["principal_disabled"]).await;
    svc.enable(&admin, &erin).await.unwrap();
    n = wrote(&h, n, &["principal_enabled"]).await;
    let (team, user) = (SlackTeamId::new("T0FORT"), SlackUserId::new("U0ERIN"));
    let (team, user) = (team.unwrap(), user.unwrap());
    let rec = Change {
        caller: None,
        at: fort_testkit::fixtures::FIXTURE_TIME,
    };
    let rec = rec.principal_enabled(erin, vec![]).unwrap();
    h.store.link_slack(&erin, &team, &user, rec).await.unwrap();
    n += 1;
    svc.unlink_slack(&admin, &erin).await.unwrap();
    n = wrote(&h, n, &["slack_unlinked"]).await;
    svc.delete_service_account(&admin, &sa.id).await.unwrap();
    n = wrote(&h, n, &["service_account_deleted"]).await;
    let boot_sa = svc.create_service_account(&admin, "bootstrap-admin", "");
    let boot_sa = boot_sa.await.unwrap();
    n = wrote(&h, n, &["service_account_created"]).await;
    let bg = break_glass(0);
    svc.issue_token(&bg, &boot_sa.id, None, String::new())
        .await
        .unwrap();
    wrote(&h, n, &["bootstrap_admin_created"]).await;

    // A failed write stores neither the change nor its record.
    let before = h.state().await;
    h.store.fail_next_write(StoreError::Busy);
    let busy = Err(ServiceError::Store(StoreError::Busy));
    assert_eq!(svc.disable(&admin, &erin).await.map(|_| ()), busy);
    h.store.fail_next_write(StoreError::Busy);
    let (as_erin, bob) = (SubjectInput::User(erin), h.caller("bob"));
    let bind = svc.bind(&admin, &as_erin, "viewer", Scope::Global);
    assert_eq!(bind.await.map(|_| ()), busy);
    assert_eq!(h.state().await, before);

    // Each refusal writes nothing and changes nothing.
    let boot = h.id("boot");
    assert_eq!(
        svc.disable(&admin, &boot).await,
        Err(ServiceError::LastAdmin)
    );
    let as_bob = svc.bind(&bob, &as_erin, "admin", Scope::Global);
    assert_eq!(as_bob.await, Err(ServiceError::Escalation));
    let builtin = svc.put_role(&admin, "operator", "", &perms).await;
    assert_eq!(builtin, Err(ServiceError::BuiltinRole));
    let in_use = svc.delete_role(&admin, "ledger-auditor").await;
    let gina = h.binding_of("gina").id;
    assert_eq!(in_use, Err(ServiceError::RoleInUse(vec![gina])));
    assert_eq!(h.state().await, before);
    h.clock.advance(Duration::from_secs(61));
    let late = svc.create_service_account(&admin, "late", "").await;
    assert_eq!(late, Err(ServiceError::LedgerBacklog));
    assert_eq!(h.state().await, before);
}

#[tokio::test]
async fn service_builtin_roles_sync() {
    // contract: RBAC-001
    let mut f = rbac_matrix().unwrap();
    let operator = RoleName::new("operator").unwrap();
    f.roles.push(Role {
        name: operator.clone(),
        description: "Operate agents, tools and policy".to_owned(),
        permissions: vec![P::AgentsRead],
        builtin: true,
    });
    let h = build(f).await;
    assert_eq!(h.svc.start().await, Ok(1));
    let rows = h.outbox().await;
    assert_eq!(rows.len(), 1);
    let (change, row) = &rows[0];
    assert_eq!(change, "role_put");
    assert_eq!(row["name"], "operator");
    assert_eq!(row["previous_permissions"], json!(["agents:read"]));
    let roles = h.store.list_roles(&fort_core::OrgId::default()).await;
    let stored = roles.unwrap().into_iter().find(|r| r.name == operator);
    let stored: BTreeSet<_> = stored.unwrap().permissions.into_iter().collect();
    assert_eq!(Some(stored), builtin_role(&operator));
    // Nothing differs now: a second start writes nothing, nor does a fresh store's.
    assert_eq!(h.svc.start().await, Ok(0));
    assert_eq!(h.outbox().await.len(), 1);
    let fresh = harness().await;
    assert_eq!(fresh.outbox().await.len(), 0);
}

#[tokio::test]
async fn service_rbac_012_rebuild_swaps_and_failure_keeps_set() {
    // contract: RBAC-012
    let h = harness().await;
    let (svc, admin, bob) = (&h.svc, h.admin(), h.caller("bob"));
    let (erin, erin_c, ci, dave) = (h.id("erin"), h.caller("erin"), h.id("ci"), h.id("dave"));
    let global = Scope::Global;
    assert!(!h.authz.holds_at(&erin_c, P::AgentsRead, &global));
    h.bind_user(erin, "viewer", global).await;
    assert!(h.authz.holds_at(&erin_c, P::AgentsRead, &global));
    // bob (operator, not exempt) holds everything ci holds.
    let issue = async |c| {
        svc.issue_token(c, &ci, None, String::new())
            .await
            .map(|_| ())
    };
    assert_eq!(issue(&bob).await, Ok(()));

    // The engine refuses the next set: the change is stored and recorded, the old set answers.
    h.engine.load_fails.store(true, SeqCst);
    let n = h.outbox().await.len();
    let added = h.bind_user(erin, "operator", global).await;
    assert_eq!(h.changes_since(n).await, ["binding_added"]);
    let snap = h.store.authz_snapshot(&fort_core::OrgId::default()).await;
    assert!(snap.unwrap().bindings.contains(&added));
    assert!(h.authz.holds_at(&erin_c, P::AgentsRead, &global));
    assert!(!h.authz.holds_at(&erin_c, P::AgentsCreate, &global));
    // Handouts are refused for anyone not exempt; the global admin still may.
    assert_eq!(issue(&bob).await, Err(ServiceError::Escalation));
    assert_eq!(svc.enable(&bob, &dave).await, Err(ServiceError::Escalation));
    assert_eq!(issue(&admin).await, Ok(()));

    // The next good rebuild swaps the stored set in and lifts the refusal.
    h.engine.load_fails.store(false, SeqCst);
    svc.rebuild().await;
    assert!(h.authz.holds_at(&erin_c, P::AgentsCreate, &global));
    assert_eq!(issue(&bob).await, Ok(()));

    // An unreadable snapshot keeps the set too, and refuses handouts as well.
    h.store.fail_next(StoreError::Busy);
    svc.rebuild().await;
    assert!(!h.authz.degraded());
    assert!(h.authz.holds_at(&erin_c, P::AgentsCreate, &global));
    assert_eq!(issue(&bob).await, Err(ServiceError::Escalation));
}

#[tokio::test]
async fn service_rbac_011_role_validation_writes_nothing() {
    // contract: RBAC-011
    let h = harness().await;
    let (svc, admin) = (&h.svc, h.admin());
    let before = h.state().await;
    let (bad, good) = (strs(&["ledger:frobnicate"]), strs(&["ledger:read"]));
    let unknown = svc.put_role(&admin, "auditor", "", &bad);
    let invalid = ServiceError::Invalid {
        field: "role.permissions",
        reason: "unknown_permission",
    };
    assert_eq!(unknown.await, Err(invalid));
    assert_eq!(h.state().await, before);
    let builtin = svc.put_role(&admin, "viewer", "", &good);
    assert_eq!(builtin.await, Err(ServiceError::BuiltinRole));
    assert_eq!(h.state().await, before);
    let in_use = svc.delete_role(&admin, "ledger-auditor").await;
    let gina = h.binding_of("gina").id;
    assert_eq!(in_use, Err(ServiceError::RoleInUse(vec![gina])));
    assert_eq!(h.state().await, before);
    // A valid custom role passes the same path.
    let ok = svc.put_role(&admin, "auditor", "", &good);
    assert!(ok.await.is_ok());
    assert_eq!(h.changes_since(before.outbox).await, ["role_put"]);
}

#[tokio::test]
async fn service_records_carry_target_roles() {
    // contract: RBAC-008
    let h = harness().await;
    let (svc, admin) = (&h.svc, h.admin());
    let (ci, dave, boot) = (h.id("ci"), h.id("dave"), h.id("boot"));
    svc.issue_token(&admin, &ci, None, String::new())
        .await
        .unwrap();
    // dave is disabled; his last-seen group `sre-oncall` is bound to `approver`.
    svc.enable(&admin, &dave).await.unwrap();
    let rows = h.outbox().await;
    let roles: Vec<_> = rows
        .iter()
        .map(|(c, p)| (c.as_str(), p["target_roles"].clone()))
        .collect();
    assert_eq!(
        roles,
        [
            ("token_issued", json!(["operator"])),
            ("principal_enabled", json!(["approver"]))
        ]
    );
    // bob (operator) cannot mint a token for the admin account: nothing is written.
    let before = h.state().await;
    let bob = h.caller("bob");
    let mint = svc.issue_token(&bob, &boot, None, String::new());
    assert_eq!(mint.await.map(|_| ()), Err(ServiceError::Escalation));
    assert_eq!(h.state().await, before);
}

#[tokio::test]
async fn service_ledger_backlog_refuses_before_writing() {
    let h = harness().await;
    let (svc, admin, erin) = (&h.svc, h.admin(), h.id("erin"));
    for _ in 0..1_001 {
        h.outbox_row().await;
    }
    let before = h.state().await;
    let backlog = Err(ServiceError::LedgerBacklog);
    let create = svc.create_service_account(&admin, "deployer", "").await;
    assert_eq!(create.map(|_| ()), backlog);
    assert_eq!(svc.disable(&admin, &erin).await.map(|_| ()), backlog);
    let (as_erin, bob) = (SubjectInput::User(erin), h.caller("bob"));
    let bind = svc.bind(&admin, &as_erin, "viewer", Scope::Global);
    assert_eq!(bind.await.map(|_| ()), backlog);
    // The guards run first: a refused change is refused for its own reason.
    let as_bob = svc.bind(&bob, &as_erin, "admin", Scope::Global);
    assert_eq!(as_bob.await, Err(ServiceError::Escalation));
    assert_eq!(h.state().await, before);
    // At 1,000 rows a change passes.
    h.drain().await;
    for _ in 0..1_000 {
        h.outbox_row().await;
    }
    assert!(svc.disable(&admin, &erin).await.is_ok());
    // One row older than 60 s refuses too.
    h.drain().await;
    h.outbox_row().await;
    h.clock.advance(Duration::from_secs(61));
    let aged = svc.create_service_account(&admin, "aged", "").await;
    assert_eq!(aged.map(|_| ()), backlog);
}

#[tokio::test]
async fn service_auth_007_evicts_before_return() {
    // contract: AUTH-007
    let h = harness().await;
    let (svc, admin) = (&h.svc, h.admin());
    let (ci, alice) = (h.id("ci"), h.id("alice"));
    let t = svc.issue_token(&admin, &ci, None, String::new());
    let t = t.await.unwrap();
    assert!(h.tokens.verify(&t.token).await.is_ok());
    // Even with every rebuild failing, the evictions are done when each change returns.
    h.engine.load_fails.store(true, SeqCst);
    svc.revoke_token(&admin, &t.info.id).await.unwrap();
    assert_eq!(h.caches.seen(), [Evicted::Token(t.info.id)]);
    assert!(h.tokens.verify(&t.token).await.is_err());
    svc.disable(&admin, &alice).await.unwrap();
    svc.delete_service_account(&admin, &ci).await.unwrap();
    let want = [
        Evicted::Token(t.info.id),
        Evicted::Principal(alice),
        Evicted::Principal(ci),
    ];
    assert_eq!(h.caches.seen(), want);
}

#[tokio::test]
async fn service_disabled_principal_holds_nothing() {
    // contract: AUTH-012
    let h = harness().await;
    let (check, admin) = (h.svc.permission_check(), h.admin());
    let (alice, alice_id, p1) = (h.caller("alice"), h.id("alice"), h.f.sre().unwrap());
    let some = |ps: &[_]| ProjectSet::Some(ps.iter().copied().collect());
    // alice holds `approver` at P1 through her group, in a caller built before the disable.
    let decide = |c| check.check(c, P::ApprovalsDecide, AuthzTarget::Project(p1));
    assert!(decide(&alice));
    assert_eq!(
        check.allowed_projects(&alice, P::ApprovalsRead),
        some(&[p1])
    );
    h.svc.disable(&admin, &alice_id).await.unwrap();
    assert!(!decide(&alice));
    assert_eq!(check.allowed_projects(&alice, P::ApprovalsRead), some(&[]));
    // Her bindings stay: the authoriser alone would still allow her.
    assert!(h.authz.holds_at(&alice, P::ApprovalsDecide, &h.sre()));
    h.svc.enable(&admin, &alice_id).await.unwrap();
    assert!(decide(&alice));
    // start() loaded the stored disabled principals: dave (also `sre-oncall`) holds nothing.
    let dave = h.caller("dave");
    assert!(h.authz.holds_at(&dave, P::ApprovalsDecide, &h.sre()));
    assert!(!decide(&dave));
}

#[tokio::test]
async fn service_poisoned_disabled_set_refuses_changes() {
    let h = harness().await;
    let (svc, admin) = (&h.svc, h.admin());
    let set = svc.disabled.clone();
    let poison = std::thread::spawn(move || {
        let _held = set.write().unwrap();
        panic!("poisons the disabled set");
    });
    assert!(poison.join().is_err());
    let before = h.state().await;
    let io = Err(ServiceError::Store(StoreError::Io));
    assert_eq!(svc.disable(&admin, &h.id("bob")).await.map(|_| ()), io);
    assert_eq!(svc.enable(&admin, &h.id("dave")).await.map(|_| ()), io);
    let delete = svc.delete_service_account(&admin, &h.id("ci")).await;
    assert_eq!(delete.map(|_| ()), io);
    assert_eq!(h.state().await, before);
    // Fail closed: nobody holds anything through the check.
    let check = svc.permission_check();
    assert!(!check.check(&admin, P::SystemAdmin, AuthzTarget::System));
}
