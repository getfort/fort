//! The checks that run under the identity write lock: last admin, the break-glass records,
//! repeats and the binding limit.

use fort_core::identity::{AuthVia, Caller, CallerPrincipal, IssuerName, Scope};
use fort_core::ledger::Actor;
use fort_store::StoreError;
use fort_store::repos::LedgerOutboxRepo;
use serde_json::{Value, json};

use super::support::{at_capacity, break_glass, capacity_binding, harness, harness_with};
use crate::service::{ServiceError, SubjectInput};

#[tokio::test]
async fn service_rbac_007_concurrent_unbinds_one_succeeds() {
    // contract: RBAC-007
    let h = harness().await;
    let admin = h.admin();
    let henry = h.bind_user(h.id("henry"), "admin", Scope::Global).await;
    let boot = h.binding_of("boot");
    // Each unbind yields between its guard and its write: only the lock keeps them apart.
    let (a, b) = tokio::join!(
        h.svc.unbind(&admin, &boot.id),
        h.svc.unbind(&admin, &henry.id)
    );
    let mut got = [a, b];
    got.sort_by_key(Result::is_err);
    assert_eq!(got, [Ok(()), Err(ServiceError::LastAdmin)]);
    let n = h.outbox().await;
    let removed = n.iter().filter(|(c, _)| c == "binding_removed").count();
    assert_eq!(removed, 1);
}

/// The record of the last outbox row: `(change, payload, actor)`.
async fn last_row(h: &super::support::Harness) -> (String, Value, Actor) {
    let rows = h.store.pending(100_000).await.unwrap();
    let row = rows.last().unwrap();
    let body = serde_json::to_value(row.draft.body()).unwrap();
    let payload = body["payload"].clone();
    let change = payload["change"].as_str().unwrap().to_owned();
    (change, payload, row.draft.actor().clone())
}

#[tokio::test]
async fn service_break_glass_admin_issued_records_peer_uid() {
    // SPA-409: the record of a break-glass issue names the admin socket peer.
    let h = harness().await;
    let (svc, admin) = (&h.svc, h.admin());
    let create = async |name| svc.create_service_account(&admin, name, "").await.unwrap();
    let recover = create("break-glass-20261104t100000z").await;
    let bootstrap = create("bootstrap-admin").await;
    let n = h.outbox().await.len();

    let bg = break_glass(1000);
    let t = svc.issue_token(&bg, &recover.id, None, String::new());
    let t = t.await.unwrap();
    assert_eq!(h.changes_since(n).await, ["break_glass_admin_issued"]);
    let (_, row, actor) = last_row(&h).await;
    assert_eq!(row["peer_uid"], 1000);
    assert_eq!(row["by"], "break-glass:1000");
    assert_eq!(row["token_id"], json!(t.info.id));
    assert_eq!(row["principal_id"], json!(recover.id));
    assert_eq!(row["expires_at_ms"], json!(t.info.expires_at));
    assert_eq!(actor, Actor::BreakGlass { uid: 1000 });

    let t = svc.issue_token(&bg, &bootstrap.id, None, String::new());
    let t = t.await.unwrap();
    assert_eq!(h.changes_since(n + 1).await, ["bootstrap_admin_created"]);
    let (_, row, actor) = last_row(&h).await;
    assert_eq!(row["by"], "break-glass:1000");
    assert_eq!(row["token_id"], json!(t.info.id));
    assert_eq!(actor, Actor::System {});

    // A user holding `system:admin`, issuing for either name, writes `token_issued`.
    h.bind_user(h.id("erin"), "admin", Scope::Global).await;
    let erin = h.caller("erin");
    let n = h.outbox().await.len();
    for id in [recover.id, bootstrap.id] {
        let t = svc.issue_token(&erin, &id, None, String::new());
        t.await.unwrap();
    }
    let issued = ["token_issued", "token_issued"];
    assert_eq!(h.changes_since(n).await, issued);
}

#[tokio::test]
async fn service_break_glass_without_peer_uid_refuses() {
    // A break-glass caller that did not come through the admin socket has no uid: nothing is
    // issued or recorded, and no uid (root least of all) is assumed.
    let h = harness().await;
    let admin = h.admin();
    let recover = h
        .svc
        .create_service_account(&admin, "break-glass-20261104t100000z", "")
        .await
        .unwrap();
    let no_uid = Caller {
        principal: CallerPrincipal::BreakGlass,
        via: AuthVia::Oidc {
            issuer: IssuerName::new("corp").unwrap(),
        },
        groups: vec![],
        credential_expires_at: None,
    };
    let before = h.state().await;
    let io = Err(ServiceError::Store(StoreError::Io));
    let issue = h.svc.issue_token(&no_uid, &recover.id, None, String::new());
    assert_eq!(issue.await.map(|_| ()), io);
    let create = h.svc.create_service_account(&no_uid, "other", "").await;
    assert_eq!(create.map(|_| ()), io);
    assert_eq!(h.svc.disable(&no_uid, &h.id("erin")).await.map(|_| ()), io);
    assert_eq!(h.state().await, before);
}

fn group(name: &str) -> SubjectInput {
    SubjectInput::Group {
        issuer_name: "corp".to_owned(),
        name: name.to_owned(),
    }
}

fn unseen() -> SubjectInput {
    SubjectInput::Oidc {
        issuer_name: "corp".to_owned(),
        subject: "unseen".to_owned(),
    }
}

#[tokio::test]
async fn service_bind_repeat_at_capacity_returns_existing() {
    let h = harness_with(at_capacity()).await;
    let (svc, admin) = (&h.svc, h.admin());
    let before = h.state().await;
    let global = Scope::Global;
    let repeat = svc.bind(&admin, &group("g42"), "viewer", global).await;
    assert_eq!(repeat.map(|b| b.id), Ok(capacity_binding(42)));
    assert_eq!(h.state().await, before);
    let new = svc.bind(&admin, &group("g10000"), "viewer", global).await;
    assert_eq!(new, Err(ServiceError::Precondition("binding_limit")));
    assert_eq!(h.state().await, before);
}

#[tokio::test]
async fn service_refused_bind_to_new_oidc_subject_writes_nothing() {
    let h = harness().await;
    let (svc, admin, global) = (&h.svc, h.admin(), Scope::Global);
    let manage = vec!["roles:manage".to_owned()];
    svc.put_role(&admin, "role-manager", "", &manage)
        .await
        .unwrap();
    h.bind_user(h.id("erin"), "role-manager", global).await;
    let erin = h.caller("erin");
    let before = h.state().await;
    let up = svc.bind(&erin, &unseen(), "admin", global).await;
    assert_eq!(up, Err(ServiceError::Escalation));
    let no_role = svc.bind(&admin, &unseen(), "no-such-role", global).await;
    assert_eq!(no_role, Err(ServiceError::NotFound));
    let elsewhere = SubjectInput::Oidc {
        issuer_name: "nowhere".to_owned(),
        subject: "unseen".to_owned(),
    };
    let unknown = ServiceError::Invalid {
        field: "binding.subject.oidc.issuer_name",
        reason: "unknown_issuer",
    };
    let bad = svc.bind(&admin, &elsewhere, "viewer", global).await;
    assert_eq!(bad, Err(unknown));
    assert_eq!(h.state().await, before);

    let full = harness_with(at_capacity()).await;
    let before = full.state().await;
    let limit = full
        .svc
        .bind(&full.admin(), &unseen(), "viewer", global)
        .await;
    assert_eq!(limit, Err(ServiceError::Precondition("binding_limit")));
    assert_eq!(full.state().await, before);
}

/// A snapshot the store can't read leaves the previous set active and reports authorisation
/// degraded through the service, though the engine itself never failed (design/05 §3.10); the
/// next successful rebuild clears it.
#[tokio::test]
async fn service_unreadable_snapshot_reports_degraded() {
    // contract: RBAC-012
    let h = harness().await;
    assert!(!h.svc.degraded());
    h.store.fail_next(StoreError::Busy);
    h.svc.rebuild().await;
    assert!(!h.authz.degraded(), "the engine was never asked");
    assert!(h.svc.degraded());
    h.svc.rebuild().await;
    assert!(!h.svc.degraded());
}

async fn provision_local_admin(h: &super::support::Harness) -> fort_core::PrincipalId {
    use fort_core::{ActorRef, Clock, OrgId, PrincipalId};
    use fort_store::repos::LocalAccountRepo;
    use fort_store::types::{NewLocalAccount, PhcHash};
    use std::time::Duration;
    let id = PrincipalId::from_ulid(ulid::Ulid::from_parts(42, 1));
    let now = h.clock.now();
    h.store
        .provision_local(&NewLocalAccount {
            id,
            org_id: OrgId::default(),
            username: "local-admin".parse().unwrap(),
            person: Some("local-admin@example.com".parse().unwrap()),
            display: "Local admin".to_owned(),
            phc_hash: PhcHash("$argon2id$comparison".to_owned()),
            pepper_id: "local-password".to_owned(),
            expires_at: now.saturating_add(Duration::from_hours(24)),
            bindings: vec![],
            bootstrap_group_seen_after: None,
            created_by: ActorRef::break_glass(0),
            now,
        })
        .await
        .unwrap();
    id
}

#[tokio::test]
async fn rbac_007_local_admin_counts() {
    // contract: RBAC-007, RBAC-010
    use fort_core::OrgId;
    use fort_core::identity::PrincipalKind;
    use fort_store::repos::{IdentityRepo, LocalAccountRepo};
    use fort_store::types::BindingSubject;
    let h = harness().await;
    let id = provision_local_admin(&h).await;
    let root = break_glass(0);
    let local = h
        .svc
        .bind(&root, &SubjectInput::User(id), "admin", Scope::Global)
        .await
        .unwrap();
    assert_eq!(
        local.subject,
        BindingSubject::Principal {
            id,
            kind: PrincipalKind::LocalUser
        }
    );
    h.svc.unbind(&root, &h.binding_of("boot").id).await.unwrap();
    let before = h.state().await;
    let account = h.store.get_local(&OrgId::default(), &id).await.unwrap();
    assert_eq!(
        h.svc.disable(&root, &id).await,
        Err(ServiceError::LastAdmin)
    );
    assert_eq!(h.state().await, before);
    assert_eq!(
        h.store.get_local(&OrgId::default(), &id).await.unwrap(),
        account
    );
    assert!(
        h.store
            .get_principal(&id)
            .await
            .unwrap()
            .unwrap()
            .disabled_at
            .is_none()
    );
    // An existing, recently observed OIDC group holder still protects the installation.
    h.svc
        .bind(&root, &group("sre-oncall"), "admin", Scope::Global)
        .await
        .unwrap();
    assert!(
        h.svc
            .disable(&root, &id)
            .await
            .unwrap()
            .disabled_at
            .is_some()
    );
}
