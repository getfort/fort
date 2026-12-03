//! Roles and bindings through the router: the escalation guard of `BindRole` and `PutRole`
//! (RBAC-008), role rules (RBAC-011), issuer-qualified group subjects (RBAC-010), project
//! bindings checked at System (R-07), `ListRoleBindings` filtered by scope (API-004), and page
//! tokens.

use fort_core::OrgId;
use fort_core::identity::{GroupKey, IssuerUrl};
use fort_proto::v1::subject::Kind;
use fort_proto::v1::{self as pb, ErrorCode};
use fort_store::repos::IdentityRepo;
use fort_store::types::{BindingFilter, BindingSubject};
use fort_testkit::fixtures::{CORP, OTHER};
use prost::Message as _;
use tonic::Code;

use super::support::{BG, H, Who, account, bind, bind_req, harness, refused};
use crate::authz::decode::fingerprint;
use crate::pagination::PageCursor;

async fn put_role(
    h: &H,
    who: Who<'_>,
    name: &str,
    perms: &[&str],
) -> Result<pb::PutRoleResponse, tonic::Status> {
    let role = pb::Role {
        name: name.to_owned(),
        permissions: perms.iter().map(|p| (*p).to_owned()).collect(),
        ..pb::Role::default()
    };
    h.call(
        who,
        "PutRole",
        &pb::PutRoleRequest {
            role: Some(role),
            ..Default::default()
        },
    )
    .await
}

async fn put_new_role(
    h: &H,
    name: &str,
    perms: &[&str],
) -> Result<pb::PutRoleResponse, tonic::Status> {
    let role = pb::Role {
        name: name.to_owned(),
        permissions: perms.iter().map(|p| (*p).to_owned()).collect(),
        ..pb::Role::default()
    };
    h.call(
        BG,
        "PutRole",
        &pb::PutRoleRequest {
            role: Some(role),
            create_only: true,
        },
    )
    .await
}

async fn stored(h: &H, name: &str) -> Vec<String> {
    let roles: pb::ListRolesResponse = h
        .call(BG, "ListRoles", &pb::ListRolesRequest {})
        .await
        .unwrap();
    let mut p = roles
        .roles
        .into_iter()
        .find(|r| r.name == name)
        .unwrap()
        .permissions;
    p.sort();
    p
}

#[tokio::test]
async fn auth_008_put_role_create_only_is_atomic_and_never_overwrites() {
    // No listed contract: `PutRole{create_only}` is what the provisioner preset relies on (M25d).
    let h = harness().await;
    // Two creators at once: one creates, one is told the role exists.
    let (a, b) = tokio::join!(
        put_new_role(&h, "local-provisioner", &["ledger:read"]),
        put_new_role(&h, "local-provisioner", &["ledger:read", "policy:read"]),
    );
    let taken = match (a, b) {
        (Ok(_), Err(e)) | (Err(e), Ok(_)) => e,
        other => panic!("exactly one creator wins: {other:?}"),
    };
    assert_eq!(taken.code(), Code::AlreadyExists, "{taken:?}");
    let winner = stored(&h, "local-provisioner").await;
    // A later create-only with other permissions writes nothing, and no outbox row either.
    let before = h.outbox().await.len();
    let e = put_new_role(&h, "local-provisioner", &["projects:read"])
        .await
        .unwrap_err();
    assert_eq!(e.code(), Code::AlreadyExists);
    assert_eq!(stored(&h, "local-provisioner").await, winner);
    assert_eq!(h.outbox().await.len(), before, "nothing written");
    // Without the flag `PutRole` still replaces the role, as before.
    put_role(&h, BG, "local-provisioner", &["projects:read"])
        .await
        .unwrap();
    assert_eq!(stored(&h, "local-provisioner").await, ["projects:read"]);
}

fn user(h: &H, name: &str) -> Kind {
    Kind::UserId(h.id(name).to_string())
}

fn escalation() -> (Code, ErrorCode, String) {
    (
        Code::PermissionDenied,
        ErrorCode::RoleEscalation,
        "escalation".into(),
    )
}

#[tokio::test]
async fn rbac_008_bind_and_put_role_escalation() {
    // contract: RBAC-008
    let h = harness().await;
    put_role(&h, BG, "rm", &["roles:manage"]).await.unwrap();
    bind(&h.w.deps, BG, user(&h, "erin"), "rm", "global").await;
    let before = h.outbox().await.len();
    let req = bind_req(user(&h, "henry"), "admin", "global");
    let st = h
        .call::<pb::BindRoleResponse>(Who::Bearer("erin"), "BindRole", &req)
        .await
        .unwrap_err();
    assert_eq!(refused(&st), escalation());
    let st = put_role(
        &h,
        Who::Bearer("erin"),
        "bigger",
        &["roles:manage", "system:admin"],
    )
    .await
    .unwrap_err();
    assert_eq!(refused(&st), escalation());
    assert_eq!(h.outbox().await.len(), before, "nothing written");
    // What she holds she may hand out.
    put_role(&h, Who::Bearer("erin"), "same", &["roles:manage"])
        .await
        .unwrap();
    bind(
        &h.w.deps,
        Who::Bearer("erin"),
        user(&h, "henry"),
        "same",
        "global",
    )
    .await;
}

#[tokio::test]
#[allow(clippy::too_many_lines, reason = "one sequence of calls, in order")]
async fn rbac_011_role_rules_api() {
    // contract: RBAC-011
    let h = harness().await;
    let st = put_role(&h, BG, "custom", &["nope:never"])
        .await
        .unwrap_err();
    assert_eq!(
        refused(&st),
        (
            Code::InvalidArgument,
            ErrorCode::InvalidRequest,
            "unknown_permission".into()
        )
    );
    let st = put_role(&h, BG, "viewer", &["ledger:read"])
        .await
        .unwrap_err();
    assert_eq!(
        refused(&st),
        (
            Code::FailedPrecondition,
            ErrorCode::BuiltinRole,
            "builtin_role_immutable".into()
        )
    );
    let del = |name: &str| pb::DeleteRoleRequest {
        name: name.to_owned(),
    };
    let st = h
        .call::<pb::DeleteRoleResponse>(BG, "DeleteRole", &del("admin"))
        .await
        .unwrap_err();
    assert_eq!(refused(&st).2, "builtin_role_immutable");
    put_role(&h, BG, "reader", &["ledger:read"]).await.unwrap();
    let a = bind(&h.w.deps, BG, user(&h, "erin"), "reader", "global").await;
    let b = bind(&h.w.deps, BG, user(&h, "henry"), "reader", "global").await;
    let st = h
        .call::<pb::DeleteRoleResponse>(BG, "DeleteRole", &del("reader"))
        .await
        .unwrap_err();
    assert_eq!(
        refused(&st),
        (
            Code::FailedPrecondition,
            ErrorCode::Internal,
            "role_in_use".into()
        )
    );
    let mut ids = [a.id.clone(), b.id.clone()];
    ids.sort();
    assert_eq!(
        st.message(),
        format!("role is still bound by: {}, {}", ids[0], ids[1])
    );
    // 25 bindings: the first 20 by id, then how many more.
    put_role(&h, BG, "many", &["ledger:read"]).await.unwrap();
    let mut ids = Vec::new();
    for n in 0..25 {
        let g = pb::GroupRef {
            issuer_name: "corp".into(),
            name: format!("g{n}"),
        };
        ids.push(
            bind(&h.w.deps, BG, Kind::Group(g), "many", "global")
                .await
                .id,
        );
    }
    ids.sort();
    let st = h
        .call::<pb::DeleteRoleResponse>(BG, "DeleteRole", &del("many"))
        .await
        .unwrap_err();
    let want = format!(
        "role is still bound by: {}, and 5 more",
        ids[..20].join(", ")
    );
    assert_eq!(st.message(), want);
    // Unbound, it goes.
    for id in [a.id.clone(), b.id] {
        let _: pb::UnbindRoleResponse = h
            .call(BG, "UnbindRole", &pb::UnbindRoleRequest { binding_id: id })
            .await
            .unwrap();
    }
    let _: pb::DeleteRoleResponse = h.call(BG, "DeleteRole", &del("reader")).await.unwrap();
}

#[tokio::test]
#[allow(clippy::too_many_lines, reason = "one sequence of calls, in order")]
async fn rbac_010_binding_subject_carries_issuer() {
    // contract: RBAC-010
    let h = harness().await;
    let group = pb::GroupRef {
        issuer_name: "other".into(),
        name: "sre-oncall".into(),
    };
    let b = bind(
        &h.w.deps,
        BG,
        Kind::Group(group.clone()),
        "viewer",
        "global",
    )
    .await;
    assert_eq!(b.subject.unwrap().kind.unwrap(), Kind::Group(group));
    let all = BindingFilter {
        org: OrgId::default(),
        subject: None,
        role: None,
        scope: None,
    };
    let stored = h.w.store.list_bindings(&all).await.unwrap();
    let row = stored.iter().find(|r| r.id.to_string() == b.id).unwrap();
    let key = GroupKey::new(IssuerUrl::new(OTHER).unwrap(), "sre-oncall").unwrap();
    assert_eq!(row.subject, BindingSubject::Group(key));
    // The same name at `corp` is another group: alice's binding names its issuer.
    let listed: pb::ListRoleBindingsResponse = h
        .call(
            BG,
            "ListRoleBindings",
            &pb::ListRoleBindingsRequest::default(),
        )
        .await
        .unwrap();
    let corp = Kind::Group(pb::GroupRef {
        issuer_name: "corp".into(),
        name: "sre-oncall".into(),
    });
    assert!(
        listed
            .bindings
            .iter()
            .any(|b| b.subject.as_ref().and_then(|s| s.kind.clone()) == Some(corp.clone()))
    );
    assert!(stored.iter().any(|r| r.subject
        == BindingSubject::Group(
            GroupKey::new(IssuerUrl::new(CORP).unwrap(), "sre-oncall").unwrap()
        )));
    let unknown = pb::GroupRef {
        issuer_name: "nope".into(),
        name: "sre-oncall".into(),
    };
    let st = h
        .call::<pb::BindRoleResponse>(
            BG,
            "BindRole",
            &bind_req(Kind::Group(unknown), "viewer", "global"),
        )
        .await
        .unwrap_err();
    assert_eq!(
        refused(&st),
        (
            Code::InvalidArgument,
            ErrorCode::InvalidRequest,
            "unknown_issuer".into()
        )
    );
}

#[tokio::test]
async fn identity_project_binding_bind_and_unbind() {
    let h = harness().await;
    let sre = h.sre();
    for who in [Who::Bearer("boot"), BG] {
        let b = bind(&h.w.deps, who, user(&h, "erin"), "viewer", &sre).await;
        assert_eq!(b.scope, sre);
        let req = pb::UnbindRoleRequest { binding_id: b.id };
        let _: pb::UnbindRoleResponse = h.call(who, "UnbindRole", &req).await.unwrap();
    }
    // `roles:manage` alone does not hold `viewer`'s permissions at sre.
    put_role(&h, BG, "rm", &["roles:manage"]).await.unwrap();
    bind(&h.w.deps, BG, user(&h, "erin"), "rm", "global").await;
    let req = bind_req(user(&h, "frank"), "viewer", &sre);
    let st = h
        .call::<pb::BindRoleResponse>(Who::Bearer("erin"), "BindRole", &req)
        .await
        .unwrap_err();
    assert_eq!(refused(&st), escalation());
    // `viewer @ global` has no `roles:manage`; neither has `admin @ project:sre` at System.
    bind(&h.w.deps, BG, user(&h, "carol"), "admin", &sre).await;
    let kept = bind(&h.w.deps, BG, user(&h, "frank"), "viewer", &sre).await;
    for who in ["henry", "carol"] {
        let st = h
            .call::<pb::BindRoleResponse>(Who::Bearer(who), "BindRole", &req)
            .await
            .unwrap_err();
        assert_eq!(refused(&st).0, Code::PermissionDenied, "{who}");
        let d = crate::error::tests::detail_of(&st);
        assert_eq!(d.missing_permissions[0].permission, "roles:manage");
        assert_eq!(d.missing_permissions[0].scope, "global");
        let unbind = pb::UnbindRoleRequest {
            binding_id: kept.id.clone(),
        };
        let st = h
            .call::<pb::UnbindRoleResponse>(Who::Bearer(who), "UnbindRole", &unbind)
            .await
            .unwrap_err();
        assert_eq!(refused(&st).0, Code::PermissionDenied, "{who}");
    }
}

#[tokio::test]
async fn identity_list_bindings_needs_identities_read() {
    // contract: API-004
    let h = harness().await;
    let all = pb::ListRoleBindingsRequest::default();
    // henry (`viewer @ global`) holds `identities:read`: every binding.
    let got: pb::ListRoleBindingsResponse = h
        .call(Who::Bearer("henry"), "ListRoleBindings", &all)
        .await
        .unwrap();
    assert_eq!(got.bindings.len(), 7);
    // erin holds nothing; carol holds `viewer` at support only, and `identities:read` applies
    // to the System: neither sees one binding.
    let sre = pb::ListRoleBindingsRequest {
        project: "sre".into(),
        ..pb::ListRoleBindingsRequest::default()
    };
    for who in ["erin", "carol"] {
        let got: pb::ListRoleBindingsResponse = h
            .call(Who::Bearer(who), "ListRoleBindings", &all)
            .await
            .unwrap();
        assert!(got.bindings.is_empty(), "{who}");
        let st = h
            .call::<pb::ListRoleBindingsResponse>(Who::Bearer(who), "ListRoleBindings", &sre)
            .await
            .unwrap_err();
        assert_eq!(st.code(), Code::PermissionDenied, "{who}");
    }
    let got: pb::ListRoleBindingsResponse = h
        .call(Who::Bearer("henry"), "ListRoleBindings", &sre)
        .await
        .unwrap();
    assert_eq!(got.bindings.len(), 2, "alice's and ci's");
}

#[tokio::test]
#[allow(clippy::too_many_lines, reason = "one sequence of calls, in order")]
async fn identity_page_token_foreign_is_invalid() {
    let h = harness().await;
    let (a, _) = account(&h.w.deps, "robot-a", "").await;
    let (b, _) = account(&h.w.deps, "robot-b", "").await;
    for id in [&a, &b] {
        let req = pb::IssueTokenRequest {
            service_account_id: id.clone(),
            ttl: None,
            description: String::new(),
        };
        let _: pb::IssueTokenResponse = h.call(BG, "IssueToken", &req).await.unwrap();
    }
    let tokens_of = |id: &str, page_token: String| pb::ListTokensRequest {
        principal_id: id.to_owned(),
        page_size: 1,
        page_token,
    };
    let first: pb::ListTokensResponse = h
        .call(BG, "ListTokens", &tokens_of(&a, String::new()))
        .await
        .unwrap();
    let token = first.next_page_token;
    assert!(!token.is_empty());
    let next: pb::ListTokensResponse = h
        .call(BG, "ListTokens", &tokens_of(&a, token.clone()))
        .await
        .unwrap();
    assert_eq!(next.tokens.len(), 1);
    let principals = |page_token: String| pb::ListPrincipalsRequest {
        page_size: 1,
        page_token,
    };
    let fp = fingerprint(
        "fort.v1.ListPrincipalsRequest",
        &principals(String::new()).encode_to_vec(),
    )
    .unwrap();
    let forged = PageCursor {
        method: "/fort.v1.IdentityService/ListPrincipals".into(),
        fingerprint: fp,
        last_key: "not-a-store-token".into(),
    };
    let bfp = fingerprint("fort.v1.ListRoleBindingsRequest", &[]).unwrap();
    let binding = PageCursor {
        method: "/fort.v1.IdentityService/ListRoleBindings".into(),
        fingerprint: bfp,
        last_key: "not-a-binding-id".into(),
    };
    let invalid = (
        Code::InvalidArgument,
        ErrorCode::PageTokenInvalid,
        String::new(),
    );
    for t in ["garbage".to_owned(), token.clone(), forged.encode()] {
        let st = h
            .call::<pb::ListPrincipalsResponse>(BG, "ListPrincipals", &principals(t))
            .await
            .unwrap_err();
        assert_eq!(refused(&st), invalid);
    }
    let st = h
        .call::<pb::ListTokensResponse>(BG, "ListTokens", &tokens_of(&b, token))
        .await
        .unwrap_err();
    assert_eq!(refused(&st), invalid, "another filter's token");
    let req = pb::ListRoleBindingsRequest {
        page_token: binding.encode(),
        ..pb::ListRoleBindingsRequest::default()
    };
    let st = h
        .call::<pb::ListRoleBindingsResponse>(BG, "ListRoleBindings", &req)
        .await
        .unwrap_err();
    assert_eq!(refused(&st), invalid);
    // Bindings page by id, every one once.
    let mut req = pb::ListRoleBindingsRequest {
        page_size: 4,
        ..pb::ListRoleBindingsRequest::default()
    };
    let mut ids = Vec::new();
    loop {
        let got: pb::ListRoleBindingsResponse = h.call(BG, "ListRoleBindings", &req).await.unwrap();
        ids.extend(got.bindings.into_iter().map(|b| b.id));
        if got.next_page_token.is_empty() {
            break;
        }
        req.page_token = got.next_page_token;
    }
    let mut sorted = ids.clone();
    sorted.sort();
    sorted.dedup();
    assert_eq!((ids.len(), ids), (7, sorted));
}
