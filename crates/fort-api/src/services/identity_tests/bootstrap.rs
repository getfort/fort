//! `fort up`'s bootstrap and `fort admin recover`, as `fort-cli` calls them over the admin
//! socket (`ops/up/admin.rs`), with their records (AUTH-013); and `WhoAmI`'s stale bindings.

use std::time::Duration;

use fort_core::Clock as _;
use fort_proto::v1::subject::Kind;
use fort_proto::v1::{self as pb, ErrorCode};
use fort_testkit::RbacFixture;
use tonic::Code;

use super::support::{BG, H, Who, bind_req, harness, refused};
use crate::convert::common::ts;

const DAY: Duration = Duration::from_hours(24);

fn day() -> prost_types::Duration {
    prost_types::Duration {
        seconds: 24 * 3600,
        nanos: 0,
    }
}

/// Every binding, page by page, as `SocketAdmin::global_admin_bindings` reads them.
async fn all_bindings(h: &H, who: Who<'_>) -> Vec<pb::RoleBinding> {
    let mut out = Vec::new();
    let mut page_token = String::new();
    loop {
        let req = pb::ListRoleBindingsRequest {
            page_token,
            ..pb::ListRoleBindingsRequest::default()
        };
        let got: pb::ListRoleBindingsResponse =
            h.call(who, "ListRoleBindings", &req).await.unwrap();
        out.extend(got.bindings);
        if got.next_page_token.is_empty() {
            return out;
        }
        page_token = got.next_page_token;
    }
}

/// `CreateServiceAccount`, `BindRole{admin, global}` and `IssueToken{24 h}` as `who`: the
/// account's id and the token.
pub(super) async fn admin_account(
    h: &H,
    who: Who<'_>,
    name: &str,
) -> (String, pb::IssueTokenResponse) {
    let create = pb::CreateServiceAccountRequest {
        name: name.to_owned(),
        display: name.to_owned(),
    };
    let got: pb::CreateServiceAccountResponse =
        h.call(who, "CreateServiceAccount", &create).await.unwrap();
    let id = got.principal.unwrap().id;
    let bind = bind_req(Kind::ServiceAccountId(id.clone()), "admin", "global");
    let _: pb::BindRoleResponse = h.call(who, "BindRole", &bind).await.unwrap();
    let issue = pb::IssueTokenRequest {
        service_account_id: id.clone(),
        ttl: Some(day()),
        description: "fort up".into(),
    };
    (id, h.call(who, "IssueToken", &issue).await.unwrap())
}

#[tokio::test]
#[allow(clippy::too_many_lines, reason = "one sequence of calls, in order")]
async fn fort_up_bootstrap_sequence_over_admin_socket() {
    let h = harness().await;
    let bindings = all_bindings(&h, BG).await;
    assert!(
        bindings
            .iter()
            .any(|b| b.role == "admin" && b.scope == "global")
    );
    let mut req = pb::ListPrincipalsRequest::default();
    let mut principals = Vec::new();
    loop {
        let got: pb::ListPrincipalsResponse = h.call(BG, "ListPrincipals", &req).await.unwrap();
        principals.extend(got.principals);
        if got.next_page_token.is_empty() {
            break;
        }
        req.page_token = got.next_page_token;
    }
    assert!(principals.iter().any(|p| p.name == "boot" && !p.disabled));
    // The account, once: a second create is ALREADY_EXISTS.
    let create = pb::CreateServiceAccountRequest {
        name: "bootstrap-admin".into(),
        display: "bootstrap-admin".into(),
    };
    let got: pb::CreateServiceAccountResponse =
        h.call(BG, "CreateServiceAccount", &create).await.unwrap();
    let id = got.principal.unwrap().id;
    let st = h
        .call::<pb::CreateServiceAccountResponse>(BG, "CreateServiceAccount", &create)
        .await
        .unwrap_err();
    assert_eq!(
        refused(&st),
        (Code::AlreadyExists, ErrorCode::AlreadyExists, String::new())
    );
    // A repeated bind returns the same binding.
    let bind = bind_req(Kind::ServiceAccountId(id.clone()), "admin", "global");
    let first: pb::BindRoleResponse = h.call(BG, "BindRole", &bind).await.unwrap();
    let again: pb::BindRoleResponse = h.call(BG, "BindRole", &bind).await.unwrap();
    assert_eq!(first.binding.unwrap().id, again.binding.unwrap().id);
    let issue = pb::IssueTokenRequest {
        service_account_id: id.clone(),
        ttl: Some(day()),
        description: "fort up".into(),
    };
    let issued: pb::IssueTokenResponse = h.call(BG, "IssueToken", &issue).await.unwrap();
    let info = issued.info.unwrap();
    let expires = h.clock.now().saturating_add(DAY);
    assert_eq!(info.expires_time, Some(ts(expires)));
    assert!(
        h.outbox()
            .await
            .iter()
            .any(|(c, _)| c == "bootstrap_admin_created")
    );
    let list = pb::ListTokensRequest {
        principal_id: id.clone(),
        ..pb::ListTokensRequest::default()
    };
    let listed: pb::ListTokensResponse = h.call(BG, "ListTokens", &list).await.unwrap();
    assert_eq!(
        listed.tokens.iter().map(|t| &t.id).collect::<Vec<_>>(),
        [&info.id]
    );
    let unknown = pb::RevokeTokenRequest {
        token_id: "01JB8Z5Q3W4X6Y7Z8A9BCDEF99".into(),
    };
    let st = h
        .call::<pb::RevokeTokenResponse>(BG, "RevokeToken", &unknown)
        .await
        .unwrap_err();
    assert_eq!(st.code(), Code::NotFound);
    // The token authenticates and holds `admin`.
    let me: pb::WhoAmIResponse = h
        .call(Who::Bearer(&issued.token), "WhoAmI", &pb::WhoAmIRequest {})
        .await
        .unwrap();
    assert_eq!(me.principal.unwrap().id, id);
    let admin = pb::EffectivePermission {
        permission: "system:admin".into(),
        scope: "global".into(),
    };
    assert!(me.effective_permissions.contains(&admin));
    let roles: pb::ListRolesResponse = h
        .call(
            Who::Bearer(&issued.token),
            "ListRoles",
            &pb::ListRolesRequest {},
        )
        .await
        .unwrap();
    assert!(roles.roles.iter().any(|r| r.name == "admin" && r.builtin));
}

#[tokio::test]
async fn identity_admin_recover_over_admin_socket() {
    // contract: AUTH-013
    let h = harness().await;
    let name = format!("break-glass-{}", h.clock.now().as_millis());
    let (id, issued) = admin_account(&h, Who::Socket(1000), &name).await;
    assert!(!issued.token.is_empty());
    let rows = h.outbox().await;
    let (_, rec) = rows
        .iter()
        .find(|(c, _)| c == "break_glass_admin_issued")
        .unwrap();
    assert_eq!(rec["peer_uid"], 1000);
    assert_eq!(rec["by"], "break-glass:1000");
    assert_eq!(rec["principal_id"], id.as_str());
    for change in ["service_account_created", "binding_added"] {
        let (_, rec) = rows.iter().find(|(c, _)| c == change).unwrap();
        assert_eq!(rec["by"], "break-glass:1000", "{change}");
    }
    assert!(
        !rows
            .iter()
            .any(|(c, _)| c == "token_issued" || c == "bootstrap_admin_created")
    );
}

#[tokio::test]
async fn identity_who_am_i_stale_binding() {
    let h = harness().await;
    // sre is deleted; alice's group binding to it is kept, and matches nothing.
    let mut sre =
        h.f.projects
            .iter()
            .find(|p| p.name.as_str() == "sre")
            .unwrap()
            .clone();
    sre.deleted_at = Some(h.clock.now());
    let gone = RbacFixture {
        projects: vec![sre],
        roles: vec![],
        principals: vec![],
    };
    h.w.store.seed(&gone).unwrap();
    let me: pb::WhoAmIResponse = h
        .call(Who::Bearer("alice"), "WhoAmI", &pb::WhoAmIRequest {})
        .await
        .unwrap();
    let [mine] = me.bindings.as_slice() else {
        panic!("{:?}", me.bindings)
    };
    assert!(mine.stale, "WhoAmI shows the binding as stale");
    let all: pb::ListRoleBindingsResponse = h
        .call(
            BG,
            "ListRoleBindings",
            &pb::ListRoleBindingsRequest::default(),
        )
        .await
        .unwrap();
    let listed = all.bindings.iter().find(|b| b.id == mine.id).unwrap();
    assert!(listed.stale, "as ListRoleBindings does");
    let live = all.bindings.iter().filter(|b| !b.stale).count();
    assert_eq!(
        live,
        all.bindings.len() - 2,
        "alice's and ci's sre bindings only"
    );
}
