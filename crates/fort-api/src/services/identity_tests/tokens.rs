//! Tokens and principals through the router: revocation before return (AUTH-007), no secret
//! after issue (API-002), the escalation guard of `IssueToken` and `EnablePrincipal`
//! (RBAC-008), `UnlinkSlackUser`'s missing target (API-010), `WhoAmI` and the unwired section.

use fort_core::identity::{Permission, Scope};
use fort_core::identity::{SlackTeamId, SlackUserId};
use fort_proto::v1::subject::Kind;
use fort_proto::v1::{self as pb, ErrorCode};
use fort_store::repos::IdentityRepo;
use std::sync::Arc;

use fort_core::ledger::payload::EntryBody;
use fort_core::{ActorRef, SystemClock};
use tonic::Code;

use super::support::{BG, Who, account, bind, harness, refused};
use crate::authz::denials::DenialLog;
use crate::authz::test_support::{RecordingSink, fixture};

async fn who_am_i(
    h: &super::support::H,
    who: Who<'_>,
) -> Result<pb::WhoAmIResponse, tonic::Status> {
    h.call(who, "WhoAmI", &pb::WhoAmIRequest {}).await
}

#[tokio::test]
async fn auth_007_revocation_before_return() {
    // contract: AUTH-007
    let h = harness().await;
    let (_, token) = account(&h.w.deps, "robot", "viewer").await;
    who_am_i(&h, Who::Bearer(&token)).await.unwrap();
    let listed: pb::ListTokensResponse = h
        .call(BG, "ListTokens", &pb::ListTokensRequest::default())
        .await
        .unwrap();
    let id = listed
        .tokens
        .iter()
        .find(|t| token.starts_with(&t.prefix))
        .unwrap()
        .id
        .clone();
    let req = pb::RevokeTokenRequest { token_id: id };
    let revoked: pb::RevokeTokenResponse = h.call(BG, "RevokeToken", &req).await.unwrap();
    assert!(revoked.info.unwrap().revoked_time.is_some());
    let st = who_am_i(&h, Who::Bearer(&token)).await.unwrap_err();
    assert_eq!(st.code(), Code::Unauthenticated, "the very next request");
    // The same after DisablePrincipal and DeleteServiceAccount.
    let (id, token) = account(&h.w.deps, "robot-two", "viewer").await;
    who_am_i(&h, Who::Bearer(&token)).await.unwrap();
    let req = pb::DisablePrincipalRequest { principal_id: id };
    let _: pb::DisablePrincipalResponse = h.call(BG, "DisablePrincipal", &req).await.unwrap();
    let st = who_am_i(&h, Who::Bearer(&token)).await.unwrap_err();
    assert_eq!(st.code(), Code::Unauthenticated, "after DisablePrincipal");
    let (id, token) = account(&h.w.deps, "robot-three", "viewer").await;
    who_am_i(&h, Who::Bearer(&token)).await.unwrap();
    let req = pb::DeleteServiceAccountRequest { principal_id: id };
    let _: pb::DeleteServiceAccountResponse =
        h.call(BG, "DeleteServiceAccount", &req).await.unwrap();
    let st = who_am_i(&h, Who::Bearer(&token)).await.unwrap_err();
    assert_eq!(
        st.code(),
        Code::Unauthenticated,
        "after DeleteServiceAccount"
    );
}

/// True if `bytes` holds `needle`.
fn holds(bytes: &[u8], needle: &str) -> bool {
    bytes.windows(needle.len()).any(|w| w == needle.as_bytes())
}

#[tokio::test]
async fn api_002_tokens_never_listed() {
    // contract: API-002
    let h = harness().await;
    let (id, token) = account(&h.w.deps, "robot", "viewer").await;
    let secret = token.rsplit('_').next().unwrap().to_owned();
    assert_eq!(secret.len(), 52);
    let prefix = token.split('_').nth(2).unwrap().parse().unwrap();
    let stored =
        h.w.store
            .find_token_by_prefix(&prefix)
            .await
            .unwrap()
            .unwrap();
    let phc = stored.phc_hash.0.clone();
    let mut seen: Vec<Vec<u8>> = Vec::new();
    let issue = pb::IssueTokenRequest {
        service_account_id: id.clone(),
        ttl: None,
        description: String::new(),
    };
    let issued: pb::IssueTokenResponse = h.call(BG, "IssueToken", &issue).await.unwrap();
    assert!(issued.token.starts_with("arc_pat_"), "shown once, at issue");
    seen.push(prost::Message::encode_to_vec(&issued.info.unwrap()));
    let list = pb::ListTokensRequest {
        principal_id: id.clone(),
        ..pb::ListTokensRequest::default()
    };
    let listed: pb::ListTokensResponse = h.call(BG, "ListTokens", &list).await.unwrap();
    assert_eq!(listed.tokens.len(), 2);
    seen.push(prost::Message::encode_to_vec(&listed));
    let req = pb::RevokeTokenRequest {
        token_id: listed.tokens[0].id.clone(),
    };
    let revoked: pb::RevokeTokenResponse = h.call(BG, "RevokeToken", &req).await.unwrap();
    seen.push(prost::Message::encode_to_vec(&revoked));
    let principals: pb::ListPrincipalsResponse = h
        .call(BG, "ListPrincipals", &pb::ListPrincipalsRequest::default())
        .await
        .unwrap();
    seen.push(prost::Message::encode_to_vec(&principals));
    let me = who_am_i(&h, Who::Bearer(&issued.token)).await.unwrap();
    seen.push(prost::Message::encode_to_vec(&me));
    // Errors: a token over the limit, and a call with a revoked token.
    for _ in 0..9 {
        let _: pb::IssueTokenResponse = h.call(BG, "IssueToken", &issue).await.unwrap();
    }
    let full = h
        .call::<pb::IssueTokenResponse>(BG, "IssueToken", &issue)
        .await
        .unwrap_err();
    assert_eq!(refused(&full).2, "token_limit");
    let gone = who_am_i(&h, Who::Bearer(&token)).await;
    for st in [full, gone.unwrap_err()] {
        seen.push(st.message().as_bytes().to_vec());
        seen.push(st.details().to_vec());
    }
    for bytes in &seen {
        for needle in [&token, &issued.token, &secret, &phc] {
            assert!(!holds(bytes, needle), "a secret or verifier was returned");
        }
    }
}

#[tokio::test]
async fn rbac_008_issue_token_escalation() {
    // contract: RBAC-008
    let h = harness().await;
    let role = pb::Role {
        name: "idm".into(),
        permissions: vec!["identities:manage".into()],
        ..pb::Role::default()
    };
    let _: pb::PutRoleResponse = h
        .call(
            BG,
            "PutRole",
            &pb::PutRoleRequest {
                role: Some(role),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    bind(
        &h.w.deps,
        BG,
        Kind::UserId(h.id("erin").to_string()),
        "idm",
        "global",
    )
    .await;
    let (target, _) = account(&h.w.deps, "deployer", "operator").await;
    let issue = pb::IssueTokenRequest {
        service_account_id: target,
        ttl: None,
        description: String::new(),
    };
    let before = h.outbox().await.len();
    let st = h
        .call::<pb::IssueTokenResponse>(Who::Bearer("erin"), "IssueToken", &issue)
        .await
        .unwrap_err();
    assert_eq!(
        refused(&st),
        (
            Code::PermissionDenied,
            ErrorCode::RoleEscalation,
            "escalation".into()
        )
    );
    assert_eq!(h.outbox().await.len(), before, "nothing written");
    // `boot` holds system:admin; break-glass is exempt.
    for who in [Who::Bearer("boot"), BG] {
        let _: pb::IssueTokenResponse = h.call(who, "IssueToken", &issue).await.unwrap();
        let (change, payload) = h.outbox().await.pop().unwrap();
        assert_eq!(change, "token_issued");
        assert_eq!(payload["target_roles"], serde_json::json!(["operator"]));
    }
}

#[tokio::test]
async fn rbac_008_enable_principal_escalation() {
    // contract: RBAC-008
    let h = harness().await;
    let role = pb::Role {
        name: "idm".into(),
        permissions: vec!["identities:manage".into()],
        ..pb::Role::default()
    };
    let _: pb::PutRoleResponse = h
        .call(
            BG,
            "PutRole",
            &pb::PutRoleRequest {
                role: Some(role),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    bind(
        &h.w.deps,
        BG,
        Kind::UserId(h.id("erin").to_string()),
        "idm",
        "global",
    )
    .await;
    // dave (disabled) is in `sre-oncall`, which holds `approver` at sre.
    let dave = pb::EnablePrincipalRequest {
        principal_id: h.id("dave").to_string(),
    };
    let before = h.outbox().await.len();
    let st = h
        .call::<pb::EnablePrincipalResponse>(Who::Bearer("erin"), "EnablePrincipal", &dave)
        .await
        .unwrap_err();
    assert_eq!(
        refused(&st),
        (
            Code::PermissionDenied,
            ErrorCode::RoleEscalation,
            "escalation".into()
        )
    );
    assert_eq!(h.outbox().await.len(), before, "nothing written");
    for who in [Who::Bearer("boot"), BG] {
        let got: pb::EnablePrincipalResponse = h.call(who, "EnablePrincipal", &dave).await.unwrap();
        assert!(!got.principal.unwrap().disabled);
        let (change, payload) = h.outbox().await.pop().unwrap();
        assert_eq!(change, "principal_enabled");
        assert_eq!(payload["target_roles"], serde_json::json!(["approver"]));
        let req = pb::DisablePrincipalRequest {
            principal_id: dave.principal_id.clone(),
        };
        let _: pb::DisablePrincipalResponse = h.call(BG, "DisablePrincipal", &req).await.unwrap();
    }
}

#[tokio::test]
#[allow(clippy::too_many_lines, reason = "one sequence of calls, in order")]
async fn identity_missing_target_is_permission_denied() {
    // contract: API-010
    let h = harness().await;
    let unlink = |id: String| pb::UnlinkSlackUserRequest { principal_id: id };
    let missing = unlink("01JB8Z5Q3W4X6Y7Z8A9BCDEF99".into());
    let henry = unlink(h.id("henry").to_string());
    let a = h
        .call::<pb::UnlinkSlackUserResponse>(Who::Bearer("erin"), "UnlinkSlackUser", &missing)
        .await
        .unwrap_err();
    let b = h
        .call::<pb::UnlinkSlackUserResponse>(Who::Bearer("erin"), "UnlinkSlackUser", &henry)
        .await
        .unwrap_err();
    assert_eq!(
        refused(&a),
        (
            Code::PermissionDenied,
            ErrorCode::PermissionDenied,
            String::new()
        )
    );
    assert_eq!(
        (refused(&a), a.message()),
        (refused(&b), b.message()),
        "the same answer"
    );
    // A global `identities:manage` holder learns that it does not exist.
    let st = h
        .call::<pb::UnlinkSlackUserResponse>(Who::Bearer("boot"), "UnlinkSlackUser", &missing)
        .await
        .unwrap_err();
    assert_eq!(st.code(), Code::NotFound);
    // Self-service: erin links, then unlinks, herself.
    let code: pb::LinkSlackUserResponse = h
        .call(
            Who::Bearer("erin"),
            "LinkSlackUser",
            &pb::LinkSlackUserRequest {},
        )
        .await
        .unwrap();
    let (team, user) = (
        SlackTeamId::new("T0001").unwrap(),
        SlackUserId::new("U0001").unwrap(),
    );
    fort_authn::SlackLinker::complete(&*h.id.slack, &code.code, &team, &user)
        .await
        .unwrap();
    let listed: pb::ListPrincipalsResponse = h
        .call(BG, "ListPrincipals", &pb::ListPrincipalsRequest::default())
        .await
        .unwrap();
    let erin = listed
        .principals
        .iter()
        .find(|p| p.display == "erin")
        .unwrap();
    assert_eq!(erin.slack_user_id, "U0001");
    let got: pb::UnlinkSlackUserResponse = h
        .call(
            Who::Bearer("erin"),
            "UnlinkSlackUser",
            &unlink(String::new()),
        )
        .await
        .unwrap();
    assert_eq!(got.principal.unwrap().slack_user_id, "");
    assert_eq!(h.outbox().await.pop().unwrap().0, "slack_unlinked");
}

#[tokio::test]
async fn identity_who_am_i_break_glass() {
    let h = harness().await;
    let bg = who_am_i(&h, BG).await.unwrap();
    assert!(bg.principal.is_none() && bg.bindings.is_empty());
    assert_eq!(bg.effective_permissions.len(), Permission::ALL.len());
    assert!(bg.effective_permissions.iter().all(|e| e.scope == "global"));
    let alice = who_am_i(&h, Who::Bearer("alice")).await.unwrap();
    assert_eq!(alice.principal.unwrap().id, h.id("alice").to_string());
    let group = pb::GroupRef {
        issuer_name: "corp".into(),
        name: "sre-oncall".into(),
    };
    assert_eq!(alice.groups, std::slice::from_ref(&group));
    assert_eq!(alice.bindings.len(), 1);
    let subject = alice.bindings[0].subject.clone().unwrap().kind.unwrap();
    assert_eq!(subject, Kind::Group(group));
    let decide = pb::EffectivePermission {
        permission: "approvals:decide".into(),
        scope: Scope::Project(h.f.sre().unwrap()).to_string(),
    };
    assert!(alice.effective_permissions.contains(&decide));
    assert!(
        !alice
            .effective_permissions
            .iter()
            .any(|e| e.scope == "global")
    );
}

#[tokio::test]
async fn identity_unavailable_without_section() {
    let f = fixture();
    let st = super::support::call::<pb::WhoAmIResponse>(
        &f.deps,
        Who::Bearer("1"),
        "WhoAmI",
        &pb::WhoAmIRequest {},
    )
    .await
    .unwrap_err();
    assert_eq!(
        refused(&st),
        (
            Code::Unavailable,
            ErrorCode::Internal,
            "identity_not_wired".into()
        )
    );
}

#[tokio::test]
async fn identity_unlink_refusal_is_counted_and_ledgered() {
    // contract: API-010 (the handler's own refusal is recorded as the layer's are, design/06 §2.6)
    let mut h = harness().await;
    let sink = Arc::new(RecordingSink::default());
    let per_minute = h.w.deps.config.api.access_denied_ledger_per_minute;
    let metrics = h.w.deps.metrics.clone();
    h.w.deps.denials = Arc::new(DenialLog::new(
        sink.clone(),
        Arc::new(SystemClock),
        per_minute,
        metrics.clone(),
    ));
    let unlink = |id: String| pb::UnlinkSlackUserRequest { principal_id: id };
    let henry = unlink(h.id("henry").to_string());
    let st = h
        .call::<pb::UnlinkSlackUserResponse>(Who::Bearer("erin"), "UnlinkSlackUser", &henry)
        .await
        .unwrap_err();
    assert_eq!(st.code(), Code::PermissionDenied);
    assert_eq!(metrics.denied_count(Permission::IdentitiesManage), 1);
    let records = sink.records.lock().unwrap().clone();
    let [rec] = records.as_slice() else {
        panic!("{records:?}")
    };
    let EntryBody::ApiAccessDenied(d) = rec.body() else {
        panic!("{rec:?}")
    };
    assert_eq!(
        (d.rpc.as_str(), d.permission.as_str(), d.scope.as_str()),
        (
            "IdentityService.UnlinkSlackUser",
            "identities:manage",
            "global"
        )
    );
    assert_eq!(d.actor, ActorRef::principal(h.id("erin")));
    // Unlinking yourself is no denial (erin has no link: NOT_FOUND).
    let own = h
        .call::<pb::UnlinkSlackUserResponse>(
            Who::Bearer("erin"),
            "UnlinkSlackUser",
            &unlink(String::new()),
        )
        .await
        .unwrap_err();
    assert_eq!(own.code(), Code::NotFound);
    assert_eq!(metrics.denied_count(Permission::IdentitiesManage), 1);
    assert_eq!(sink.records.lock().unwrap().len(), 1);
}
