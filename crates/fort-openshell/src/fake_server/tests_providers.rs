//! The provider RPCs: refresh (design/08 §2.4), receipts and their sandbox identity, names and
//! deletion while attached.

use tonic::Code;

use super::tests_support::*;
use super::{FakeOpenShellServer, ProviderReadiness, RefreshRecovery, RefreshScript};
use crate::pb::openshell::v1;

/// A server with sandbox `p1` and provider `github`.
async fn with_provider() -> (
    FakeOpenShellServer,
    OpenShellClient<tonic::transport::Channel>,
) {
    let (s, mut c) = with_sandbox("p1").await;
    let create_p = v1::CreateProviderRequest {
        workspace_scope: ws(WS),
        provider: Some(provider("github", "a")),
        ..Default::default()
    };
    c.create_provider(create_p).await.unwrap();
    (s, c)
}

#[tokio::test]
async fn openshell_server_provider_refresh_rpcs() {
    let (s, mut c) = with_provider().await;
    let configure = v1::ConfigureProviderRefreshRequest {
        workspace_scope: ws(WS),
        provider: "github".to_owned(),
        credential_key: "token".to_owned(),
        ..Default::default()
    };
    let st = c
        .configure_provider_refresh(configure)
        .await
        .unwrap()
        .into_inner();
    let st = st.status.unwrap_or_default();
    assert_eq!(
        (st.status.as_str(), s.provider_epoch(WS, "github")),
        ("refreshed", Some(1))
    );
    let rotate = v1::RotateProviderCredentialRequest {
        workspace_scope: ws(WS),
        provider: "github".to_owned(),
        credential_key: "token".to_owned(),
        ..Default::default()
    };
    c.rotate_provider_credential(rotate).await.unwrap();
    assert_eq!(
        s.provider_epoch(WS, "github"),
        Some(1),
        "rotation keeps the epoch"
    );
}

#[tokio::test]
async fn openshell_server_provider_refresh_status_is_scripted() {
    let (s, mut c) = with_provider().await;
    let script = RefreshScript {
        status: "failed",
        recovery: RefreshRecovery::Reauthorize,
        failure_code: "invalid_grant",
    };
    s.set_refresh_status(WS, "github", script);
    let get = v1::GetProviderRefreshStatusRequest {
        workspace_scope: ws(WS),
        provider: "github".to_owned(),
        credential_key: "token".to_owned(),
    };
    let now = c
        .get_provider_refresh_status(get)
        .await
        .unwrap()
        .into_inner()
        .credentials;
    let action = i32::from(v1::ProviderCredentialRefreshRecoveryAction::Reauthorize);
    let got = (
        now[0].status.as_str(),
        now[0].recovery_action,
        now[0].failure_code.as_str(),
    );
    assert_eq!(got, ("failed", action, "invalid_grant"));
}

fn receipt_status(sandbox: &str, receipt: &str) -> v1::GetSandboxProviderStatusRequest {
    v1::GetSandboxProviderStatusRequest {
        workspace_scope: ws(WS),
        sandbox: sandbox.to_owned(),
        provider: "github".to_owned(),
        receipt_id: receipt.to_owned(),
    }
}

/// Sandboxes `p1` and `p2` attaching provider `github`, updated once: `(sandbox, receipt id)`
/// per receipt.
async fn two_receipts() -> (
    FakeOpenShellServer,
    OpenShellClient<tonic::transport::Channel>,
    Vec<(String, String)>,
) {
    let (s, mut c) = with_sandbox("p1").await;
    c.create_sandbox(create("p2", "66666666-0000-4000-8000-000000000002", &[]))
        .await
        .unwrap();
    let create_p = v1::CreateProviderRequest {
        workspace_scope: ws(WS),
        provider: Some(provider("github", "a")),
        ..Default::default()
    };
    c.create_provider(create_p).await.unwrap();
    let update = v1::UpdateProviderRequest {
        workspace_scope: ws(WS),
        provider: Some(provider("github", "b")),
        ..Default::default()
    };
    let receipts = c
        .update_provider(update)
        .await
        .unwrap()
        .into_inner()
        .target_receipts;
    let by_sandbox: Vec<(String, String)> = receipts
        .iter()
        .map(|r| {
            let d = r.desired.clone().unwrap_or_default();
            (d.sandbox, r.receipt_id.clone())
        })
        .collect();
    let names: Vec<&str> = by_sandbox.iter().map(|(n, _)| n.as_str()).collect();
    assert_eq!(
        names,
        ["p1", "p2"],
        "one receipt per attached sandbox, naming it"
    );
    assert!(
        receipts
            .iter()
            .all(|r| r.desired.as_ref().is_some_and(|d| !d.sandbox_id.is_empty()))
    );
    (s, c, by_sandbox)
}

#[tokio::test]
async fn openshell_server_provider_receipts() {
    let (s, mut c, by_sandbox) = two_receipts().await;
    s.set_provider_receipt(WS, "p2", "github", ProviderReadiness::Withheld);
    let p2 = c
        .get_sandbox_provider_status(receipt_status("p2", &by_sandbox[1].1))
        .await;
    let p2 = p2.unwrap().into_inner().status.unwrap();
    assert_eq!(p2.state, i32::from(v1::ProviderReadinessState::Withheld));
    assert_eq!(
        p2.receipt
            .and_then(|r| r.desired)
            .map(|d| d.sandbox)
            .as_deref(),
        Some("p2")
    );
}

#[tokio::test]
async fn openshell_server_provider_receipt_lookup() {
    let (_s, mut c, by_sandbox) = two_receipts().await;
    let unknown = c
        .get_sandbox_provider_status(receipt_status("p2", "receipt-999"))
        .await;
    assert_eq!(
        unknown.unwrap_err().code(),
        Code::NotFound,
        "unknown receipt id"
    );
    let current = c
        .get_sandbox_provider_status(receipt_status("p2", ""))
        .await;
    assert!(current.is_ok(), "an empty id asks for the current state");
    let wrong = c
        .get_sandbox_provider_status(receipt_status("p1", &by_sandbox[1].1))
        .await;
    assert_eq!(
        wrong.unwrap_err().code(),
        Code::NotFound,
        "receipt of another sandbox"
    );
}

#[tokio::test]
async fn openshell_server_provider_receipt_not_for_a_recreated_sandbox() {
    let (_s, mut c, by_sandbox) = two_receipts().await;
    let del = v1::DeleteSandboxRequest {
        workspace_scope: ws(WS),
        name: "p2".to_owned(),
        ..Default::default()
    };
    c.delete_sandbox(del).await.unwrap();
    c.create_sandbox(create("p2", "66666666-0000-4000-8000-000000000003", &[]))
        .await
        .unwrap();
    let old = c
        .get_sandbox_provider_status(receipt_status("p2", &by_sandbox[1].1))
        .await;
    assert_eq!(
        old.unwrap_err().code(),
        Code::NotFound,
        "same name, new sandbox"
    );
}

#[tokio::test]
async fn openshell_server_provider_names_up_to_31_characters() {
    let (_s, mut c) = with_sandbox("n1").await;
    let create = |name: &str| v1::CreateProviderRequest {
        workspace_scope: ws(WS),
        provider: Some(provider(name, "a")),
        ..Default::default()
    };
    let long = "a234567890123456789012345678901";
    assert!(
        c.create_provider(create(long)).await.is_ok(),
        "31 characters"
    );
    let err = c
        .create_provider(create(&format!("{long}2")))
        .await
        .unwrap_err();
    assert_eq!(err.code(), Code::InvalidArgument, "32 characters");
}

#[tokio::test]
async fn openshell_server_delete_provider_refused_while_attached() {
    let (_s, mut c) = with_sandbox("d1").await;
    let create_p = v1::CreateProviderRequest {
        workspace_scope: ws(WS),
        provider: Some(provider("github", "a")),
        ..Default::default()
    };
    c.create_provider(create_p).await.unwrap();
    let del = || v1::DeleteProviderRequest {
        workspace_scope: ws(WS),
        name: "github".to_owned(),
        ..Default::default()
    };
    let err = c.delete_provider(del()).await.unwrap_err();
    assert_eq!(
        err.code(),
        Code::FailedPrecondition,
        "sandbox d1 attaches it"
    );
    let gone = v1::DeleteSandboxRequest {
        workspace_scope: ws(WS),
        name: "d1".to_owned(),
        ..Default::default()
    };
    c.delete_sandbox(gone).await.unwrap();
    assert!(
        c.delete_provider(del()).await.is_ok(),
        "detached, then deleted"
    );
}

#[tokio::test]
async fn openshell_server_provider_metadata_is_gateway_owned() {
    let (_s, mut c) = with_sandbox("m1").await;
    let create = v1::CreateProviderRequest {
        workspace_scope: ws(WS),
        provider: Some(provider("github", "a")),
        ..Default::default()
    };
    let created = c.create_provider(create).await.unwrap().into_inner();
    let meta = created
        .provider
        .and_then(|p| p.metadata)
        .unwrap_or_default();
    assert!(!meta.id.is_empty());
    assert_eq!((meta.workspace.as_str(), meta.resource_version), (WS, 1));
    let update = v1::UpdateProviderRequest {
        workspace_scope: ws(WS),
        provider: Some(provider("github", "b")),
        ..Default::default()
    };
    let updated = c.update_provider(update).await.unwrap().into_inner();
    let after = updated
        .provider
        .and_then(|p| p.metadata)
        .unwrap_or_default();
    assert_eq!(
        (after.id, after.resource_version),
        (meta.id, 2),
        "same id, next version"
    );
}

#[tokio::test]
async fn openshell_server_create_provider_needs_the_workspace() {
    let (_s, mut c) = with_sandbox("p1").await;
    let err = c
        .create_provider(v1::CreateProviderRequest {
            workspace_scope: ws("missing"),
            provider: Some(provider("github", "a")),
            ..Default::default()
        })
        .await
        .unwrap_err();
    assert_eq!(
        err.code(),
        Code::NotFound,
        "no provider in an absent workspace"
    );
}

#[tokio::test]
async fn openshell_server_provider_update_has_its_own_mutation_id() {
    let s = server().await;
    let mut c = client(&s).await;
    workspace(&mut c, WS).await;
    c.create_provider(v1::CreateProviderRequest {
        workspace_scope: ws(WS),
        provider: Some(provider("github", "a")),
        ..Default::default()
    })
    .await
    .unwrap();
    let mut ids = Vec::new();
    for secret in ["b", "c"] {
        let r = c
            .update_provider(v1::UpdateProviderRequest {
                workspace_scope: ws(WS),
                provider: Some(provider("github", secret)),
                ..Default::default()
            })
            .await
            .unwrap()
            .into_inner();
        assert!(r.target_receipts.is_empty(), "no sandbox to target");
        ids.push(r.mutation_id);
    }
    assert!(
        ids.iter().all(|i| !i.is_empty()),
        "every update is identified"
    );
    assert_ne!(ids[0], ids[1], "two updates, two identities");

    c.create_sandbox(create("m1", "77777777-0000-4000-8000-000000000001", &[]))
        .await
        .unwrap();
    let r = c
        .update_provider(v1::UpdateProviderRequest {
            workspace_scope: ws(WS),
            provider: Some(provider("github", "d")),
            ..Default::default()
        })
        .await
        .unwrap()
        .into_inner();
    assert!(!r.target_receipts.is_empty());
    assert!(
        r.target_receipts
            .iter()
            .all(|t| t.mutation_id == r.mutation_id),
        "each receipt carries its update's identity"
    );
}

fn lint_request(ids: &[&str]) -> v1::LintProviderProfilesRequest {
    let profiles = ids
        .iter()
        .map(|id| v1::ProviderProfileImportItem {
            profile: Some(v1::ProviderProfile {
                id: (*id).to_owned(),
                ..Default::default()
            }),
            source: String::new(),
        })
        .collect();
    v1::LintProviderProfilesRequest {
        workspace_scope: None,
        profiles,
    }
}

#[tokio::test]
async fn openshell_server_lint_provider_profiles_is_scripted() {
    let s = server().await;
    let mut c = client(&s).await;
    let r = c
        .lint_provider_profiles(lint_request(&["arc-a", "arc-b"]))
        .await
        .unwrap()
        .into_inner();
    assert!(r.valid && r.diagnostics.is_empty() && r.supports_stable_placeholder);

    s.set_lint(false, vec!["arc-b".to_owned(), "arc-z".to_owned()]);
    let r = c
        .lint_provider_profiles(lint_request(&["arc-a", "arc-b"]))
        .await
        .unwrap()
        .into_inner();
    let ids: Vec<_> = r
        .diagnostics
        .iter()
        .map(|d| d.profile_id.as_str())
        .collect();
    assert_eq!((r.valid, ids), (false, vec!["arc-b"]), "only ids sent");
    assert_eq!(r.diagnostics[0].severity, "error");
    assert!(!r.supports_stable_placeholder);

    s.fail_next("LintProviderProfiles", Code::Unavailable, "down", 1);
    let err = c
        .lint_provider_profiles(lint_request(&["arc-a"]))
        .await
        .unwrap_err();
    assert_eq!(
        err.code(),
        Code::Unavailable,
        "a scripted fault, as for reads"
    );
    let mut user = client_as(&s, Who::User).await;
    let err = user
        .lint_provider_profiles(lint_request(&["arc-a"]))
        .await
        .unwrap_err();
    assert_eq!(err.code(), Code::Unauthenticated, "operator only");
}

// contract: PRV-001
#[tokio::test]
async fn managed_profiles_are_answered_with_the_exact_diagnostic() {
    let s = server().await;
    let mut c = client(&s).await;
    s.set_managed_profiles(
        "interceptor/fort",
        vec!["arc-a".to_owned(), "arc-z".to_owned()],
    );
    let r = c
        .lint_provider_profiles(lint_request(&["arc-a", "arc-b"]))
        .await
        .unwrap()
        .into_inner();
    assert!(!r.valid, "a managed profile makes the answer invalid");
    assert_eq!(r.diagnostics.len(), 1, "only the profile sent and managed");
    let d = &r.diagnostics[0];
    assert_eq!((d.profile_id.as_str(), d.field.as_str()), ("arc-a", "id"));
    assert_eq!(d.severity, "error");
    assert_eq!(
        d.message,
        "provider profile 'arc-a' is managed by source 'interceptor/fort' and cannot be overwritten"
    );
    assert!(r.supports_stable_placeholder);

    // A profile that is managed and also scripted to fail has both diagnostics.
    s.set_lint(true, vec!["arc-a".to_owned()]);
    let r = c
        .lint_provider_profiles(lint_request(&["arc-a"]))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(r.diagnostics.len(), 2);
}
