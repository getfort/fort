//! SPA-625: a credential refresh that is still not `refreshed` when its wait ends tells the
//! client so (`provider_refresh_not_ready`), for a registration and for both refresh rotations;
//! the ledger still records `timeout`, the registration is still undone, and any other failure,
//! or a static update's timeout, keeps its own reason.

use std::time::Duration;

use fort_core::ledger::payload::{EntryBody, RegistrationStage};
use fort_core::runtime::RuntimeError;
use fort_store::repos::LedgerOutboxRepo;
use fort_testkit::runtime::RuntimeMethod;
use tonic::Code;

use super::rotate::{bedrock, bedrock_with, rot, rotate};
use super::*;

const NOT_READY: &str = "provider_refresh_not_ready";

fn vertex(name: &str) -> Vec<RegisterProviderRequest> {
    let h = header(
        name,
        PbKind::Vertex,
        PbMode::GcpServiceAccount,
        params("vertex"),
        &rid(),
    );
    vec![head(h), part(SecretField::GcpPrivateKey, b"key")]
}

async fn refresh_failures(f: &Fx) -> Vec<String> {
    let items = f.w.store.pending(500).await.unwrap();
    items
        .into_iter()
        .filter_map(|i| match i.draft.body() {
            EntryBody::ProviderRegistrationFailed(x) if x.stage == RegistrationStage::Refresh => {
                Some(x.error_code.clone())
            }
            _ => None,
        })
        .collect()
}

#[tokio::test]
async fn register_refresh_timeout_says_not_ready() {
    let f = fx().await;
    f.w.runtime
        .fail_next(RuntimeMethod::RotateProvider, RuntimeError::Timeout, 1);
    let s = register(&f.w, &vertex("vertex")).await.unwrap_err();
    assert_eq!(s.code(), Code::Unavailable);
    assert_eq!(reason(&s), NOT_READY);
    assert!(
        f.w.runtime
            .calls()
            .methods()
            .contains(&RuntimeMethod::DeleteProvider),
        "still undone"
    );
    assert_eq!(
        refresh_failures(&f).await,
        ["timeout"],
        "ledger code unchanged"
    );
}

#[tokio::test]
async fn register_refresh_other_failure_keeps_its_reason() {
    let f = fx().await;
    let down = RuntimeError::Unavailable {
        retry_after: Duration::ZERO,
    };
    f.w.runtime
        .fail_next(RuntimeMethod::RotateProvider, down, 1);
    let s = register(&f.w, &vertex("vertex")).await.unwrap_err();
    assert_ne!(reason(&s), NOT_READY);
    assert_eq!(refresh_failures(&f).await, ["unavailable"]);
}

#[tokio::test]
async fn rotate_refresh_timeout_says_not_ready() {
    let f = fx().await;
    bedrock(&f).await;
    // An unchanged rotation is a `RefreshRotate`; new parameters are a `RefreshReconfigure`.
    for p in [
        None,
        Some(bedrock_with("arn:aws:iam::123456789012:role/other")),
    ] {
        f.w.runtime
            .fail_next(RuntimeMethod::RotateProvider, RuntimeError::Timeout, 1);
        let s = rotate(&f.w, &rot("bedrock", p.clone(), &rid(), &[]))
            .await
            .unwrap_err();
        assert_eq!(s.code(), Code::Unavailable, "{p:?}");
        assert_eq!(reason(&s), NOT_READY, "{p:?}");
    }
    // A static update refreshes nothing: its timeout keeps its own error.
    register(&f.w, &anthropic("anthropic", &rid()))
        .await
        .unwrap();
    f.w.runtime
        .fail_next(RuntimeMethod::RotateProvider, RuntimeError::Timeout, 1);
    let key = [(SecretField::ApiKey, &b"second-key"[..])];
    let s = rotate(&f.w, &rot("anthropic", None, &rid(), &key))
        .await
        .unwrap_err();
    assert_ne!(reason(&s), NOT_READY, "static update");
}
