//! RTM-011 for every provider write: the gateway call is made only after its
//! `runtime_write_requested` intent is durable (`create_provider` for the create,
//! `rotate_provider` for the refresh configuration and each rotation). With the ledger down
//! nothing is sent, and the write ends as the path's failure says.

use std::time::Duration;

use fort_core::ledger::LedgerError;
use fort_core::ledger::payload::{EntryBody, RuntimeWrite};
use fort_core::provider::ProviderName;
use fort_proto::v1::{RegisterProviderResponse, SecretField};
use fort_store::repos::{ProviderRepo, RuntimeOpRepo};
use fort_testkit::runtime::RuntimeMethod;
use tower::ServiceExt as _;

use super::rotate::{bedrock, bedrock_with, rot, rotate, shown};
use super::*;

fn count(f: &Fx, m: RuntimeMethod) -> usize {
    f.w.runtime
        .calls()
        .methods()
        .iter()
        .filter(|x| **x == m)
        .count()
}

/// `(write, cause)` of every recorded provider intent, in order.
fn intents(f: &Fx) -> Vec<(RuntimeWrite, String)> {
    f.ledger
        .records()
        .into_iter()
        .filter_map(|r| match r.body() {
            EntryBody::RuntimeWriteRequested(w) => Some((w.write, w.cause.clone())),
            _ => None,
        })
        .collect()
}

async fn registered(f: &Fx, name: &str) -> bool {
    let p = ProjectRepo::resolve(&*f.w.store, &OrgId::default(), "sre")
        .await
        .unwrap()
        .unwrap();
    let n = ProviderName::new(name).unwrap();
    f.w.store.get_by_name(&p.id, &n).await.unwrap().is_some()
}

// contract: RTM-011
#[tokio::test]
async fn prv_register_intents_precede_the_writes() {
    let f = fx().await;
    bedrock(&f).await;
    assert_eq!(
        intents(&f),
        [
            (RuntimeWrite::CreateProvider, "registration".to_owned()),
            (
                RuntimeWrite::RotateProvider,
                "registration_refresh".to_owned()
            ),
        ]
    );
}

// contract: RTM-011
#[tokio::test]
async fn prv_register_ledger_failure_prevents_the_create() {
    let f = fx().await;
    f.ledger.fail_next_durable(&LedgerError::Timeout, 1);
    let s = register(&f.w, &anthropic("anthropic", &rid()))
        .await
        .unwrap_err();
    assert_eq!(s.code(), Code::Unavailable, "{s:?}");
    assert_eq!(
        count(&f, RuntimeMethod::RegisterProvider),
        0,
        "nothing sent"
    );
    assert!(!registered(&f, "anthropic").await);
    assert!(f.w.store.open_ops().await.unwrap().is_empty());
}

// contract: RTM-011
#[tokio::test]
async fn prv_register_refresh_ledger_failure_compensates() {
    let f = fx().await;
    // The create's intent is recorded at once; the refresh's comes after the create answers.
    f.w.runtime.set_latency(Duration::from_millis(300));
    let deps = f.w.deps.clone();
    let msgs = [head(header(
        "bedrock",
        PbKind::Bedrock,
        PbMode::AwsAssumeRole,
        params("bedrock"),
        &rid(),
    ))];
    let call = tokio::spawn(async move {
        let body = msgs
            .iter()
            .flat_map(crate::authz::layer_tests::frame)
            .collect();
        let resp = router(&deps)
            .oneshot(crate::authz::layer_tests::raw(
                REGISTER,
                body,
                Some("Bearer 1"),
            ))
            .await
            .unwrap();
        messages::<RegisterProviderResponse>(resp).await
    });
    tokio::time::sleep(Duration::from_millis(100)).await;
    f.ledger.fail_next_durable(&LedgerError::Timeout, 1);
    call.await.unwrap().unwrap_err();
    f.w.runtime.set_latency(Duration::ZERO);
    // Only the create's configuration was refused: the refresh call never went out, and the
    // provider it created was compensated.
    assert_eq!(count(&f, RuntimeMethod::RotateProvider), 0);
    assert_eq!(count(&f, RuntimeMethod::DeleteProvider), 1);
    assert!(!registered(&f, "bedrock").await);
    assert!(f.w.store.open_ops().await.unwrap().is_empty());
}

// contract: RTM-011
#[tokio::test]
async fn prv_static_rotation_ledger_failure_prevents_the_call() {
    let f = fx().await;
    register(&f.w, &anthropic("anthropic", &rid()))
        .await
        .unwrap();
    let same = rid();
    let msgs = rot(
        "anthropic",
        None,
        &same,
        &[(SecretField::ApiKey, b"second-key")],
    );
    f.ledger.fail_next_durable(&LedgerError::Timeout, 1);
    rotate(&f.w, &msgs).await.unwrap_err();
    assert_eq!(count(&f, RuntimeMethod::RotateProvider), 0, "nothing sent");
    assert!(f.w.store.open_ops().await.unwrap().is_empty());
    // Nothing was sent, so the reservation is released: the same request goes through.
    rotate(&f.w, &msgs).await.unwrap();
    assert_eq!(count(&f, RuntimeMethod::RotateProvider), 1);
    assert!(intents(&f).contains(&(RuntimeWrite::RotateProvider, "static_update".to_owned())));
}

// contract: RTM-011
#[tokio::test]
async fn prv_refresh_rotation_ledger_failure_prevents_the_call() {
    let f = fx().await;
    bedrock(&f).await;
    let before = count(&f, RuntimeMethod::RotateProvider);
    f.ledger.fail_next_durable(&LedgerError::Timeout, 1);
    rotate(&f.w, &rot("bedrock", None, &rid(), &[]))
        .await
        .unwrap_err();
    assert_eq!(
        count(&f, RuntimeMethod::RotateProvider),
        before,
        "nothing sent"
    );
    assert_eq!(shown(&f, "bedrock").await.status, "ready");
    assert!(f.w.store.open_ops().await.unwrap().is_empty());
}

// contract: RTM-011
#[tokio::test]
async fn prv_reconfigure_ledger_failure_prevents_the_call() {
    let f = fx().await;
    bedrock(&f).await;
    let before = count(&f, RuntimeMethod::RotateProvider);
    let role = bedrock_with("arn:aws:iam::123456789012:role/fort-intent");
    f.ledger.fail_next_durable(&LedgerError::Timeout, 1);
    rotate(&f.w, &rot("bedrock", Some(role), &rid(), &[]))
        .await
        .unwrap_err();
    assert_eq!(
        count(&f, RuntimeMethod::RotateProvider),
        before,
        "nothing sent"
    );
    // The new parameters are stored: the marker makes the next rotation send the reconfigure.
    let p = shown(&f, "bedrock").await;
    assert_eq!(
        (p.status.as_str(), p.recovery.as_str()),
        ("degraded", "retry")
    );
    assert!(f.w.store.open_ops().await.unwrap().is_empty());
    rotate(&f.w, &rot("bedrock", None, &rid(), &[]))
        .await
        .unwrap();
    assert_eq!(count(&f, RuntimeMethod::RotateProvider), before + 1);
    assert_eq!(shown(&f, "bedrock").await.status, "ready");
}
