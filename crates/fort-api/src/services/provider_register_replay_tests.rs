//! `RegisterProvider`: a create the gateway refuses leaves the gateway's provider alone, and a
//! finished request replays before the live checks.

use fort_core::provider::ProviderName;
use fort_core::runtime::RuntimeError;
use fort_proto::v1::SecretField;
use fort_store::repos::ProviderRepo;
use fort_testkit::runtime::RuntimeMethod;
use tonic::Code;

use super::super::super::provider::LintState;
use super::*;

// A provider of that name already stands in the gateway (Fort has no row, say after a state
// restore): the create is refused, and compensation must not delete what this call never made.
#[tokio::test]
async fn prv_register_existing_gateway_name_kept() {
    let f = fx().await;
    f.w.runtime.fail_next(
        RuntimeMethod::RegisterProvider,
        RuntimeError::AlreadyExists,
        1,
    );
    let s = register(&f.w, &anthropic("anthropic", &rid()))
        .await
        .unwrap_err();
    assert_eq!(s.code(), Code::FailedPrecondition, "{s:?}");
    let calls = f.w.runtime.calls().methods();
    assert!(!calls.contains(&RuntimeMethod::DeleteProvider), "{calls:?}");
    let p = ProjectRepo::resolve(&*f.w.store, &OrgId::default(), "sre")
        .await
        .unwrap()
        .unwrap();
    let name = ProviderName::new("anthropic").unwrap();
    assert!(f.w.store.get_by_name(&p.id, &name).await.unwrap().is_none());
    assert!(!f.catalog.ids().contains(&"arc-sre-anthropic".to_owned()));
}

// A registration whose response was lost replays its saved answer, even when the live checks
// would now refuse a fresh one (the lint state is back to unknown after a restart).
#[tokio::test]
async fn prv_register_replay_before_live_checks() {
    let f = fx().await;
    let msgs = anthropic("anthropic", &rid());
    let first = register(&f.w, &msgs).await.unwrap();
    f.lint.send_replace(LintState::Unknown);
    let again = register(&f.w, &msgs).await.unwrap();
    assert_eq!(first, again);
    let fresh = register(&f.w, &anthropic("other", &rid()))
        .await
        .unwrap_err();
    assert_eq!(fresh.code(), Code::Unavailable, "{fresh:?}");
}

// Static AWS keys need stable placeholders as API keys do (design/08 §2.6).
#[tokio::test]
async fn prv_stable_placeholder_gate_aws_static() {
    let f = fx().await;
    let m = MARKER.as_bytes();
    let bedrock = || {
        let h = header(
            "bedrock-k",
            PbKind::Bedrock,
            PbMode::AwsStaticKeys,
            params("bedrock-static"),
            &rid(),
        );
        vec![
            head(h),
            part(SecretField::AwsAccessKeyId, m),
            part(SecretField::AwsSecretAccessKey, m),
            part(SecretField::AwsSessionToken, m),
        ]
    };
    f.lint.send_replace(LintState::Ready {
        stable_placeholder: false,
    });
    let s = register(&f.w, &bedrock()).await.unwrap_err();
    assert_eq!(s.code(), Code::FailedPrecondition, "{s:?}");
    assert_eq!(reason(&s), "stable_placeholder_unsupported");
    f.lint.send_replace(LintState::Ready {
        stable_placeholder: true,
    });
    register(&f.w, &bedrock()).await.unwrap();
}
