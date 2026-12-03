//! `info` (D3) and the operator channel: mTLS only, no bearer, bad material named.

use std::sync::Arc;

use fort_core::runtime::{Runtime, RuntimeError, RuntimeEvent, SandboxRef};
use fort_core::write_intent::WriteIntents;

use super::providers::{P, registration, rotate_static};
use super::support::*;
use super::watch::next;
use crate::client::{ClientError, OpenShellRuntime};
use crate::fake_server::ExtensionKind::{GatewayInterceptor, SupervisorMiddleware};

const ALL: [(crate::fake_server::ExtensionKind, &str); 3] = [
    (GatewayInterceptor, "fort"),
    (GatewayInterceptor, "fort-audit"),
    (SupervisorMiddleware, "fort-mcp"),
];

fn runtime(t: &T, cfg: crate::client::ClientConfig) -> OpenShellRuntime {
    OpenShellRuntime::new(cfg, Arc::new(Inputs), Arc::clone(&t.intents)).unwrap()
}

#[tokio::test]
async fn info_governed() {
    let t = harness(Opts::default()).await;
    t.fake.set_gateway_info("0.1.9", &ALL);
    let info = t.rt.info().await.unwrap();
    assert!(info.governed, "{:?}", info.missing);
    assert_eq!(
        (info.runtime, info.version.as_str()),
        ("openshell", "0.1.9")
    );
    let names: Vec<_> = info.extensions.iter().map(|e| e.name.as_str()).collect();
    assert_eq!(names, ["fort", "fort-audit", "fort-mcp"]);
}

#[tokio::test]
async fn info_missing_and_wrong_kind() {
    let t = harness(Opts::default()).await;
    let wrong = [
        (GatewayInterceptor, "fort"),
        (SupervisorMiddleware, "fort-audit"),
    ];
    t.fake.set_gateway_info("0.1.9", &wrong);
    let info = t.rt.info().await.unwrap();
    assert!(!info.governed);
    assert_eq!(info.missing, ["fort-audit", "fort-mcp"]);
}

#[tokio::test]
async fn info_version_mismatch() {
    let t = harness(Opts::default()).await;
    t.fake.set_gateway_info("0.1.6", &ALL);
    let info = t.rt.info().await.unwrap();
    assert_eq!(
        (info.governed, info.missing),
        (false, vec!["gateway_version".to_owned()])
    );
    let allowed = runtime(
        &t,
        crate::client::ClientConfig {
            allow_version_mismatch: true,
            ..t.cfg.clone()
        },
    );
    assert!(allowed.info().await.unwrap().governed);
}

#[tokio::test]
async fn rtm_007_expected_gateway_version_019() {
    // contract: RTM-007 (this build governs only the OpenShell it pins: v0.1.9; a v0.1.5 gateway
    // left by an older install is not governed until `fort up` replaces it)
    let t = harness(Opts::default()).await;
    assert_eq!(t.cfg.expected_gateway_version, "0.1.9");
    t.fake.set_gateway_info("0.1.9", &ALL);
    assert!(t.rt.info().await.unwrap().governed);
    t.fake.set_gateway_info("0.1.5", &ALL);
    let info = t.rt.info().await.unwrap();
    assert_eq!(
        (info.governed, info.missing),
        (false, vec!["gateway_version".to_owned()])
    );
}

#[tokio::test]
async fn channel_user_cert_unauthenticated() {
    let t = harness(Opts {
        user_cert: true,
        ..Opts::default()
    })
    .await;
    let denied = RuntimeError::Denied {
        reason: "unauthenticated".to_owned(),
    };
    assert_eq!(t.rt.info().await.unwrap_err(), denied);
    let d = deployment(AGENT, 1);
    assert_eq!(
        t.rt.create_agent(&d, &ws(), op(1)).await.unwrap_err(),
        denied
    );
    let counted = t.rt.counters().write_denied();
    assert!(counted.contains(&("unauthenticated", 1)), "{counted:?}");
}

#[tokio::test]
async fn channel_sends_no_authorization() {
    let t = harness(Opts::default()).await;
    let rt = &t.rt;
    rt.info().await.unwrap();
    rt.ensure_project(&project(), op(1)).await.unwrap();
    let d = deployment(AGENT, 1);
    let o = rt.create_agent(&d, &ws(), op(2)).await.unwrap();
    let s: SandboxRef = o.sandbox;
    rt.get_agent(&s).await.unwrap();
    rt.update_policy(&s, &d, o.resource_version, op(3))
        .await
        .unwrap();
    rt.policy_status(&s).await.unwrap();
    let space = ws();
    let reg = registration(P, "sk-0123456789", op(8));
    rt.register_provider(&space, reg, op(8)).await.unwrap();
    let rotation = rotate_static(P, "sk-new-0123456789", op(9));
    rt.rotate_provider(&space, rotation, op(9)).await.unwrap();
    rt.provider_status(&space, &n(P)).await.unwrap();
    rt.delete_provider(&space, &n(P), op(10)).await.unwrap();
    let mut events = rt.watch(&s);
    let first = next(&mut events).await;
    assert!(
        matches!(first, Some(RuntimeEvent::Snapshot(_))),
        "{first:?}"
    );
    rt.stop(&s, op(4)).await.unwrap();
    rt.start(&s, op(5)).await.unwrap();
    rt.adopt().await.unwrap();
    rt.delete(&s, op(6)).await.unwrap();
    rt.delete_project(&ws(), op(7)).await.unwrap();
    assert_eq!(t.fake.authorization_headers(), 0);
    assert!(t.fake.requests().len() >= 7, "the calls reached the fake");
}

#[tokio::test]
async fn channel_bad_pem_names_file() {
    let t = harness(Opts::default()).await;
    let new = |cfg| OpenShellRuntime::new(cfg, Arc::new(Inputs), Arc::clone(&t.intents));
    let bad_key = t.dir.0.join("bad.key");
    std::fs::write(&bad_key, "not a key").unwrap();
    let cfg = crate::client::ClientConfig {
        client_key: bad_key.clone(),
        ..t.cfg.clone()
    };
    let Err(ClientError::Tls { detail }) = new(cfg) else {
        panic!("bad key accepted")
    };
    assert!(detail.contains(&bad_key.display().to_string()), "{detail}");
    assert!(!detail.contains("not a key"), "contents never shown");
    let missing = t.dir.0.join("missing.pem");
    let cfg = crate::client::ClientConfig {
        ca_cert: missing.clone(),
        ..t.cfg.clone()
    };
    let Err(ClientError::Tls { detail }) = new(cfg) else {
        panic!("missing CA accepted")
    };
    assert!(detail.contains(&missing.display().to_string()), "{detail}");
}

#[test]
fn new_without_runtime() {
    let tokio = tokio::runtime::Runtime::new().unwrap();
    let t = tokio.block_on(harness(Opts::default()));
    let intents = Arc::new(WriteIntents::new(
        WriteIntents::DEFAULT_TTL,
        1,
        Arc::new(fort_core::SystemClock),
    ));
    let r = OpenShellRuntime::new(t.cfg.clone(), Arc::new(Inputs), intents);
    assert!(matches!(r, Err(ClientError::NoRuntime)));
    tokio.block_on(async move { drop(t) });
}
