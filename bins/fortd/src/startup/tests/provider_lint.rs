//! The provider lint against a gateway that answers as the real one does (SPA-493, PRV-001).

use std::time::Duration;

use fort_openshell::profiles::sentinel::SENTINEL_ID;

use super::support::{Install, logs, stop};
use super::{api, calls};

// contract: PRV-001
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn prv_001_managed_sentinel_leaves_provider_writes_open() {
    // On a real gateway the lint of the served sentinel says "managed by source
    // 'interceptor/fort'" with `valid: false`; that must not refuse provider writes.
    let install = Install::new().await;
    install
        .gateway
        .set_managed_profiles("interceptor/fort", vec![SENTINEL_ID.to_owned()]);
    let running = install.start().await.unwrap();
    let ch = api::admin(&running.cfg.api.admin_socket).await;
    calls::create_project(&ch, "acme").await.unwrap();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    loop {
        match calls::register_provider(&ch, "acme", "claude").await {
            Ok(()) => break,
            Err(e) => {
                assert!(
                    tokio::time::Instant::now() < deadline,
                    "provider writes stay refused: {e:?}"
                );
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        }
    }
    assert!(
        !logs().contains("rejected served provider profiles"),
        "{}",
        logs()
    );
    stop(running).await;
}

// contract: PRV-001
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn prv_001_lint_failure_logs_each_reason() {
    // A content error on the sentinel refuses provider writes, and the log says why: the
    // profile, the field, the severity and the gateway's text.
    let install = Install::new().await;
    install.gateway.set_lint(true, vec![SENTINEL_ID.to_owned()]);
    let running = install.start().await.unwrap();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    while !logs().contains("provider lint finding") {
        assert!(tokio::time::Instant::now() < deadline, "no finding logged");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let text = logs();
    let line = text
        .lines()
        .find(|l| l.contains("provider lint finding"))
        .unwrap();
    for part in [
        "arc-fort-probe-sentinel",
        "field=id",
        "severity=error",
        "profile 'arc-fort-probe-sentinel' is rejected by script",
    ] {
        assert!(line.contains(part), "{part}: {line}");
    }
    let ch = api::admin(&running.cfg.api.admin_socket).await;
    calls::create_project(&ch, "acme").await.unwrap();
    let refused = calls::register_provider(&ch, "acme", "claude")
        .await
        .unwrap_err();
    assert_eq!(
        refused.code(),
        tonic::Code::FailedPrecondition,
        "{refused:?}"
    );
    stop(running).await;
}
