//! The console's own series are on fortd's `/metrics` page (SPA-541; design/17 §2.3).

use std::net::SocketAddr;
use std::time::Duration;

use toml::Value;

use super::support::{Install, stop};
use super::{console_http, disk_metric, oidc};

/// The page text once the metrics listener is serving: retried for up to 5 s while it binds.
async fn page(addr: SocketAddr) -> String {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        if let Some(text) = disk_metric::scrape(addr).await
            && text.contains("fort_build_info")
        {
            return text;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "the metrics page did not come up"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

/// A scrape right now (the listener is already serving).
async fn scrape(addr: SocketAddr) -> String {
    disk_metric::scrape(addr).await.expect("a scrape")
}

/// Turns the console on at the leased `port`, as `shutdown_streams.rs` does.
fn console_on(install: &mut Install, port: u16) {
    let mut console = toml::Table::new();
    console.insert("enabled".into(), Value::Boolean(true));
    console.insert("listen".into(), Value::String(format!("127.0.0.1:{port}")));
    console.insert(
        "public_url".into(),
        Value::String(format!("http://127.0.0.1:{port}")),
    );
    install
        .table
        .insert("console".into(), Value::Table(console));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn console_metrics_are_on_the_metrics_page() {
    // The four `fort_console_*` series are on `:7449` with the console on, at zero before any
    // console request, and they move with the console's own counters: a refused request and a
    // sign-in. A second, unshared `ConsoleMetrics` would stay at zero in steps 2 and 3.
    let idp = fort_testkit::idp::FakeIdp::start().await.unwrap();
    let mut install = oidc::with_issuer(&idp).await;
    // Leased for the whole test, not read from `bind(0)` (SPA-479).
    let port_lease = crate::test_ports::lease();
    let port = port_lease.port();
    console_on(&mut install, port);
    let running = install.start().await.unwrap();
    let metrics = running.cfg.metrics.listen;
    let addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();

    // 1. No console request has been made yet, so every series is at zero.
    let text = page(metrics).await;
    for line in [
        "fort_console_sessions 0",
        "fort_console_logins_total{result=\"ok\"} 0",
        "fort_console_rejected_total{reason=\"content_type\"} 0",
        "fort_console_ledger_failures_total 0",
    ] {
        assert!(text.contains(line), "missing `{line}` in:\n{text}");
    }

    // 2. A console API call that is not binary gRPC-web is refused 415, before any session
    //    check, and counted.
    let refused = console_http::send(
        addr,
        "POST",
        "/fort.v1.AgentService/WatchAgents",
        &[
            ("Content-Type", "application/json".to_owned()),
            ("Origin", format!("http://127.0.0.1:{port}")),
        ],
        b"{}",
    )
    .await;
    assert_eq!(refused.status, 415);
    let text = scrape(metrics).await;
    assert!(
        text.contains("fort_console_rejected_total{reason=\"content_type\"} 1"),
        "{text}"
    );

    // 3. A sign-in is counted and holds one session.
    let _signed_in = console_http::sign_in(&idp, addr, "alice").await;
    let text = scrape(metrics).await;
    assert!(
        text.contains("fort_console_logins_total{result=\"ok\"} 1"),
        "{text}"
    );
    assert!(text.contains("fort_console_sessions 1"), "{text}");
    stop(running).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn no_console_series_when_the_console_is_off() {
    // A default install has the console off: the page is up and carries no `fort_console_`
    // text at all.
    let install = Install::new().await;
    let running = install.start().await.unwrap();
    let text = page(running.cfg.metrics.listen).await;
    assert!(!text.contains("fort_console_"), "{text}");
    stop(running).await;
}
