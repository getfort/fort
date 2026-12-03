//! Readiness and listeners: READY=1 is not blocked by the relay, a refusing tool host names
//! itself in `/readyz`, fortd listens on exactly its configured sockets, and a held instance
//! lock exits 75.

use std::time::Duration;

use fort_api::Readiness;
use fort_toolhost::relay::HostAddrs as _;

use super::support::{Install, stop};
use crate::startup::EX_TEMPFAIL;

fn readiness(r: &crate::startup::Running) -> Readiness {
    *r.readiness.borrow()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn relay_unbound_does_not_block_ready() {
    // On a host with no docker0 the relay keeps retrying, and fortd is ready all the same; on
    // one with docker0 (CI runners) it binds, and fortd is ready too.
    let install = Install::new().await;
    let running = install.start().await.unwrap();
    assert_eq!(
        install.notified(Duration::from_secs(5)).as_deref(),
        Some("READY=1")
    );
    assert_eq!(readiness(&running), Readiness::Ready);
    stop(running).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn toolhost_unavailable_names_readyz() {
    let install = Install::new().await;
    std::fs::remove_file(install.path("keys/toolsecrets.kek")).unwrap();
    let running = install.start().await.unwrap();
    assert_eq!(
        install.notified(Duration::from_secs(5)).as_deref(),
        Some("READY=1")
    );
    assert_eq!(
        readiness(&running),
        Readiness::NotReady("toolhost_unavailable")
    );
    stop(running).await;
}

/// Every TCP address this process listens on, from `lsof`, where it exists.
fn listening() -> Option<Vec<std::net::SocketAddr>> {
    let pid = std::process::id().to_string();
    let out = std::process::Command::new("lsof")
        .args(["-a", "-p", &pid, "-iTCP", "-sTCP:LISTEN", "-nP", "-Fn"])
        .output()
        .ok()?;
    let text = String::from_utf8_lossy(&out.stdout);
    let addrs = text.lines().filter_map(|l| l.strip_prefix('n'));
    Some(addrs.map(|a| a.parse().unwrap()).collect())
}

// contract: ARC-007
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn arc_007_listeners_bound_exactly() {
    let install = Install::new().await;
    let running = install.start().await.unwrap();
    assert_eq!(
        install.notified(Duration::from_secs(5)).as_deref(),
        Some("READY=1")
    );
    let c = &running.cfg;
    let configured = [
        c.api.listen,
        c.metrics.listen,
        c.gate.listen,
        c.ledger.otlp.listen,
    ];
    for a in configured {
        tokio::net::TcpStream::connect(a).await.unwrap();
    }
    if let Some(found) = listening() {
        // The fake gateway runs in this process too; only fortd's own listeners are compared.
        let endpoint = install.gateway.endpoint();
        let gateway: std::net::SocketAddr =
            endpoint.trim_start_matches("https://").parse().unwrap();
        let mut found: Vec<_> = found.into_iter().filter(|a| *a != gateway).collect();
        // The relay binds the docker0 interface by name (TLH-013), so it listens where the host
        // has docker0 (CI runners do) and keeps retrying where it has none. Where it listens, it
        // is on docker0's own IPv4 address and the configured port, nowhere else.
        let docker0 = fort_toolhost::relay::SystemAddrs.interface_v4("docker0");
        let relay = docker0.map(|ip| std::net::SocketAddr::from((ip, c.openshell.relay_port)));
        found.retain(|a| Some(*a) != relay);
        found.sort_unstable();
        found.dedup();
        let mut want = configured.to_vec();
        want.sort_unstable();
        assert_eq!(found, want, "listening addresses (ARC-007)");
    }
    stop(running).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn fortd_lock_held_exits_75() {
    let install = Install::new().await;
    let first = install.start().await.unwrap();
    assert_eq!(
        install.notified(Duration::from_secs(5)).as_deref(),
        Some("READY=1")
    );
    let f = install.refused(install.options()).await;
    assert_eq!(f.exit, EX_TEMPFAIL, "{f:?}");
    stop(first).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn metrics_disabled_binds_no_port() {
    // Gate 3 round 7: with `metrics.enabled = false` the metrics listener is neither bound nor
    // served, so its port being taken does not stop fortd.
    let mut install = Install::new().await;
    let metrics = install
        .table
        .get_mut("metrics")
        .unwrap()
        .as_table_mut()
        .unwrap();
    metrics.insert("enabled".into(), toml::Value::Boolean(false));
    let taken = std::net::TcpListener::bind(install.config().metrics.listen).unwrap();
    let running = install.start().await.unwrap();
    assert_eq!(
        install.notified(Duration::from_secs(5)).as_deref(),
        Some("READY=1")
    );
    drop(taken);
    let port = running.cfg.metrics.listen;
    assert!(
        tokio::net::TcpStream::connect(port).await.is_err(),
        "a metrics port is open"
    );
    stop(running).await;
}

// Shutdown's NotReady("shutting_down") is terminal: a repair that finishes while ingress
// drains (the repair watcher runs until the background group stops) never publishes Ready.
#[test]
fn repair_during_shutdown_keeps_not_ready() {
    use crate::startup::{Failures, SHUTTING_DOWN};
    let (tx, rx) = tokio::sync::watch::channel(Readiness::Ready);
    let tx = std::sync::Arc::new(tx);
    let failures = Failures::new(tx.clone(), true, false);
    failures.publish();
    assert_eq!(*rx.borrow(), Readiness::NotReady("reapply_needed"));
    tx.send_replace(Readiness::NotReady(SHUTTING_DOWN));
    failures.clear_reapply_needed();
    assert_eq!(*rx.borrow(), Readiness::NotReady(SHUTTING_DOWN));
    // Before shutdown, the same repair does make it ready.
    let (tx, rx) = tokio::sync::watch::channel(Readiness::Ready);
    let failures = Failures::new(std::sync::Arc::new(tx), true, false);
    failures.publish();
    failures.clear_reapply_needed();
    assert_eq!(*rx.borrow(), Readiness::Ready);
}
