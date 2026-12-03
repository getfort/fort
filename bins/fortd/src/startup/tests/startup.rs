//! Start-up contract tests, run in-process on the harness.

use std::time::Duration;

use fort_core::ledger::payload::EntryBody;

use std::os::unix::fs::PermissionsExt as _;

use super::support::{Install, stop};

/// Connects to every listener fortd binds itself.
async fn all_bound(cfg: &fort_config::DaemonConfig) {
    for (name, addr) in [
        ("api", cfg.api.listen),
        ("metrics", cfg.metrics.listen),
        ("gate", cfg.gate.listen),
        ("otlp", cfg.ledger.otlp.listen),
    ] {
        tokio::net::TcpStream::connect(addr)
            .await
            .unwrap_or_else(|e| panic!("{name} {addr}: {e}"));
    }
    for path in [&cfg.interceptor.socket, &cfg.api.admin_socket] {
        tokio::net::UnixStream::connect(path)
            .await
            .unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    }
}

// contract: OPS-003
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ops_003_ready_after_listeners() {
    let install = Install::new().await;
    assert_eq!(
        install.notified(Duration::ZERO),
        None,
        "nothing before start"
    );
    let running = install.start().await.unwrap();
    assert_eq!(
        install.notified(Duration::from_secs(5)).as_deref(),
        Some("READY=1")
    );
    all_bound(&running.cfg).await;
    stop(running).await;
    assert_eq!(
        install.notified(Duration::from_secs(5)).as_deref(),
        Some("STOPPING=1")
    );
}

/// An install record with `overrides`, otherwise design/11 §2.3's example.
fn install_json(overrides: &[&str]) -> String {
    let overrides: Vec<String> = overrides.iter().map(|o| format!("\"{o}\"")).collect();
    format!(
        r#"{{"fort_version": "0.1.0", "openshell_version": "0.1.5",
        "previous": {{"fort_version": null, "openshell_version": null}},
        "docker0_ip": "172.17.0.1", "api_addr": "10.0.1.12", "tools_subnet": "172.30.0.0/24",
        "firewall": "nftables", "rendered": {{}}, "held_packages": [],
        "time_wait_unit": null, "overrides": [{}], "updated_at": "2026-10-22T10:00:00Z"}}"#,
        overrides.join(", ")
    )
}

fn overrides(entries: &[EntryBody]) -> Vec<String> {
    entries
        .iter()
        .filter_map(|e| match e {
            EntryBody::InstallOverride(o) => Some(o.check.clone()),
            _ => None,
        })
        .collect()
}

// contract: OPS-005
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ops_005_override_ledgered() {
    let install = Install::new().await;
    let record = install.path("data/install.json");
    std::fs::write(&record, install_json(&["kernel", "docker_version"])).unwrap();
    stop(install.start().await.unwrap()).await;
    assert_eq!(
        overrides(&install.system().await),
        ["kernel", "docker_version"]
    );
    stop(install.start().await.unwrap()).await;
    assert_eq!(
        overrides(&install.system().await).len(),
        2,
        "a second start records none"
    );
}

// contract: LED-018
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn led_018_not_ready_on_corrupt_ledger() {
    let install = Install::new().await;
    stop(install.start().await.unwrap()).await;
    assert!(install.notified(Duration::from_secs(1)).is_some());
    while install.notified(Duration::from_millis(50)).is_some() {}
    // One stored entry's bytes changed in place: it no longer hashes to what it claims.
    let path = install.path("data/ledger.db");
    let mut bytes = std::fs::read(&path).unwrap();
    let at: Vec<usize> = (0..bytes.len().saturating_sub(11))
        .filter(|&i| &bytes[i..i + 11] == b"daemon_stop")
        .collect();
    assert!(!at.is_empty(), "a daemon_stop entry");
    for i in at {
        bytes[i + 10] = b'q';
    }
    std::fs::write(&path, bytes).unwrap();
    let f = install.refused(install.options()).await;
    assert_ne!(f.exit, 0, "{f:?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn daemon_start_records_the_downtime_window() {
    // design/04 §3.7 step 6, architecture §F7: a restart's `daemon_start` names the previous
    // run's last entry time and how long fortd was down (gate 3 round 2).
    let install = Install::new().await;
    stop(install.start().await.unwrap()).await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    stop(install.start().await.unwrap()).await;
    let system = install.system().await;
    let starts: Vec<_> = system
        .iter()
        .filter_map(|e| match e {
            EntryBody::DaemonStart(d) => Some(d),
            _ => None,
        })
        .collect();
    assert_eq!(starts.len(), 2);
    assert!(
        starts[0].previous_stop.is_none(),
        "a first start has no previous stop"
    );
    let prev = starts[1]
        .previous_stop
        .as_ref()
        .expect("the restart names its previous stop");
    assert!(prev.clean, "the first run ended with daemon_stop");
    assert!(prev.last_ts.is_some(), "last_ts");
    let down = prev.downtime_ms.expect("downtime_ms");
    assert!(down.get() >= 150, "downtime {} ms", down.get());
}

// design/07 §3.10, design/11 §3.3: nothing but fortd makes `run/icp` (the harness no longer does).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn icp_dir_is_created_at_start() {
    let install = Install::new().await;
    let icp = install.path("run/icp");
    assert!(!icp.exists(), "the harness must not pre-create it");
    let running = install.start().await.unwrap();
    let meta = std::fs::metadata(&icp).unwrap();
    assert!(meta.is_dir());
    assert_eq!(meta.permissions().mode() & 0o7777, 0o750);
    stop(running).await;
}

// contract: OPS-018 (a socket directory that is not as design/11 says is a host fault a restart
// cannot fix: exit 78, nothing bound, READY never sent)
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ops_018_icp_dir_wrong_mode_exits_78() {
    let install = Install::new().await;
    let icp = install.path("run/icp");
    std::fs::create_dir(&icp).unwrap();
    std::fs::set_permissions(&icp, std::fs::Permissions::from_mode(0o755)).unwrap();
    let f = install.refused(install.options()).await;
    assert_eq!(f.exit, crate::startup::EX_CONFIG, "{f:?}");
    assert!(!icp.join("validate.sock").exists(), "nothing was bound");
}

// contract: OPS-012 (the keep-alives flow from a healthy daemon: every beat, the write probe and
// the reconciler are wired and fresh)
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ops_012_watchdog_keepalives_from_a_healthy_daemon() {
    let install = Install::new().await;
    let opts = crate::startup::StartOptions {
        watchdog: Some(Duration::from_millis(500)),
        ..install.options()
    };
    let running = install.start_with(opts).await.unwrap();
    assert_eq!(
        install.notified(Duration::from_secs(5)).as_deref(),
        Some("READY=1")
    );
    let mut pings = 0;
    while pings < 3 {
        match install.notified(Duration::from_secs(10)).as_deref() {
            Some("WATCHDOG=1") => pings += 1,
            other => panic!("expected a keep-alive, got {other:?} after {pings}"),
        }
    }
    stop(running).await;
}

// contract: OPS-012 (not under systemd the task does not run)
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ops_012_watchdog_off_without_a_period() {
    let install = Install::new().await;
    let running = install.start().await.unwrap();
    assert_eq!(
        install.notified(Duration::from_secs(5)).as_deref(),
        Some("READY=1")
    );
    assert_eq!(install.notified(Duration::from_secs(2)), None);
    stop(running).await;
}
