//! SPA-515: the actual daemon starts its default-enabled console, while explicit off never binds.

use std::time::Duration;

use fort_testkit::idp::FakeIdp;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use toml::{Table, Value};

use super::oidc;
use super::support::{Install, stop};

fn console(install: &mut Install, addr: std::net::SocketAddr, enabled: Option<bool>) {
    let mut table = Table::new();
    table.insert("listen".into(), Value::String(addr.to_string()));
    table.insert("public_url".into(), Value::String(format!("http://{addr}")));
    if let Some(enabled) = enabled {
        table.insert("enabled".into(), Value::Boolean(enabled));
    }
    install.table.insert("console".into(), Value::Table(table));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn spa_515_default_console_serves_after_full_daemon_startup() {
    // contract: CON-006
    // contract: API-001
    let idp = FakeIdp::start().await.unwrap();
    let mut install = oidc::with_issuer(&idp).await;
    let lease = crate::test_ports::lease();
    let addr = lease.addr();
    console(&mut install, addr, None);
    let running = install.start().await.unwrap();
    assert!(running.cfg.console.enabled);
    assert_eq!(
        install.notified(Duration::from_secs(5)).as_deref(),
        Some("READY=1")
    );
    let response = tokio::time::timeout(Duration::from_secs(5), async {
        let mut socket = tokio::net::TcpStream::connect(addr).await.unwrap();
        socket
            .write_all(b"GET / HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        let mut response = Vec::new();
        socket.read_to_end(&mut response).await.unwrap();
        response
    })
    .await
    .unwrap();
    assert!(response.starts_with(b"HTTP/1.1 200"));
    stop(running).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn spa_515_disabled_console_does_not_bind_an_occupied_port() {
    // No OIDC is configured: neither issuer validation nor console bind may run when off.
    let mut install = Install::new().await;
    let lease = crate::test_ports::lease();
    let addr = lease.addr();
    let held = std::net::TcpListener::bind(addr).unwrap();
    console(&mut install, addr, Some(false));
    let running = install.start().await.unwrap();
    assert!(!running.cfg.console.enabled);
    assert_eq!(
        install.notified(Duration::from_secs(5)).as_deref(),
        Some("READY=1")
    );
    assert_eq!(held.local_addr().unwrap(), addr);
    stop(running).await;
}
