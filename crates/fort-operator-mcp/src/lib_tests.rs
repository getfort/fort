#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::io::ErrorKind;
use std::sync::Arc;
use std::time::Duration;

use fort_core::SystemClock;
use tokio::io::{AsyncWriteExt, DuplexStream};
use tokio::task::JoinHandle;

use crate::server::INSTRUCTIONS;
use crate::test_support::{
    INIT, INITIALIZED, User, World, base_config, capture_logs, read_frame, send, spawn_server,
};
use crate::{McpConfig, McpError, Settings};

const CALL: &str = r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"fort_probe","arguments":{}}}"#;

/// A server past the `initialize` handshake.
async fn ready(
    cfg: &McpConfig,
    u: &User,
    broken: bool,
) -> (DuplexStream, JoinHandle<Result<(), McpError>>) {
    let (mut end, _, task) = spawn_server(cfg, u, None, broken);
    send(&mut end, INIT).await;
    read_frame(&mut end).await;
    send(&mut end, INITIALIZED).await;
    (end, task)
}

/// The server's exit within 1 s: `None` for exit 0, else the I/O error kind.
async fn exit_within_1s(task: JoinHandle<Result<(), McpError>>) -> Option<ErrorKind> {
    match tokio::time::timeout(Duration::from_secs(1), task)
        .await
        .expect("still running after 1 s")
        .unwrap()
    {
        Ok(()) => None,
        Err(McpError::Io(e)) => Some(e.kind()),
        Err(e) => panic!("{e:?}"),
    }
}

#[tokio::test]
async fn serve_exits_on_eof() {
    let w = World::new();
    let u = w.user();
    let (mut end, task) = ready(&w.config(&u), &u, false).await;
    end.shutdown().await.unwrap();
    assert_eq!(exit_within_1s(task).await, None);
}

#[tokio::test]
async fn serve_exits_on_eof_during_rpc() {
    let w = World::new();
    w.api
        .delay("IdentityService.WhoAmI", Duration::from_secs(5));
    let (_, bob) = w.two_users();
    let mut cfg = w.config(&bob);
    cfg.rpc_timeout = Duration::from_secs(10);
    let (mut end, task) = ready(&cfg, &bob, false).await;
    send(&mut end, CALL).await;
    for _ in 0..50 {
        if w.api.calls().is_empty() {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }
    assert_eq!(w.api.calls().len(), 1, "the RPC is in flight");
    end.shutdown().await.unwrap();
    assert_eq!(exit_within_1s(task).await, None);
}

#[tokio::test]
async fn serve_exit_1_on_broken_pipe() {
    let w = World::new();
    let u = w.user();
    let (mut end, task) = ready(&w.config(&u), &u, true).await;
    send(&mut end, CALL).await;
    assert_eq!(exit_within_1s(task).await, Some(ErrorKind::BrokenPipe));
}

#[tokio::test(flavor = "current_thread")]
async fn serve_exits_on_cold_eof() {
    let (_guard, logs) = capture_logs();
    let w = World::new();
    let u = w.user();
    let (mut end, _, task) = spawn_server(&w.config(&u), &u, None, false);
    end.shutdown().await.unwrap();
    assert_eq!(exit_within_1s(task).await, None);

    // A notification before `initialize`: refused, and its content is never logged.
    let (mut end, _, task) = spawn_server(&w.config(&u), &u, None, false);
    let note = r#"{"jsonrpc":"2.0","method":"notifications/initialized","params":{"_meta":{"m":"MARKER_FIRST_LINE"}}}"#;
    send(&mut end, note).await;
    assert_eq!(exit_within_1s(task).await, Some(ErrorKind::InvalidData));
    assert!(
        !logs.text().contains("MARKER_FIRST_LINE"),
        "{}",
        logs.text()
    );
}

#[test]
fn settings_refuse_out_of_range() {
    let base = || base_config("127.0.0.1:7443", "/x/fort/credentials/default.json".into());
    let ok = |c: &McpConfig| {
        Settings::from_config(c, &std::env::temp_dir(), Arc::new(SystemClock)).is_ok()
    };
    assert!(ok(&base()));
    let cases: [fn(&mut McpConfig); 9] = [
        |c| c.rpc_timeout = Duration::ZERO,
        |c| c.rpc_timeout = Duration::from_secs(121),
        |c| c.confirm_ttl = Duration::from_secs(9),
        |c| c.confirm_ttl = Duration::from_secs(601),
        |c| c.limits.untrusted_value_bytes = 255,
        |c| c.limits.untrusted_value_bytes = 65_537,
        |c| c.limits.raw_entry_bytes = 1_023,
        |c| c.limits.result_bytes = 8_191,
        |c| c.limits.result_bytes = 1_048_577,
    ];
    for (i, f) in cases.iter().enumerate() {
        let mut c = base();
        f(&mut c);
        assert!(!ok(&c), "case {i} accepted");
    }
}

#[test]
fn instructions_match_design() {
    let doc = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../docs/design/09-operator-mcp.md"
    );
    let doc = std::fs::read_to_string(doc).unwrap();
    let section = &doc[doc.find("### 2.4").unwrap()..];
    let start = section.find("```\n").unwrap() + 4;
    let end = start + section[start..].find("\n```").unwrap();
    assert_eq!(INSTRUCTIONS, &section[start..end]);
}
