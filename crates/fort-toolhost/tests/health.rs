//! `NetProbe` over loopback sockets (design/10 §3.11); plain comments, no contract ID (ARC-018).

#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use std::net::SocketAddr;
use std::time::Duration;

use fort_core::policy_ir::HealthCheck;
use fort_toolhost::{HealthProbe, NetProbe};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::oneshot;

const TIMEOUT: Duration = Duration::from_millis(500);

fn http(path: &str) -> HealthCheck {
    HealthCheck::Http { path: path.into() }
}

/// A one-shot server: reads the request head, answers `reply` after `delay` (each part sent
/// 20 ms apart), returns the head.
async fn serve(reply: Vec<Vec<u8>>, delay: Duration) -> (SocketAddr, oneshot::Receiver<String>) {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    let (tx, rx) = oneshot::channel();
    tokio::spawn(async move {
        let (mut s, _) = l.accept().await.unwrap();
        let mut head = Vec::new();
        let mut b = [0u8; 512];
        while !head.ends_with(b"\r\n\r\n") {
            let n = s.read(&mut b).await.unwrap();
            if n == 0 {
                break;
            }
            head.extend_from_slice(&b[..n]);
        }
        tokio::time::sleep(delay).await;
        for part in reply {
            let _ = s.write_all(&part).await;
            let _ = s.flush().await;
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        let _ = tx.send(String::from_utf8_lossy(&head).into_owned());
    });
    (addr, rx)
}

// 2xx is healthy; the request carries the path, the relay token and `Connection: close`.
#[tokio::test]
async fn http_2xx_is_healthy() {
    let (addr, req) = serve(
        vec![b"HTTP/1.1 204 No Content\r\n\r\n".to_vec()],
        Duration::ZERO,
    )
    .await;
    assert!(
        NetProbe
            .check(addr, &http("/healthz"), "tok", TIMEOUT)
            .await
    );
    let req = req.await.unwrap();
    assert!(req.starts_with("GET /healthz HTTP/1.1\r\n"));
    assert!(req.contains("\r\nx-fort-relay-token: tok\r\n"));
    assert!(req.contains("\r\nConnection: close\r\n"));
}

// A non-2xx status, a truncated status line, 1 KiB without a line end, or no reply within the
// timeout is unhealthy.
#[tokio::test]
async fn http_non_2xx_garbage_and_slow_unhealthy() {
    let ok = b"HTTP/1.1 200 OK\r\n\r\n".to_vec();
    for (reply, delay) in [
        (b"HTTP/1.1 500 Internal\r\n\r\n".to_vec(), 0),
        (b"HTTP/1.1 2\r\n\r\n".to_vec(), 0),
        (vec![b'a'; 2048], 0),
        (b"HTTP/1.1 200 OK".to_vec(), 0),
        (ok, 5),
    ] {
        let (addr, _req) = serve(vec![reply], Duration::from_secs(delay)).await;
        assert!(!NetProbe.check(addr, &http("/h"), "tok", TIMEOUT).await);
    }
}

// The 1 KiB bound holds however the reply is split: a status line whose CRLF ends past 1,024
// bytes is unhealthy, one that ends exactly at 1,024 is healthy.
#[tokio::test]
async fn http_status_line_bound_fragmented() {
    let line = |len: usize| {
        let mut l = b"HTTP/1.1 200 ".to_vec();
        l.resize(len - 2, b'a');
        l.extend_from_slice(b"\r\n\r\n");
        l
    };
    for (len, healthy) in [(1_100, false), (1_024, true)] {
        let mut first = line(len);
        let second = first.split_off(1_000);
        let (addr, _req) = serve(vec![first, second], Duration::ZERO).await;
        let got = NetProbe.check(addr, &http("/h"), "tok", TIMEOUT).await;
        assert_eq!(got, healthy, "status line of {len} bytes");
    }
}

// A path or token that could inject a header is unhealthy without any connection. TCP: a
// listener is healthy, a closed port is not.
#[tokio::test]
async fn http_bad_path_no_io_and_tcp() {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    for (path, token) in [("/a\r\nX: y", "tok"), ("h", "tok"), ("/h", "t\r\nX: y")] {
        assert!(!NetProbe.check(addr, &http(path), token, TIMEOUT).await);
    }
    let accepted = tokio::time::timeout(Duration::from_millis(100), l.accept()).await;
    assert!(accepted.is_err(), "no connection was made");
    let tcp = HealthCheck::Tcp;
    assert!(NetProbe.check(addr, &tcp, "tok", TIMEOUT).await);
    drop(l);
    assert!(!NetProbe.check(addr, &tcp, "tok", TIMEOUT).await);
}
