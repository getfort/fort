//! The listener's connection limits (M22b, #190 review): a client that never finishes its
//! headers is closed after `HEADER_READ_TIMEOUT`, one that negotiates `h2` and never sends its
//! preface after `idle_timeout`, and at most `max_connections` are served at once. The header
//! test serves its connection over an in-memory pipe: a paused clock jumps past socket events
//! that are only late on a loaded machine (SPA-451), and a pipe has none.

use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

use super::harness::{LIMITS, Opts, console_config, world};
use super::served::{operator_cert, tls_client};
use crate::serve::serve_io;
use crate::{HEADER_READ_TIMEOUT, Limits, load_tls, start};

/// Serves the world's console on a loopback port with `limits` until the token is cancelled.
async fn listening(limits: Limits) -> (std::net::SocketAddr, CancellationToken) {
    let w = world(Opts::default()).await;
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let running = start(w.console.clone(), listener, None, limits)
        .await
        .unwrap();
    let stop = CancellationToken::new();
    tokio::spawn(running.run(stop.clone()));
    (addr, stop)
}

/// Reads until the server closes; the bytes it sent.
async fn until_closed(io: &mut (impl AsyncRead + Unpin)) -> Vec<u8> {
    let mut out = Vec::new();
    let _ = io.read_to_end(&mut out).await;
    out
}

#[tokio::test]
async fn console_closes_unfinished_headers() {
    // The world's IdP fetch is real HTTP, so it runs before the clock is paused.
    let w = world(Opts::default()).await;
    tokio::time::pause();
    // Half a request, and a connection that never sends a byte: both closed at the timeout.
    for sent in [b"GET / HTTP/1.1\r\nhost: 127.0.0.1\r\n".as_slice(), b""] {
        let (mut client, server) = tokio::io::duplex(64 * 1024);
        let t0 = Instant::now();
        let console = tokio::spawn(serve_io(server, w.console.clone(), LIMITS));
        client.write_all(sent).await.unwrap();
        let closed = tokio::time::timeout(HEADER_READ_TIMEOUT * 2, until_closed(&mut client)).await;
        let out = closed.expect("the console closes the connection");
        assert!(t0.elapsed() >= HEADER_READ_TIMEOUT, "{:?}", t0.elapsed());
        assert!(!out.starts_with(b"HTTP/1.1 200"), "{out:?}");
        console.await.unwrap();
    }
}

#[tokio::test]
async fn console_connection_cap() {
    let (addr, stop) = listening(Limits {
        max_connections: 1,
        ..LIMITS
    })
    .await;
    // The first connection holds the only slot; the second is accepted only once it closes.
    let first = TcpStream::connect(addr).await.unwrap();
    tokio::time::sleep(Duration::from_millis(100)).await;
    let mut second = TcpStream::connect(addr).await.unwrap();
    second
        .write_all(b"GET / HTTP/1.1\r\nhost: 127.0.0.1\r\nconnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut byte = [0u8; 1];
    let waiting = tokio::time::timeout(Duration::from_millis(300), second.read(&mut byte)).await;
    assert!(waiting.is_err(), "served while the cap was reached");
    drop(first);
    let out = tokio::time::timeout(Duration::from_secs(5), until_closed(&mut second))
        .await
        .expect("served once the slot frees");
    assert!(out.starts_with(b"HTTP/1.1 200"), "{out:?}");
    stop.cancel();
}

#[tokio::test]
async fn console_closes_silent_h2() {
    // TLS completes with ALPN h2, then no HTTP/2 preface: closed once idle, not held forever.
    let w = world(Opts::default()).await;
    let (cert, key, ca) = operator_cert(&w.dir);
    let mut c = console_config(&Opts::default(), None);
    (c.tls_cert, c.tls_key) = (Some(cert), Some(key));
    let acceptor = load_tls(&c).unwrap().unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let limits = Limits {
        idle_timeout: Duration::from_millis(300),
        ..LIMITS
    };
    let svc = w.console.clone().with_tls(true);
    let running = start(svc, listener, Some(acceptor), limits).await.unwrap();
    let stop = CancellationToken::new();
    tokio::spawn(running.run(stop.clone()));
    let mut tls = tls_client(addr, &ca, &[b"h2"]).await;
    assert_eq!(tls.get_ref().1.alpn_protocol(), Some(b"h2".as_slice()));
    let mut out = Vec::new();
    let closed = tokio::time::timeout(Duration::from_secs(5), tls.read_to_end(&mut out)).await;
    assert!(closed.is_ok(), "the console closes a silent h2 connection");
    stop.cancel();
}
