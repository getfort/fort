//! Unit tests for the bollard adapter: error mapping, bounded calls and stream forwarding.

use std::collections::VecDeque;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::{Context, Poll};
use std::time::Duration;

use futures_core::Stream;

use super::{DockerError, Error, bounded, forward, map_error, serves_api};

fn server(status_code: u16) -> Error {
    let message = "secret-looking docker text".to_owned();
    Error::DockerResponseServerError {
        status_code,
        message,
    }
}

// design/10 §4: (each bollard error class, no Docker text, every call bounded)
#[tokio::test]
async fn bollard_error_mapping() {
    let stream = Error::DockerStreamError {
        error: "manifest unknown".to_owned(),
    };
    let cases = [
        (server(404), DockerError::NotFound),
        (server(401), DockerError::Unauthorized),
        (server(403), DockerError::Unauthorized),
        (server(500), DockerError::Failed),
        (Error::RequestTimeoutError, DockerError::Timeout),
        (
            io::Error::from(io::ErrorKind::ConnectionRefused).into(),
            DockerError::Unavailable,
        ),
        (
            Error::SocketNotFoundError("/run/docker.sock".to_owned()),
            DockerError::Unavailable,
        ),
        (stream, DockerError::Failed),
    ];
    for (e, want) in cases {
        assert_eq!(map_error(&e), want, "{e:?}");
        assert!(!map_error(&e).to_string().contains("docker text"));
    }
    let hung = std::future::pending::<Result<(), Error>>();
    let r = bounded(Duration::from_millis(5), hung).await;
    assert_eq!(r, Err(DockerError::Timeout));
}

/// Yields `items`, then hangs (`hang`) or ends; records being dropped.
struct Scripted {
    items: VecDeque<u8>,
    hang: bool,
    dropped: Arc<AtomicBool>,
}

impl Scripted {
    fn new(items: &[u8], hang: bool) -> (Self, Arc<AtomicBool>) {
        let dropped = Arc::new(AtomicBool::new(false));
        let items = items.iter().copied().collect();
        let s = Self {
            items,
            hang,
            dropped: Arc::clone(&dropped),
        };
        (s, dropped)
    }
}

impl Stream for Scripted {
    type Item = Result<u8, Error>;
    fn poll_next(mut self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        match self.items.pop_front() {
            Some(i) => Poll::Ready(Some(Ok(i))),
            None if self.hang => Poll::Pending,
            None => Poll::Ready(None),
        }
    }
}

impl Drop for Scripted {
    fn drop(&mut self) {
        self.dropped.store(true, Ordering::SeqCst);
    }
}

/// Waits (at most 1 s) for the forwarding task to drop its upstream stream.
async fn dropped_soon(flag: &AtomicBool) -> bool {
    for _ in 0..200 {
        if flag.load(Ordering::SeqCst) {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    false
}

// design/10 §4: dropping the receiver ends the forwarding task while Docker sends nothing
#[tokio::test]
async fn forward_ends_when_receiver_dropped() {
    let (stream, dropped) = Scripted::new(&[], true);
    let rx = forward(stream, Some, None);
    tokio::time::sleep(Duration::from_millis(20)).await;
    assert!(
        !dropped.load(Ordering::SeqCst),
        "a live receiver keeps the stream"
    );
    drop(rx);
    assert!(dropped_soon(&dropped).await, "upstream stream not dropped");
}

// design/10 §4: a bounded (non-follow) read that hangs ends with one Timeout
#[tokio::test]
async fn forward_bounded_read_times_out() {
    let (stream, dropped) = Scripted::new(&[1, 2], true);
    let mut rx = forward(stream, Some, Some(Duration::from_millis(50)));
    assert_eq!(rx.recv().await, Some(Ok(1)));
    assert_eq!(rx.recv().await, Some(Ok(2)));
    assert_eq!(rx.recv().await, Some(Err(DockerError::Timeout)));
    assert_eq!(rx.recv().await, None);
    assert!(dropped.load(Ordering::SeqCst));
}

// design/10 §4: a read that finishes in time ends cleanly, with no Timeout
#[tokio::test]
async fn forward_finite_read_ends_cleanly() {
    let (stream, _) = Scripted::new(&[7], false);
    let mut rx = forward(stream, Some, Some(Duration::from_millis(200)));
    assert_eq!(rx.recv().await, Some(Ok(7)));
    assert_eq!(rx.recv().await, None);
}

// design/11 §1: Docker Engine ≥ 28.0 (API 1.48) is the baseline; anything else fails closed
#[test]
fn engine_api_floor() {
    let ok = [
        ("1.24", "1.48"),
        ("1.24", "1.51"),
        ("1.44", "1.52"),
        ("1.48", "1.48"),
    ];
    for (min, max) in ok {
        assert!(serves_api(Some(min), Some(max)), "{min}..={max}");
    }
    let bad = [
        ("1.24", "1.47"),
        ("1.49", "1.53"),
        ("1.24", "2"),
        ("x", "1.51"),
        ("1.24", ""),
    ];
    for (min, max) in bad {
        assert!(!serves_api(Some(min), Some(max)), "{min}..={max}");
    }
    assert!(!serves_api(None, Some("1.51")));
    assert!(!serves_api(Some("1.24"), None));
}
