//! Tool-server health checks (design/10 §3.11): HTTP `GET` with the relay token (2xx in time), or
//! a TCP connect. The client is minimal: `Connection: close`, only the status line (≤ 1 KiB).

use std::net::SocketAddr;
use std::time::Duration;

use async_trait::async_trait;
use fort_core::policy_ir::HealthCheck;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use zeroize::Zeroizing;

const MAX_STATUS_LINE: usize = 1024;

/// One health check of one container; `true` means healthy. Tests script the answers.
#[async_trait]
pub trait HealthProbe: Send + Sync {
    /// Checks `addr` as `check` says, within `timeout`. Every error is unhealthy.
    async fn check(
        &self,
        addr: SocketAddr,
        check: &HealthCheck,
        token: &str,
        timeout: Duration,
    ) -> bool;
}

/// The real probe, over tokio sockets.
#[derive(Clone, Copy, Debug, Default)]
pub struct NetProbe;

#[async_trait]
impl HealthProbe for NetProbe {
    async fn check(
        &self,
        addr: SocketAddr,
        check: &HealthCheck,
        token: &str,
        timeout: Duration,
    ) -> bool {
        let run = async {
            match check {
                HealthCheck::Tcp => TcpStream::connect(addr).await.is_ok(),
                HealthCheck::Http { path } => http_ok(addr, path, token).await,
            }
        };
        tokio::time::timeout(timeout, run).await.unwrap_or(false)
    }
}

/// Visible ASCII only: cannot split the request line or add a header.
fn header_safe(s: &str) -> bool {
    s.bytes().all(|b| b.is_ascii_graphic())
}

/// `GET path`, then whether the status line says `HTTP/1.x 2xx`.
async fn http_ok(addr: SocketAddr, path: &str, token: &str) -> bool {
    if !path.starts_with('/') || !header_safe(path) || !header_safe(token) {
        return false;
    }
    let Ok(mut stream) = TcpStream::connect(addr).await else {
        return false;
    };
    let request = Zeroizing::new(format!(
        "GET {path} HTTP/1.1\r\nHost: {addr}\r\nx-fort-relay-token: {token}\r\n\
         Connection: close\r\n\r\n"
    ));
    if stream.write_all(request.as_bytes()).await.is_err() {
        return false;
    }
    let mut buf = Vec::with_capacity(128);
    let mut chunk = [0u8; 256];
    // Each read is capped at the room left, so the line and its CRLF fit in MAX_STATUS_LINE
    // however the reply is fragmented.
    while buf.len() < MAX_STATUS_LINE {
        let room = MAX_STATUS_LINE.saturating_sub(buf.len()).min(chunk.len());
        let Some(into) = chunk.get_mut(..room) else {
            break;
        };
        match stream.read(into).await {
            Ok(0) | Err(_) => break,
            Ok(n) => buf.extend_from_slice(into.get(..n).unwrap_or_default()),
        }
        if let Some(end) = buf.windows(2).position(|w| w == b"\r\n") {
            return status_is_2xx(buf.get(..end).unwrap_or_default());
        }
    }
    false
}

/// `HTTP/1.0 2xx` or `HTTP/1.1 2xx`, followed by a space or the end of the line.
fn status_is_2xx(line: &[u8]) -> bool {
    let Some(rest) = line
        .strip_prefix(b"HTTP/1.1 ")
        .or_else(|| line.strip_prefix(b"HTTP/1.0 "))
    else {
        return false;
    };
    match rest {
        [b'2', a, b, tail @ ..] => {
            a.is_ascii_digit() && b.is_ascii_digit() && tail.first().is_none_or(|c| *c == b' ')
        }
        _ => false,
    }
}
