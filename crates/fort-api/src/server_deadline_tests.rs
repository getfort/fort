//! A client deadline on a stream, through the real tonic server on a paused clock (API-005).
//! The server runs over an in-memory connection, so no real I/O races the virtual timers: both
//! start at one virtual instant and Fort's, 100 ms early, always fires first.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

use fort_core::identity::{Permission, Scope};
use fort_proto::v1::PutToolSecretRequest;
use fort_proto::v1::tool_service_client::ToolServiceClient;
use hyper_util::rt::TokioIo;
use tokio::io::{AsyncRead, AsyncWrite, DuplexStream, ReadBuf};
use tokio_util::sync::CancellationToken;
use tonic::Code;
use tonic::codegen::tokio_stream::{self, StreamExt as _};
use tonic::transport::server::{Connected, TcpConnectInfo};
use tonic::transport::{Channel, Endpoint, Uri};

use super::serve_incoming;
use super::tests::bearer;
use crate::authz::test_support::{Fixture, fixture};
use crate::error::tests::detail_of;

/// A connection that reports the TCP peer `TlsConn` reports, so the authz layer sees a TCP
/// caller exactly as in production (a bare `DuplexStream` has no connection info and would be
/// refused `Unauthenticated` before any deadline runs).
struct MemConn(DuplexStream);

impl Connected for MemConn {
    type ConnectInfo = TcpConnectInfo;

    fn connect_info(&self) -> TcpConnectInfo {
        let addr = |s: &str| Some(s.parse::<SocketAddr>().unwrap());
        TcpConnectInfo {
            local_addr: addr("127.0.0.1:7443"),
            remote_addr: addr("127.0.0.1:50000"),
        }
    }
}

impl AsyncRead for MemConn {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        b: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().0).poll_read(cx, b)
    }
}

impl AsyncWrite for MemConn {
    fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, b: &[u8]) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().0).poll_write(cx, b)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().0).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().0).poll_shutdown(cx)
    }
}

/// The API served over one in-memory connection, and a client channel on its other end.
async fn in_memory(f: &Fixture) -> (Channel, CancellationToken) {
    let (client, server) = tokio::io::duplex(64 * 1024);
    let incoming =
        tokio_stream::once(Ok::<_, io::Error>(MemConn(server))).chain(tokio_stream::pending());
    let (deps, token) = (f.deps.clone(), CancellationToken::new());
    let stop = token.clone();
    tokio::spawn(async move { serve_incoming(&deps, incoming, stop).await.unwrap() });
    let mut once = Some(client);
    let connector = tower::service_fn(move |_: Uri| {
        let io = once.take().map(TokioIo::new);
        async move { io.ok_or_else(|| io::Error::other("one connection")) }
    });
    let channel = Endpoint::from_static("http://in-memory")
        .connect_with_connector(connector)
        .await
        .unwrap();
    (channel, token)
}

/// A client-streaming call whose first message never comes, with a 1 s client deadline: the
/// status it ends with and the virtual time it took.
async fn stalled_put(ch: Channel, credentials: Option<&str>) -> (tonic::Status, Duration) {
    let never = tokio_stream::pending::<PutToolSecretRequest>();
    let mut req = match credentials {
        Some(token) => bearer(never, token),
        None => tonic::Request::new(never),
    };
    req.set_timeout(Duration::from_secs(1));
    let start = tokio::time::Instant::now();
    let st = ToolServiceClient::new(ch)
        .put_tool_secret(req)
        .await
        .unwrap_err();
    (st, start.elapsed())
}

#[tokio::test(start_paused = true)]
async fn client_deadline_on_a_stream_through_the_listener() {
    // contract: API-005 (a client's grpc-timeout on a client stream whose first message never
    // comes ends with Fort's ErrorDetail, never tonic's bare CANCELLED), at exactly the layer's
    // early cut: 900 ms of a 1 s deadline, before tonic's own timer at 1000 ms.
    let f = fixture();
    f.authz.grant(1, Permission::ToolsManage, Scope::Global);
    let (ch, token) = in_memory(&f).await;
    let (st, took) = stalled_put(ch, Some("Bearer 1")).await;
    assert_eq!(st.code(), Code::DeadlineExceeded, "{st:?}");
    assert_eq!(detail_of(&st).reason, "deadline_exceeded");
    assert_eq!(took, Duration::from_millis(900));
    token.cancel();
}

#[tokio::test(start_paused = true)]
async fn in_memory_connection_keeps_the_auth_checks() {
    // The connection type bypasses nothing: the same call with no credentials is refused.
    let f = fixture();
    f.authz.grant(1, Permission::ToolsManage, Scope::Global);
    let (ch, token) = in_memory(&f).await;
    let (st, _) = stalled_put(ch, None).await;
    assert_eq!(st.code(), Code::Unauthenticated, "{st:?}");
    token.cancel();
}
