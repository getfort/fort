//! Admin-socket admission (design/05 §2.7): every accepted connection passes M07b's
//! [`AdminPeers::admit`], which checks the peer (AUTH-004) and durably records the
//! `break_glass_session` (AUTH-013), before tonic serves it. A refused or unrecordable connection
//! is closed unserved.

use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use fort_authn::AdminPeers;
use fort_authn::peercred::AdmittedPeer;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;
use tonic::codegen::tokio_stream::wrappers::ReceiverStream;
use tonic::transport::server::Connected;

/// One admitted admin-socket connection. Its connect info is the [`AdmittedPeer`], which the
/// authz layer reads (with the supplementary groups `admit` read).
pub struct AdminConn {
    stream: UnixStream,
    peer: AdmittedPeer,
}

impl Connected for AdminConn {
    type ConnectInfo = AdmittedPeer;

    fn connect_info(&self) -> AdmittedPeer {
        self.peer.clone()
    }
}

impl AsyncRead for AdminConn {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().stream).poll_read(cx, buf)
    }
}

impl AsyncWrite for AdminConn {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().stream).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().stream).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().stream).poll_shutdown(cx)
    }
}

/// Accepts socket connections and hands only admitted ones to the server.
pub(crate) fn admitted(
    listener: UnixListener,
    peers: Arc<AdminPeers>,
    shutdown: CancellationToken,
) -> ReceiverStream<io::Result<AdminConn>> {
    let (tx, rx) = mpsc::channel(16);
    tokio::spawn(async move {
        loop {
            let accepted = tokio::select! {
                () = shutdown.cancelled() => break,
                a = listener.accept() => a,
            };
            let Ok((stream, _)) = accepted else { continue };
            let (peers, tx) = (peers.clone(), tx.clone());
            tokio::spawn(async move {
                // `admit` logs a refusal; dropping the stream closes it unserved.
                if let Ok(peer) = peers.admit(&stream).await {
                    let _ = tx.send(Ok(AdminConn { stream, peer })).await;
                }
            });
        }
    });
    ReceiverStream::new(rx)
}

#[cfg(test)]
#[path = "admin_socket_tests.rs"]
mod tests;
