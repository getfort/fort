//! The console listener (design/17 §2.3, §3.9; M22b): TLS from the operator's certificate, plain
//! HTTP only on loopback (CON-006, API-001), the durable `console_listener {started}` before the
//! first connection (§6), and shutdown that ends open API streams with `UNAVAILABLE`, drains for
//! the API's 5 s, then drops what is left. Slow or idle clients can't use up fortd's file
//! descriptors: HTTP/1 headers must arrive within [`HEADER_READ_TIMEOUT`], HTTP/2 peers answer
//! keep-alive pings, a connection with no request in flight for [`Limits::idle_timeout`] is
//! closed (`idle.rs`: this bounds the HTTP/2 handshake too), at most
//! [`Limits::max_connections`] connections are open at once, and a failing `accept` backs off. The protocol is fixed per connection (ALPN over TLS, HTTP/1.1 in
//! plain text), so no connection waits unbounded in protocol detection.
//!
//! Start and run are separate, so fortd can wait for the durable start before it goes on:
//! [`start`] checks and records, [`Running::run`] serves; [`serve`] is both.

use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use fort_config::console::ConsoleConfig;
use fort_core::ledger_payload::ConsoleListenerState;
use hyper::body::Incoming;
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use hyper_util::server::conn::auto;
use hyper_util::server::graceful::{GracefulShutdown, Watcher};
use rustls::pki_types::pem::PemObject as _;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio::task::JoinSet;
use tokio_rustls::TlsAcceptor;
use tokio_util::sync::CancellationToken;
use tonic::codegen::http;
use tonic::transport::server::TcpConnectInfo;
use tower::Service as _;

use crate::idle::{self, Activity};
use crate::{ConsoleError, ConsoleService};

/// TLS handshakes longer than this are dropped (as on `api.listen`).
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
/// In-flight calls get this long after shutdown starts (design/06 §3.2, the API's drain).
pub(crate) const DRAIN: Duration = Duration::from_secs(5);
/// An HTTP/1 request's headers must arrive within this, idle keep-alive included (hyper's
/// default when it has a timer).
pub const HEADER_READ_TIMEOUT: Duration = Duration::from_secs(30);
/// HTTP/2 keep-alive: a ping this often, and the connection closes if it is not answered in time.
const H2_KEEPALIVE: Duration = Duration::from_secs(20);
/// A connection with no request in flight for this long is closed, by default (`Limits::new`).
pub const IDLE_TIMEOUT: Duration = Duration::from_secs(30);
/// Open connections at once, by default (`Limits::new`).
pub const MAX_CONNECTIONS: usize = 512;
/// The wait after a failed `accept` (out of descriptors, say): doubles up to the maximum.
const ACCEPT_BACKOFF: (Duration, Duration) = (Duration::from_millis(10), Duration::from_secs(1));

/// The listener's connection limits.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    /// HTTP/2 streams per connection: `api.max_concurrent_streams`, as on `api.listen`.
    pub max_concurrent_streams: u32,
    /// Connections open at once; the next `accept` waits for one to close.
    pub max_connections: usize,
    /// How long a connection may have no request in flight, from its connect on.
    pub idle_timeout: Duration,
}

impl Limits {
    /// `api.max_concurrent_streams` with [`MAX_CONNECTIONS`] and [`IDLE_TIMEOUT`].
    pub fn new(max_concurrent_streams: u32) -> Self {
        Self {
            max_concurrent_streams,
            max_connections: MAX_CONNECTIONS,
            idle_timeout: IDLE_TIMEOUT,
        }
    }
}

/// The TLS acceptor of `console.tls_cert`/`console.tls_key`, or `None` when neither is set. The
/// served chain is exactly the operator's file: Fort's own CA is never added (§3.9). No error
/// message carries file contents.
pub fn load_tls(config: &ConsoleConfig) -> Result<Option<TlsAcceptor>, ConsoleError> {
    let (Some(cert), Some(key)) = (&config.tls_cert, &config.tls_key) else {
        return if config.tls_cert.is_none() && config.tls_key.is_none() {
            Ok(None)
        } else {
            Err(ConsoleError::Tls(
                "console.tls_cert and console.tls_key go together",
            ))
        };
    };
    let pem = std::fs::read(cert).map_err(|_| ConsoleError::Tls("cannot read console.tls_cert"))?;
    let chain = CertificateDer::pem_slice_iter(&pem)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| ConsoleError::Tls("console.tls_cert does not parse"))?;
    if chain.is_empty() {
        return Err(ConsoleError::Tls("console.tls_cert holds no certificate"));
    }
    let key_pem =
        std::fs::read(key).map_err(|_| ConsoleError::Tls("cannot read console.tls_key"))?;
    let key = PrivateKeyDer::from_pem_slice(&key_pem)
        .map_err(|_| ConsoleError::Tls("console.tls_key does not parse"))?;
    let mut cfg = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .map_err(|_| ConsoleError::Tls("protocol versions"))?
    .with_no_client_auth()
    .with_single_cert(chain, key)
    .map_err(|_| ConsoleError::Tls("console.tls_cert and console.tls_key do not match"))?;
    cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    Ok(Some(TlsAcceptor::from(Arc::new(cfg))))
}

/// A listener that recorded its start and is ready to serve.
pub struct Running {
    svc: ConsoleService,
    listener: TcpListener,
    tls: Option<TlsAcceptor>,
    local: SocketAddr,
    limits: Limits,
}

impl std::fmt::Debug for Running {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Running")
            .field("local", &self.local)
            .finish_non_exhaustive()
    }
}

/// Checks the listener and records `console_listener {started}` durably. Plain HTTP on a
/// non-loopback address, a TLS setting that disagrees with the service's, or a start that
/// cannot be recorded each refuse to start (fail closed).
pub async fn start(
    svc: ConsoleService,
    listener: TcpListener,
    tls: Option<TlsAcceptor>,
    limits: Limits,
) -> Result<Running, ConsoleError> {
    let local = listener.local_addr()?;
    if tls.is_none() && !local.ip().to_canonical().is_loopback() {
        return Err(ConsoleError::PlainNotLoopback(local));
    }
    if svc.tls != tls.is_some() {
        return Err(ConsoleError::Tls("console TLS settings disagree"));
    }
    if !svc
        .recorder
        .listener(ConsoleListenerState::Started, local, tls.is_some())
        .await
    {
        return Err(ConsoleError::Ledger);
    }
    Ok(Running {
        svc,
        listener,
        tls,
        local,
        limits,
    })
}

/// Serves `svc` on `listener` until `shutdown` (design/17 §2.3).
pub async fn serve(
    svc: ConsoleService,
    listener: TcpListener,
    tls: Option<TlsAcceptor>,
    limits: Limits,
    shutdown: CancellationToken,
) -> Result<(), ConsoleError> {
    start(svc, listener, tls, limits).await?.run(shutdown).await
}

impl Running {
    /// The address it listens on.
    pub fn local_addr(&self) -> SocketAddr {
        self.local
    }

    /// Accepts connections until `shutdown`, then ends open streams, drains and records the stop.
    pub async fn run(self, shutdown: CancellationToken) -> Result<(), ConsoleError> {
        let Self {
            svc,
            listener,
            tls,
            local,
            limits,
        } = self;
        let graceful = GracefulShutdown::new();
        let mut conns = JoinSet::new();
        let slots = Arc::new(Semaphore::new(limits.max_connections));
        while let Some((tcp, remote, slot)) = next(&listener, &slots, &shutdown).await {
            while conns.try_join_next().is_some() {}
            let info = TcpConnectInfo {
                local_addr: Some(local),
                remote_addr: Some(remote),
            };
            let conn = Conn {
                svc: svc.clone(),
                info,
                limits,
            };
            let accept = accept(tcp, tls.clone(), conn, graceful.watcher());
            conns.spawn(async move {
                accept.await;
                drop(slot);
            });
        }
        drop(listener);
        finish(svc, graceful, conns, local, tls.is_some()).await;
        Ok(())
    }
}

/// The next connection with a free slot, or `None` once `shutdown` starts. A failed `accept`
/// waits (10 ms, doubling to 1 s) before the next try, so it never spins.
async fn next(
    listener: &TcpListener,
    slots: &Arc<Semaphore>,
    shutdown: &CancellationToken,
) -> Option<(TcpStream, SocketAddr, OwnedSemaphorePermit)> {
    let mut backoff = ACCEPT_BACKOFF.0;
    loop {
        let slot = unless(shutdown, slots.clone().acquire_owned())
            .await?
            .ok()?;
        if let Ok((tcp, remote)) = unless(shutdown, listener.accept()).await? {
            return Some((tcp, remote, slot));
        }
        drop(slot);
        tracing::debug!("console accept failed; backing off");
        unless(shutdown, tokio::time::sleep(backoff)).await?;
        backoff = (backoff * 2).min(ACCEPT_BACKOFF.1);
    }
}

/// `f`'s output, or `None` once `shutdown` starts.
async fn unless<T>(shutdown: &CancellationToken, f: impl Future<Output = T>) -> Option<T> {
    tokio::select! {
        () = shutdown.cancelled() => None,
        v = f => Some(v),
    }
}

/// Shutdown after the last accept: open API streams end with UNAVAILABLE first, so the drain is
/// not spent waiting on them; then the drain, then the rest is dropped. The stop record is best
/// effort and spawned, so a slow ledger never holds up shutdown (§6).
async fn finish(
    svc: ConsoleService,
    graceful: GracefulShutdown,
    mut conns: JoinSet<()>,
    local: SocketAddr,
    tls: bool,
) {
    svc.streams.cancel();
    if tokio::time::timeout(DRAIN, graceful.shutdown())
        .await
        .is_err()
    {
        tracing::info!("console drain ended with connections still open; dropping them");
    }
    conns.abort_all();
    let recorder = svc.recorder.clone();
    tokio::spawn(async move {
        recorder
            .listener(ConsoleListenerState::Stopped, local, tls)
            .await
    });
}

/// Completes the TLS handshake, if any, within its bound, then serves the connection: HTTP/2
/// only when ALPN chose it, else HTTP/1.1.
async fn accept(tcp: TcpStream, tls: Option<TlsAcceptor>, conn: Conn, watcher: Watcher) {
    let Some(acceptor) = tls else {
        return connection(tcp, false, conn, watcher).await;
    };
    if let Ok(Ok(stream)) = tokio::time::timeout(HANDSHAKE_TIMEOUT, acceptor.accept(tcp)).await {
        let h2 = stream.get_ref().1.alpn_protocol() == Some(b"h2".as_slice());
        connection(stream, h2, conn, watcher).await;
    } else {
        tracing::debug!("console TLS handshake failed or timed out");
    }
}

/// What every request of one connection is served with.
struct Conn {
    svc: ConsoleService,
    info: TcpConnectInfo,
    limits: Limits,
}

/// The connection builder: one protocol, with hyper's timers on both.
fn builder(h2: bool, limits: Limits) -> auto::Builder<TokioExecutor> {
    let mut b = auto::Builder::new(TokioExecutor::new());
    b.http1()
        .timer(TokioTimer::new())
        .header_read_timeout(HEADER_READ_TIMEOUT);
    b.http2()
        .timer(TokioTimer::new())
        .keep_alive_interval(H2_KEEPALIVE)
        .keep_alive_timeout(H2_KEEPALIVE)
        .max_concurrent_streams(limits.max_concurrent_streams);
    if h2 { b.http2_only() } else { b.http1_only() }
}

/// Serves one connection, stamping each request with its peer, until it ends or is idle for
/// `idle_timeout` (then it is dropped: nothing is in flight to lose).
async fn connection<IO>(io: IO, h2: bool, conn: Conn, watcher: Watcher)
where
    IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let Conn { svc, info, limits } = conn;
    let activity = Activity::new();
    let seen = activity.clone();
    let service = hyper::service::service_fn(move |mut req: http::Request<Incoming>| {
        req.extensions_mut().insert(info.clone());
        let (mut svc, guard) = (svc.clone(), seen.begin());
        async move {
            let resp = svc.call(req).await?;
            Ok::<_, Infallible>(resp.map(|b| idle::tracked(b, guard)))
        }
    });
    let builder = builder(h2, limits);
    let served = watcher.watch(builder.serve_connection(TokioIo::new(io), service));
    until_idle(served, &activity, limits.idle_timeout).await;
}

/// Serves one plain HTTP/1 connection over `io`, exactly as the listener serves each TCP
/// connection it accepts (tests only: an in-memory pipe has no socket that can lag a paused clock).
#[cfg(test)]
pub(crate) async fn serve_io<IO>(io: IO, svc: ConsoleService, limits: Limits)
where
    IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    // Held until the connection ends: dropped sooner, the watcher would see a shutdown.
    let graceful = GracefulShutdown::new();
    let info = TcpConnectInfo {
        local_addr: None,
        remote_addr: None,
    };
    connection(io, false, Conn { svc, info, limits }, graceful.watcher()).await;
    drop(graceful);
}

/// Runs `served` to its end, or drops it once `activity` is idle for `timeout`.
async fn until_idle<E: std::fmt::Display>(
    served: impl Future<Output = Result<(), E>>,
    activity: &Activity,
    timeout: Duration,
) {
    let ended = tokio::select! {
        r = served => Some(r),
        () = activity.idle(timeout) => None,
    };
    ended_log(ended);
}

fn ended_log<E: std::fmt::Display>(ended: Option<Result<(), E>>) {
    let why = match ended {
        Some(Ok(())) => return,
        Some(Err(e)) => e.to_string(),
        None => "idle".to_owned(),
    };
    tracing::debug!(reason = %why, "console connection closed");
}
