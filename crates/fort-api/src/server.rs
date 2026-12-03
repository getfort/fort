//! Serving (design/06 §2.6, §3.16): the TLS listener on `api.listen` and the admin socket, one
//! route set behind per-RPC deadlines (R76); `/healthz` and `/readyz` on the API listener and
//! `/metrics` on `metrics.listen`.

use std::convert::Infallible;
use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::path::Path;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use fort_authn::AdminPeers;
use fort_config::daemon::ApiConfig;
use rustls::pki_types::pem::PemObject as _;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::{TcpListener, TcpStream, UnixListener};
use tokio::sync::mpsc;
use tokio_rustls::TlsAcceptor;
use tokio_rustls::server::TlsStream;
use tokio_util::sync::CancellationToken;
use tonic::body::Body;
use tonic::codegen::http;
use tonic::codegen::tokio_stream::wrappers::ReceiverStream;
use tonic::service::Routes;
use tonic::transport::Server;
use tonic::transport::server::{Connected, TcpConnectInfo};
use tower::{Layer, Service};

use crate::admin_socket::admitted;
use crate::authz::body::Deadlined;
use crate::authz::{decode, normalize};
use crate::error::ApiError;
use crate::services::http::{ApiMetrics, health_routes, metrics_routes};
use crate::{ApiDeps, router};

/// Where an override's deadline comes from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DeadlineSource {
    /// `probe.run_timeout_secs` (design/16 §5).
    ProbeRunTimeout,
}

/// Unary RPCs whose server deadline is not `api.request_timeout` (design/06 §2.6, R76).
pub const DEADLINE_OVERRIDES: &[(&str, DeadlineSource)] = &[(
    "/fort.v1.SystemService/RunProbe",
    DeadlineSource::ProbeRunTimeout,
)];

/// The server deadline of `path`; streaming RPCs have none.
pub fn deadline_for(path: &str, api: &ApiConfig, probe: Duration) -> Option<Duration> {
    if decode::is_streaming(path) {
        return None;
    }
    Some(match DEADLINE_OVERRIDES.iter().find(|(p, _)| *p == path) {
        Some((_, DeadlineSource::ProbeRunTimeout)) => probe,
        None => api.request_timeout.get(),
    })
}

/// A `grpc-timeout` header value (`<digits><H|M|S|m|u|n>`).
fn grpc_timeout(headers: &http::HeaderMap) -> Option<Duration> {
    let v = headers.get("grpc-timeout")?.to_str().ok()?;
    let (digits, unit) = v.split_at_checked(v.len().checked_sub(1)?)?;
    let n: u64 = digits.parse().ok()?;
    Some(match unit {
        "H" => Duration::from_secs(n.saturating_mul(3600)),
        "M" => Duration::from_secs(n.saturating_mul(60)),
        "S" => Duration::from_secs(n),
        "m" => Duration::from_millis(n),
        "u" => Duration::from_micros(n),
        "n" => Duration::from_nanos(n),
        _ => return None,
    })
}

/// Cuts each call at its deadline: a unary call at `min(server, client)`, a streaming call at
/// the client's `grpc-timeout` only. The client's deadline is taken a little early (a tenth, at
/// most 100 ms), so this layer answers with an `ErrorDetail` before tonic's own `grpc-timeout`
/// timer, which sits outside every layer, answers with a bare CANCELLED (API-005). A call cut
/// here is counted in the request metrics, which the authz layer inside never sees finish.
#[derive(Clone, Debug)]
pub struct DeadlineLayer {
    api: ApiConfig,
    probe: Duration,
    metrics: Arc<ApiMetrics>,
}

impl DeadlineLayer {
    /// Deadlines from `api.request_timeout` and the probe run timeout.
    pub fn new(api: ApiConfig, probe: Duration, metrics: Arc<ApiMetrics>) -> Self {
        Self {
            api,
            probe,
            metrics,
        }
    }
}

/// The client's deadline, shortened so this server answers first.
fn early(client: Duration) -> Duration {
    client.saturating_sub((client / 10).min(Duration::from_millis(100)))
}

impl<S> Layer<S> for DeadlineLayer {
    type Service = DeadlineService<S>;

    fn layer(&self, inner: S) -> DeadlineService<S> {
        DeadlineService {
            inner,
            layer: self.clone(),
        }
    }
}

/// See [`DeadlineLayer`].
#[derive(Clone, Debug)]
pub struct DeadlineService<S> {
    inner: S,
    layer: DeadlineLayer,
}

type BoxFuture<T> = Pin<Box<dyn Future<Output = Result<T, Infallible>> + Send>>;

impl<S, B> Service<http::Request<B>> for DeadlineService<S>
where
    S: Service<http::Request<B>, Response = http::Response<Body>, Error = Infallible>
        + Clone
        + Send
        + 'static,
    S::Future: Send + 'static,
    B: Send + 'static,
{
    type Response = http::Response<Body>;
    type Error = Infallible;
    type Future = BoxFuture<http::Response<Body>>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Infallible>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, req: http::Request<B>) -> Self::Future {
        let server = deadline_for(req.uri().path(), &self.layer.api, self.layer.probe);
        let client = grpc_timeout(req.headers()).map(early);
        let deadline = match (server, client) {
            (Some(s), Some(c)) => Some(s.min(c)),
            (s, c) => s.or(c),
        };
        let path = req.uri().path().to_owned();
        let metrics = self.layer.metrics.clone();
        let clone = self.inner.clone();
        let mut inner = std::mem::replace(&mut self.inner, clone);
        let streaming = decode::is_streaming(&path);
        Box::pin(async move {
            // The runtime's clock, which the timers below also run on: what is left for a
            // stream's body is measured on the same clock that ends it.
            let started = tokio::time::Instant::now();
            let call = inner.call(req);
            match deadline {
                None => call.await,
                Some(d) => {
                    if let Ok(resp) = tokio::time::timeout(d, call).await {
                        if !streaming {
                            return resp;
                        }
                        // The response future of a stream ends at its headers: the rest of the
                        // client's deadline applies to the body.
                        let left = d.saturating_sub(started.elapsed());
                        let on_cut: Box<dyn FnOnce() + Send> = Box::new(move || {
                            let code = ApiError::DeadlineExceeded.code();
                            metrics.request(&path, code, started.elapsed().as_secs_f64());
                        });
                        return resp.map(|r| r.map(|b| Body::new(Deadlined::new(b, left, on_cut))));
                    }
                    let e = ApiError::DeadlineExceeded;
                    metrics.request(&path, e.code(), started.elapsed().as_secs_f64());
                    Ok(normalize::refusal(&e))
                }
            }
        })
    }
}

/// Health routes plus the authz-wrapped gRPC router, shared by both listeners.
pub fn api_routes(deps: &ApiDeps) -> Routes {
    let readiness = deps.readiness.subscribe();
    Routes::from(health_routes(readiness, deps.ready_details).fallback_service(router(deps)))
}

/// [`api_routes`] for the console's in-process API: the console entry, which alone accepts a
/// verified local caller (design/18 §3).
pub fn console_routes(deps: &ApiDeps) -> Routes {
    let readiness = deps.readiness.subscribe();
    let router = crate::console_router(deps);
    Routes::from(health_routes(readiness, deps.ready_details).fallback_service(router))
}

/// Why serving failed.
#[derive(thiserror::Error, Debug)]
pub enum ServeError {
    /// The TLS certificate, key or CA could not be loaded.
    #[error("TLS: {0}")]
    Tls(&'static str),
    /// A socket error.
    #[error("I/O: {0}")]
    Io(#[from] io::Error),
    /// The server failed.
    #[error("transport: {0}")]
    Transport(#[from] tonic::transport::Error),
    /// `metrics.listen` is not a loopback address (R23, ARC-007).
    #[error("metrics listen address {0} is not loopback")]
    NotLoopback(SocketAddr),
}

/// The TLS acceptor of `api.tls_cert`/`api.tls_key`. The served chain is the leaf followed by
/// the Fort CA at `ca`, appended unless the file already ends with it, so the CLI can pin the CA
/// it is shown (AUTH-003, owner decision on #109). A missing CA fails closed.
pub fn load_tls(api: &ApiConfig, ca: &Path) -> Result<TlsAcceptor, ServeError> {
    let certs = |p: &Path| -> Result<Vec<CertificateDer<'static>>, ServeError> {
        let pem =
            std::fs::read(p).map_err(|_| ServeError::Tls("cannot read a certificate file"))?;
        CertificateDer::pem_slice_iter(&pem)
            .collect::<Result<Vec<_>, _>>()
            .map_err(|_| ServeError::Tls("a certificate file does not parse"))
    };
    let mut chain = certs(&api.tls_cert)?;
    let ca = certs(ca)?
        .into_iter()
        .next()
        .ok_or(ServeError::Tls("the CA file holds no certificate"))?;
    if chain.is_empty() {
        return Err(ServeError::Tls("the certificate file holds no certificate"));
    }
    if chain.last() != Some(&ca) {
        chain.push(ca);
    }
    let key_pem =
        std::fs::read(&api.tls_key).map_err(|_| ServeError::Tls("cannot read the key"))?;
    let key = PrivateKeyDer::from_pem_slice(&key_pem)
        .map_err(|_| ServeError::Tls("the key does not parse"))?;
    let mut cfg = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .map_err(|_| ServeError::Tls("protocol versions"))?
    .with_no_client_auth()
    .with_single_cert(chain, key)
    .map_err(|_| ServeError::Tls("the certificate and key do not match"))?;
    cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    Ok(TlsAcceptor::from(Arc::new(cfg)))
}

/// One accepted TLS connection.
pub struct TlsConn(TlsStream<TcpStream>);

impl Connected for TlsConn {
    type ConnectInfo = TcpConnectInfo;

    fn connect_info(&self) -> TcpConnectInfo {
        let tcp = self.0.get_ref().0;
        TcpConnectInfo {
            local_addr: tcp.local_addr().ok(),
            remote_addr: tcp.peer_addr().ok(),
        }
    }
}

impl AsyncRead for TlsConn {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().0).poll_read(cx, buf)
    }
}

impl AsyncWrite for TlsConn {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().0).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().0).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().0).poll_shutdown(cx)
    }
}

/// TLS handshakes longer than this are dropped.
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

/// Accepts TCP connections and hands completed TLS handshakes to the server.
fn tls_incoming(
    listener: TcpListener,
    acceptor: TlsAcceptor,
    shutdown: CancellationToken,
) -> ReceiverStream<io::Result<TlsConn>> {
    let (tx, rx) = mpsc::channel(64);
    tokio::spawn(async move {
        loop {
            let accepted = tokio::select! {
                () = shutdown.cancelled() => break,
                a = listener.accept() => a,
            };
            let Ok((tcp, _)) = accepted else { continue };
            let (acceptor, tx) = (acceptor.clone(), tx.clone());
            tokio::spawn(async move {
                if let Ok(Ok(tls)) =
                    tokio::time::timeout(HANDSHAKE_TIMEOUT, acceptor.accept(tcp)).await
                {
                    let _ = tx.send(Ok(TlsConn(tls))).await;
                } else {
                    tracing::debug!("TLS handshake failed or timed out");
                }
            });
        }
    });
    ReceiverStream::new(rx)
}

fn builder(
    deps: &ApiDeps,
) -> tonic::transport::server::Router<
    tower::layer::util::Stack<DeadlineLayer, tower::layer::util::Identity>,
> {
    Server::builder()
        .accept_http1(true)
        .max_concurrent_streams(deps.config.api.max_concurrent_streams)
        .layer(DeadlineLayer::new(
            deps.config.api.clone(),
            deps.probe_run_timeout,
            deps.metrics.clone(),
        ))
        .add_routes(api_routes(deps))
}

/// Serves the API on `listener` over TLS (h2 and http/1.1) until `shutdown`.
pub async fn serve_api(
    deps: &ApiDeps,
    listener: TcpListener,
    acceptor: TlsAcceptor,
    shutdown: CancellationToken,
) -> Result<(), ServeError> {
    let incoming = tls_incoming(listener, acceptor, shutdown.clone());
    serve_incoming(deps, incoming, shutdown).await
}

/// Serves the API on any stream of connections until `shutdown`: the seam under [`serve_api`]
/// and the in-memory deadline test.
pub(crate) async fn serve_incoming<I, IO, IE>(
    deps: &ApiDeps,
    incoming: I,
    shutdown: CancellationToken,
) -> Result<(), ServeError>
where
    I: tonic::codegen::tokio_stream::Stream<Item = Result<IO, IE>>,
    IO: AsyncRead + AsyncWrite + Connected + Unpin + Send + 'static,
    IE: Into<Box<dyn std::error::Error + Send + Sync>>,
{
    builder(deps)
        .serve_with_incoming_shutdown(incoming, shutdown.cancelled_owned())
        .await?;
    Ok(())
}

/// Serves the same routes on the admin socket (no TLS). Each connection is first admitted by
/// `peers` (AUTH-004 peer check, AUTH-013 `break_glass_session` recorded durably); one that is
/// refused or cannot be recorded is closed unserved.
pub async fn serve_admin(
    deps: &ApiDeps,
    listener: UnixListener,
    peers: Arc<AdminPeers>,
    shutdown: CancellationToken,
) -> Result<(), ServeError> {
    let incoming = admitted(listener, peers, shutdown.clone());
    builder(deps)
        .serve_with_incoming_shutdown(incoming, shutdown.cancelled_owned())
        .await?;
    Ok(())
}

/// Serves `/metrics` on `listener`, which must be loopback (R23).
pub async fn serve_metrics(
    deps: &ApiDeps,
    listener: TcpListener,
    shutdown: CancellationToken,
) -> Result<(), ServeError> {
    let addr = listener.local_addr()?;
    if !addr.ip().is_loopback() {
        return Err(ServeError::NotLoopback(addr));
    }
    let app = metrics_routes(deps.metrics.clone(), deps.extra_metrics.clone());
    axum::serve(listener, app)
        .with_graceful_shutdown(shutdown.cancelled_owned())
        .await?;
    Ok(())
}

/// Writes closed denial windows' summaries every minute until `shutdown`.
pub fn spawn_denial_flush(
    deps: &ApiDeps,
    shutdown: CancellationToken,
) -> tokio::task::JoinHandle<()> {
    denial_flush(deps.denials.clone(), shutdown)
}

/// The flush task over `denials` alone.
pub(crate) fn denial_flush(
    denials: Arc<crate::authz::denials::DenialLog>,
    shutdown: CancellationToken,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(Duration::from_mins(1));
        loop {
            tokio::select! {
                () = shutdown.cancelled() => {
                    // After ingress has drained (shutdown step 5) and before `daemon_stop` is
                    // sealed: the open windows' suppressed counts are written too.
                    denials.flush_all();
                    break;
                }
                _ = tick.tick() => denials.flush(),
            }
        }
    })
}

#[cfg(test)]
#[path = "server_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "server_deadline_tests.rs"]
mod deadline_tests;
