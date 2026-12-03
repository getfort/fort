//! The service in front of the generated `LogsServiceServer`: the bearer check (LED-007), then
//! the global request limit. Both run before the body is polled, so a request without the bearer
//! is never decoded, and requests waiting for a slot hold no decoded message (design/04 §3.5).

use std::convert::Infallible;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use fort_core::Heartbeat;
use sha2::{Digest, Sha256};
use tokio::sync::Semaphore;
use tonic::Status;
use tonic::body::Body;
use tonic::codegen::Service;
use tonic::codegen::http::{self, HeaderMap, header::AUTHORIZATION};
use tonic::server::NamedService;
use tonic::transport::server::TcpConnectInfo;

use super::OtlpCounters;

/// How long a request waits for a slot before `UNAVAILABLE`.
const SLOT_WAIT: Duration = Duration::from_secs(1);
/// At most one bearer-failure warning per this interval.
const WARN_EVERY: Duration = Duration::from_secs(1);

type BoxFuture = Pin<Box<dyn Future<Output = Result<http::Response<Body>, Infallible>> + Send>>;

/// See the module docs.
#[derive(Clone)]
pub(crate) struct Guard<S> {
    inner: S,
    digest: [u8; 32],
    slots: Arc<Semaphore>,
    counters: Arc<OtlpCounters>,
    last_warn: Arc<Mutex<Option<Instant>>>,
    /// Held while a request is handled (OPS-012).
    requests: Heartbeat,
}

impl<S> Guard<S> {
    /// Guards `inner` with the token digest and `slots` request slots.
    pub(crate) fn new(
        inner: S,
        digest: [u8; 32],
        slots: u32,
        counters: Arc<OtlpCounters>,
        requests: Heartbeat,
    ) -> Self {
        let slots = usize::try_from(slots)
            .unwrap_or(1)
            .min(Semaphore::MAX_PERMITS);
        Self {
            inner,
            digest,
            slots: Arc::new(Semaphore::new(slots)),
            counters,
            last_warn: Arc::new(Mutex::new(None)),
            requests,
        }
    }

    /// Counts a bearer failure and warns, at most once a second, with the peer address only.
    fn auth_failed(&self, peer: Option<SocketAddr>) {
        self.counters.auth_failures.fetch_add(1, Ordering::Relaxed);
        let now = Instant::now();
        let Ok(mut last) = self.last_warn.lock() else {
            return;
        };
        if last.is_some_and(|t| now.duration_since(t) < WARN_EVERY) {
            return;
        }
        *last = Some(now);
        tracing::warn!(peer = ?peer, "OTLP request without the bearer refused");
    }
}

impl<S: NamedService> NamedService for Guard<S> {
    const NAME: &'static str = S::NAME;
}

impl<S, B> Service<http::Request<B>> for Guard<S>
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
    type Future = BoxFuture;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Infallible>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, req: http::Request<B>) -> Self::Future {
        if !bearer_ok(req.headers(), &self.digest) {
            let peer = req
                .extensions()
                .get::<TcpConnectInfo>()
                .and_then(TcpConnectInfo::remote_addr);
            self.auth_failed(peer);
            let refused = Status::unauthenticated("bearer required").into_http();
            return Box::pin(std::future::ready(Ok(refused)));
        }
        let slots = Arc::clone(&self.slots);
        let counters = Arc::clone(&self.counters);
        let clone = self.inner.clone();
        let mut inner = std::mem::replace(&mut self.inner, clone);
        // From the moment the request is accepted until its response is made.
        let work = self.requests.work();
        Box::pin(async move {
            let _work = work;
            let Ok(Ok(permit)) = tokio::time::timeout(SLOT_WAIT, slots.acquire_owned()).await
            else {
                counters.overloaded.fetch_add(1, Ordering::Relaxed);
                return Ok(Status::unavailable("too busy").into_http());
            };
            let resp = inner.call(req).await;
            drop(permit);
            resp
        })
    }
}

/// True when `headers` hold exactly one `authorization` value, `Bearer ` (exact case, one
/// space) followed by the token. The SHA-256 digests are compared over all 32 bytes, so the time
/// does not depend on where they differ.
pub(crate) fn bearer_ok(headers: &HeaderMap, want: &[u8; 32]) -> bool {
    let mut values = headers.get_all(AUTHORIZATION).iter();
    let (Some(value), None) = (values.next(), values.next()) else {
        return false;
    };
    let Some(token) = value.as_bytes().strip_prefix(b"Bearer ") else {
        return false;
    };
    let got: [u8; 32] = Sha256::digest(token).into();
    let diff = got.iter().zip(want).fold(0u8, |acc, (a, b)| acc | (a ^ b));
    std::hint::black_box(diff) == 0 && !token.is_empty()
}
