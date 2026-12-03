//! gRPC-web to the API (design/17 §2.1, §3.3 step 7): tonic-web translates the browser's
//! binary gRPC-web, and [`SessionBoundService`], between tonic-web and the API, ties each
//! response body to its session, so ending a session ends its open streams with
//! `UNAVAILABLE` `session_ended` (§3.2), encoded by tonic-web as the browser's trailer frame.
//! The same binding ends every open stream with `UNAVAILABLE` when the listener shuts down
//! (§3.9, M22b): fort-api's watch pumps have no shutdown hook, and a graceful HTTP shutdown
//! writes no gRPC trailers.

use std::convert::Infallible;
use std::future::Future;
use std::pin::Pin;
use std::task::{Context, Poll};

use hyper::body::{Body as HttpBody, Bytes, Frame, SizeHint};
use tokio_util::sync::{CancellationToken, WaitForCancellationFutureOwned};
use tonic::body::Body;
use tonic::codegen::http::{self, HeaderMap, HeaderValue};
use tonic_web::GrpcWebService;
use tower::{Layer as _, Service};

use crate::ApiService;

/// The session a forwarded request belongs to; the guard inserts it.
#[derive(Clone)]
pub(crate) struct SessionCtx {
    pub(crate) token: CancellationToken,
}

/// The browser-facing API: tonic-web over the session binding over the API.
pub(crate) type WebApi = GrpcWebService<SessionBoundService>;

/// Wraps the API for the guard; `shutdown` is cancelled when the listener starts shutting down.
pub(crate) fn web_api(api: ApiService, shutdown: CancellationToken) -> WebApi {
    tonic_web::GrpcWebLayer::new().layer(SessionBoundService {
        inner: api,
        shutdown,
    })
}

/// The gRPC answer for a call whose session has ended.
fn session_ended() -> http::Response<Body> {
    tonic::Status::unavailable("session_ended").into_http()
}

/// The `grpc-message` of a stream ended by shutdown (percent-encoded, as gRPC requires).
const SHUTTING_DOWN: &str = "fortd%20is%20shutting%20down";

/// Binds each response body to the request's session (see the module docs).
#[derive(Clone)]
pub(crate) struct SessionBoundService {
    inner: ApiService,
    shutdown: CancellationToken,
}

type BoxFuture<T> = Pin<Box<dyn Future<Output = Result<T, Infallible>> + Send>>;

impl Service<http::Request<Body>> for SessionBoundService {
    type Response = http::Response<Body>;
    type Error = Infallible;
    type Future = BoxFuture<http::Response<Body>>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Infallible>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, req: http::Request<Body>) -> Self::Future {
        // Fail closed: no session context, or one already ended, never reaches the API.
        let Some(ctx) = req.extensions().get::<SessionCtx>().cloned() else {
            return Box::pin(async { Ok(session_ended()) });
        };
        if ctx.token.is_cancelled() {
            return Box::pin(async { Ok(session_ended()) });
        }
        if self.shutdown.is_cancelled() {
            return Box::pin(async {
                Ok(tonic::Status::unavailable("fortd is shutting down").into_http())
            });
        }
        let shutdown = self.shutdown.clone();
        let clone = self.inner.clone();
        let mut inner = std::mem::replace(&mut self.inner, clone);
        Box::pin(async move {
            let Ok(resp) = inner.call(req).await;
            Ok(resp.map(|b| Body::new(SessionBound::new(b, ctx.token, shutdown))))
        })
    }
}

/// A response body that ends with `UNAVAILABLE` trailers when its session's token is cancelled
/// (`session_ended`) or when the listener shuts down (`fortd is shutting down`).
pub(crate) struct SessionBound {
    inner: Body,
    cancelled: Pin<Box<WaitForCancellationFutureOwned>>,
    shutdown: Pin<Box<WaitForCancellationFutureOwned>>,
    /// Trailers were sent (by the API or by us), or the body ended.
    done: bool,
}

impl SessionBound {
    fn new(inner: Body, token: CancellationToken, shutdown: CancellationToken) -> Self {
        Self {
            inner,
            cancelled: Box::pin(token.cancelled_owned()),
            shutdown: Box::pin(shutdown.cancelled_owned()),
            done: false,
        }
    }
}

fn ended_trailers(message: &'static str) -> HeaderMap {
    let mut t = HeaderMap::new();
    t.insert("grpc-status", HeaderValue::from_static("14"));
    t.insert("grpc-message", HeaderValue::from_static(message));
    t
}

impl HttpBody for SessionBound {
    type Data = Bytes;
    type Error = tonic::Status;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, tonic::Status>>> {
        let this = &mut *self;
        if this.done {
            return Poll::Ready(None);
        }
        if this.cancelled.as_mut().poll(cx).is_ready() {
            this.done = true;
            return Poll::Ready(Some(Ok(Frame::trailers(ended_trailers("session_ended")))));
        }
        if this.shutdown.as_mut().poll(cx).is_ready() {
            this.done = true;
            return Poll::Ready(Some(Ok(Frame::trailers(ended_trailers(SHUTTING_DOWN)))));
        }
        match Pin::new(&mut this.inner).poll_frame(cx) {
            Poll::Ready(Some(Ok(frame))) => {
                if frame.is_trailers() {
                    this.done = true;
                }
                Poll::Ready(Some(Ok(frame)))
            }
            Poll::Ready(None) => {
                this.done = true;
                Poll::Ready(None)
            }
            other => other,
        }
    }

    fn is_end_stream(&self) -> bool {
        self.done
    }

    fn size_hint(&self) -> SizeHint {
        SizeHint::default()
    }
}
