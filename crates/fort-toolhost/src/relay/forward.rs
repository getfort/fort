//! The upstream leg (design/10 §3.8): HTTP/1.1 to `http://<container ip>:<port><path>`, pooled
//! per container (idle 30 s), with the connect and response-headers timeouts.

use std::time::Duration;

use http_body_util::Full;
use hyper::body::{Bytes, Incoming};
use hyper::header::HeaderMap;
use hyper::{Method, Request, Response};
use hyper_util::client::legacy::Client;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::rt::{TokioExecutor, TokioTimer};
use tokio_util::sync::CancellationToken;

use super::RelayError;
use crate::endpoints::Serving;

/// Why a send ended without a response.
#[derive(Clone, Copy)]
pub(crate) enum SendError {
    /// The relay's own error answer.
    Relay(RelayError),
    /// The agent was stopped while the call waited for the tool server.
    Cut,
}

/// When a send must stop waiting: the whole-request cap, or a stop of the agent.
pub(crate) struct Until<'a> {
    pub cap: Duration,
    pub cut: &'a CancellationToken,
}

const POOL_IDLE: Duration = Duration::from_secs(30);

pub(crate) struct Upstream {
    client: Client<HttpConnector, Full<Bytes>>,
}

impl Upstream {
    pub fn new(connect_timeout: Duration) -> Self {
        let mut c = HttpConnector::new();
        c.set_connect_timeout(Some(connect_timeout));
        c.set_nodelay(true);
        let client = Client::builder(TokioExecutor::new())
            .pool_idle_timeout(POOL_IDLE)
            .pool_timer(TokioTimer::new())
            .build(c);
        Self { client }
    }

    /// Sends the buffered request. A refused, timed-out or reset connection is
    /// `ToolUnreachable` (502); no response headers within the rev's timeout, or within `cap`
    /// when that is shorter, is `ToolTimeout` (504). A stop of the agent (`cut`) ends the wait
    /// at once, whatever the pool or the tool server is doing.
    pub async fn send(
        &self,
        serving: &Serving,
        method: Method,
        headers: HeaderMap,
        body: Bytes,
        until: Until<'_>,
    ) -> Result<Response<Incoming>, SendError> {
        let Until { cap, cut } = until;
        let uri = format!("http://{}{}", serving.addr, serving.route.path);
        let mut req = Request::builder()
            .method(method)
            .uri(uri)
            .body(Full::new(body))
            .map_err(|_| SendError::Relay(RelayError::ToolUnreachable))?;
        *req.headers_mut() = headers;
        let wait = serving.route.response_headers.min(cap);
        let sent = tokio::select! {
            biased;
            () = cut.cancelled() => return Err(SendError::Cut),
            sent = tokio::time::timeout(wait, self.client.request(req)) => sent,
        };
        match sent {
            Err(_) => Err(SendError::Relay(RelayError::ToolTimeout)),
            Ok(Err(_)) => Err(SendError::Relay(RelayError::ToolUnreachable)),
            Ok(Ok(r)) => Ok(r),
        }
    }
}
