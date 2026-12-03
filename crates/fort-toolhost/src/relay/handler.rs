//! `handle(req, peer)`: design/10 §3.7 steps 1–17 in order. Every early return is one fixed
//! `RelayError`, and nothing reaches a tool server before every check passed (ENF-011, TLH-009).

use std::collections::HashSet;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, PoisonError, RwLock};
use std::time::Duration;

use super::marks::Fault;
use fort_core::Clock;
use fort_core::attest::{
    AllowClaims, AttestError, AttestKeys, Freshness, RequestView, Verified, verify,
};
use fort_core::ledger_payload::RelayRejection;
use fort_core::policy_ir::Sha256Digest;
use hyper::body::{Body, Bytes, Incoming};
use hyper::header::{self, HeaderValue};
use hyper::{Method, Request, Response, StatusCode};
use sha2::{Digest, Sha256};
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;

use super::admit::{Admitted, Checks, SandboxIndex, SandboxView};
use super::body::{
    BodyError, BoxError, CUT_STATUS, Limits, RelayBody, empty, full, pump, read_limited,
};
use super::forward::{SendError, Until, Upstream};
use super::headers::{Added, attest_header, downstream_headers, is_sse, upstream_headers};
use super::ledger::{Rejections, ResultFacts, result_record};
use super::replay::ReplayCache;
use super::route::{Route, route};
use super::session::SessionKey;
use super::{RelayError, deny};

/// The relay's counters (it has no metrics facade yet).
#[derive(Default)]
pub struct Counters {
    /// Requests forwarded.
    pub forwarded: AtomicU64,
    /// Requests refused with a relay error.
    pub rejected: AtomicU64,
    /// Handshake denials answered at step 7a.
    pub handshake_denied: AtomicU64,
}

/// The response time caps.
pub(crate) struct Timeouts {
    pub body_read: Duration,
    pub max_request: Duration,
    pub sse_idle: Duration,
    pub max_sse_stream: Duration,
    pub max_response_bytes: u64,
}

/// A window that accepts any `ts`: `verify` only authenticates and binds; `admit` judges
/// freshness under the cache lock.
const ANY_TS: Freshness = Freshness {
    max_past: Duration::from_secs(u64::MAX),
    max_future: Duration::from_secs(u64::MAX),
};

pub(crate) struct Relay {
    pub keys: Arc<AttestKeys>,
    /// `[relay].max_body_bytes`, the ceiling before verification (R14).
    pub ceiling: u64,
    pub timeouts: Timeouts,
    /// The host's local addresses (step 1), re-read by the server.
    pub peers: Arc<RwLock<HashSet<IpAddr>>>,
    pub replay: ReplayCache,
    /// The marks file could not be read or written at start: the relay does not serve.
    pub start_fault: Option<Fault>,
    pub index: Arc<dyn SandboxIndex>,
    pub checks: Checks,
    pub upstream: Upstream,
    pub rejections: Arc<Rejections>,
    pub counters: Arc<Counters>,
    /// Every response pump; shutdown waits for them so each result is recorded.
    pub pumps: TaskTracker,
}

/// An early answer: an error, or the 408 that carries no body.
enum Early {
    Error(RelayError),
    Timeout,
}

impl From<RelayError> for Early {
    fn from(e: RelayError) -> Self {
        Self::Error(e)
    }
}

pub(crate) fn error_response(e: RelayError) -> Response<RelayBody> {
    let mut r = Response::new(full(e.body()));
    *r.status_mut() = StatusCode::from_u16(e.http_status()).unwrap_or(StatusCode::FORBIDDEN);
    r.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    r
}

impl Relay {
    pub async fn handle<B>(&self, req: Request<B>, peer: SocketAddr) -> Response<RelayBody>
    where
        B: Body<Data = Bytes>,
        B::Error: Into<BoxError>,
    {
        match self.run(req, peer).await {
            Ok(r) => r,
            Err(early) => {
                self.counters.rejected.fetch_add(1, Ordering::Relaxed);
                match early {
                    Early::Error(e) => error_response(e),
                    Early::Timeout => {
                        let mut r = Response::new(empty());
                        *r.status_mut() = StatusCode::REQUEST_TIMEOUT;
                        r.headers_mut()
                            .insert(header::CONNECTION, HeaderValue::from_static("close"));
                        r
                    }
                }
            }
        }
    }

    fn reject(&self, reason: RelayRejection, e: RelayError) -> Early {
        self.rejections
            .reject(reason, None, self.checks.clock.now());
        Early::Error(e)
    }

    async fn run<B>(&self, req: Request<B>, peer: SocketAddr) -> Result<Response<RelayBody>, Early>
    where
        B: Body<Data = Bytes>,
        B::Error: Into<BoxError>,
    {
        let inbound = self.inbound(req, peer).await?;
        let (verified, sandbox) = self.verified(&inbound).await?;
        let claims = match verified {
            // 7a. A handshake denial is answered here and never forwarded.
            Verified::HandshakeDenial(stamp) => {
                self.counters
                    .handshake_denied
                    .fetch_add(1, Ordering::Relaxed);
                return Ok(deny::answer(&stamp));
            }
            Verified::Allow(claims) => claims,
        };
        // A handshake-only POST refused for a stop is answered like the gate's deny stamp (ENF-024).
        let handshake = (inbound.method == Method::POST && matches!(inbound.route, Route::Tool(_)))
            .then(|| inbound.body.clone());
        match self.allowed(inbound, &claims, sandbox).await {
            Err(Early::Error(RelayError::AgentStopped)) => handshake
                .and_then(|b| deny::stopped(self.checks.stop.as_ref(), claims.aid, &b))
                .inspect(|_| {
                    self.counters.rejected.fetch_add(1, Ordering::Relaxed);
                })
                .ok_or(Early::Error(RelayError::AgentStopped)),
            other => other,
        }
    }

    /// Steps 8–17 for an allow.
    async fn allowed(
        &self,
        inbound: Inbound,
        claims: &AllowClaims,
        sandbox: Option<SandboxView>,
    ) -> Result<Response<RelayBody>, Early> {
        let session = inbound
            .headers
            .get("mcp-session-id")
            .map(|v| v.as_bytes().to_vec());
        let len = inbound.body.len();
        let admitted =
            self.checks
                .admit(claims, sandbox, &inbound.route, len, session.as_deref())?;
        self.forward(inbound, claims, admitted, session).await
    }

    /// Steps 1–5: peer, method and route, one attestation, the whole body within the ceiling.
    async fn inbound<B>(&self, req: Request<B>, peer: SocketAddr) -> Result<Inbound, Early>
    where
        B: Body<Data = Bytes>,
        B::Error: Into<BoxError>,
    {
        // 1. The peer is one of the host's own addresses.
        let local = self
            .peers
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .contains(&peer.ip());
        if !local {
            return Err(self.reject(RelayRejection::PeerRejected, RelayError::PeerRejected));
        }
        let (parts, body) = req.into_parts();
        let (route, method) = route(parts.method.as_str(), parts.uri.path(), parts.uri.query())?;
        let header = attest_header(&parts.headers)
            .map(str::to_owned)
            .map_err(|e| {
                let reason = if e == RelayError::AttestMissing {
                    RelayRejection::AttestMissing
                } else {
                    RelayRejection::AttestInvalid
                };
                self.reject(reason, e)
            })?;
        // One session id at most: the binding check (step 12) must see the id the tool server
        // sees (TLH-010).
        if parts
            .headers
            .get_all("mcp-session-id")
            .iter()
            .nth(1)
            .is_some()
        {
            return Err(RelayError::BadRequest.into());
        }
        let length = match parts.headers.get(header::CONTENT_LENGTH) {
            None => None,
            Some(v) => Some(
                v.to_str()
                    .ok()
                    .and_then(|s| s.parse::<u64>().ok())
                    .ok_or(RelayError::BadRequest)?,
            ),
        };
        let body = read_limited(body, length, self.ceiling, self.timeouts.body_read)
            .await
            .map_err(|e| match e {
                BodyError::TooLarge => Early::Error(RelayError::BodyTooLarge),
                BodyError::Timeout => Early::Timeout,
                BodyError::Read => Early::Error(RelayError::BadRequest),
            })?;
        Ok(Inbound {
            route,
            method,
            path: parts.uri.path().to_owned(),
            query: parts.uri.query().unwrap_or("").to_owned(),
            header,
            headers: parts.headers,
            body,
        })
    }

    /// Steps 6–7 and decision 5: verify once, admit the decision id once, then the addressed
    /// server's own body limit in the sandbox's project.
    async fn verified(&self, i: &Inbound) -> Result<(Verified, Option<SandboxView>), Early> {
        let now = self.checks.clock.now();
        let view = RequestView {
            method: i.method.as_str(),
            path: &i.path,
            query: &i.query,
            body_sha256: Sha256Digest::from_bytes(Sha256::digest(&i.body).into()),
        };
        let verified = verify(&self.keys, &i.header, &view, now, ANY_TS).map_err(|e| match e {
            AttestError::Stale => self.reject(RelayRejection::AttestStale, RelayError::AttestStale),
            AttestError::Busy => Early::Error(RelayError::Busy),
            _ => self.reject(RelayRejection::AttestInvalid, RelayError::AttestInvalid),
        })?;
        let sid = match &verified {
            Verified::Allow(c) => c.sid.clone(),
            Verified::HandshakeDenial(s) => s.sid.clone(),
        };
        // Freshness is judged in `admit`, under the cache lock (TLH-006).
        if let Err(e) = self
            .replay
            .admit(&verified, self.checks.clock.as_ref())
            .await
        {
            match e {
                RelayError::AttestReplay => {
                    self.rejections
                        .reject(RelayRejection::AttestReplay, Some(&sid), now);
                }
                RelayError::AttestStale => {
                    return Err(self.reject(RelayRejection::AttestStale, RelayError::AttestStale));
                }
                _ => {}
            }
            return Err(e.into());
        }
        let sandbox = self.index.view(&sid).await?;
        let limit = match (&i.route, &sandbox) {
            (Route::Tool(server), Some(v)) => self
                .checks
                .grants
                .body_limit(&v.agent, server)
                .map_or(self.ceiling, |l| u64::from(l).min(self.ceiling)),
            _ => self.ceiling,
        };
        if u64::try_from(i.body.len()).unwrap_or(u64::MAX) > limit {
            return Err(RelayError::BodyTooLarge.into());
        }
        Ok((verified, sandbox))
    }

    /// Steps 15–17: forward, bind a returned session, stream the response back and record the
    /// result once it ends.
    async fn forward(
        &self,
        i: Inbound,
        claims: &AllowClaims,
        admitted: Admitted,
        session: Option<Vec<u8>>,
    ) -> Result<Response<RelayBody>, Early> {
        let (did, agent_id) = (claims.did.to_string(), claims.aid.to_string());
        let added = Added {
            agent: &agent_id,
            project: admitted.agent.project_name.as_str(),
            request: &did,
            token: admitted.serving.token.as_str(),
        };
        let headers = upstream_headers(
            &i.headers,
            &i.method,
            i.body.len(),
            admitted.serving.addr,
            &added,
        )?;
        // Re-checked at the last moment before forwarding: a stop engaged since step 9 still
        // refuses this call (STP-001).
        if self.checks.stop.is_stopped(claims.aid).is_some() {
            return Err(RelayError::AgentStopped.into());
        }
        let facts = Facts {
            did: claims.did,
            method: i.method.clone(),
            req_bytes: u64::try_from(i.body.len()).unwrap_or(u64::MAX),
            started: self.checks.clock.monotonic(),
        };
        // From here the request may reach the tool server: the guard records the result even if
        // the client goes away before the response headers arrive.
        let serving = admitted.serving.clone();
        let cut = admitted.cut.clone();
        let guard = Pending::new(admitted, facts, self.checks.clock.clone());
        // The whole-request cap runs from here: the wait for the headers counts against it, and
        // never outlasts it whatever the tool server's own header timeout.
        let forwarded_at = tokio::time::Instant::now();
        let resp = match self
            .upstream
            .send(
                &serving,
                i.method.clone(),
                headers,
                i.body,
                Until {
                    cap: self.timeouts.max_request,
                    cut: &cut,
                },
            )
            .await
        {
            Ok(r) => r,
            Err(e) => return Err(guard.send_failed(e)),
        };
        self.counters.forwarded.fetch_add(1, Ordering::Relaxed);
        if let Some(a) = guard.admitted()
            && !self.sessions(
                a,
                &i.method,
                resp.status(),
                session.as_deref(),
                resp.headers(),
            )
        {
            guard.finish(502, 0);
            return Err(RelayError::ToolUnreachable.into());
        }
        Ok(self.respond(resp, guard, &i.method, forwarded_at, cut))
    }

    /// The response, metered; the guard writes `tool_call_result` once when it ends, is cut or
    /// the client goes. The total cap is what is left of it since `forwarded_at`.
    fn respond(
        &self,
        resp: Response<Incoming>,
        guard: Pending,
        method: &Method,
        forwarded_at: tokio::time::Instant,
        cut: CancellationToken,
    ) -> Response<RelayBody> {
        let (status, sse) = (resp.status(), is_sse(resp.headers()));
        let mut out = Response::new(empty());
        *out.status_mut() = status;
        *out.headers_mut() = downstream_headers(resp.headers(), sse);
        let limits = Limits {
            idle: sse.then_some(self.timeouts.sse_idle),
            total: if sse && *method == Method::GET {
                self.timeouts.max_sse_stream
            } else {
                self.timeouts.max_request
            }
            .saturating_sub(forwarded_at.elapsed()),
            max_bytes: (!sse).then_some(self.timeouts.max_response_bytes),
        };
        let done = move |status: u16, resp_bytes: u64| guard.finish(status, resp_bytes);
        *out.body_mut() = pump(
            &self.pumps,
            resp.into_body(),
            status.as_u16(),
            limits,
            Box::new(done),
            cut,
        );
        out
    }

    /// Step 16. `false` when the response must be refused: it carries more than one
    /// `Mcp-Session-Id` (`downstream_headers` would forward them all), or an id another agent
    /// holds. Nothing is bound or unbound then, and the response is dropped unread, so none of it
    /// reaches this agent (TLH-010). The log names the agent and the server, never an id.
    fn sessions(
        &self,
        a: &Admitted,
        method: &Method,
        status: StatusCode,
        sent: Option<&[u8]>,
        resp: &hyper::HeaderMap,
    ) -> bool {
        let ok = self.bind_returned(a, method, status, sent, resp);
        if !ok {
            tracing::warn!(
                agent = ?a.agent.id,
                server = ?a.server,
                "tool server returned a conflicting Mcp-Session-Id; refused"
            );
        }
        ok
    }

    fn bind_returned(
        &self,
        a: &Admitted,
        method: &Method,
        status: StatusCode,
        sent: Option<&[u8]>,
        resp: &hyper::HeaderMap,
    ) -> bool {
        let key =
            |id: &[u8]| SessionKey::new(a.agent.project_id, a.server.clone(), a.serving.rev, id);
        let now = self.checks.clock.monotonic();
        let mut ids = resp.get_all("mcp-session-id").iter();
        let new = ids.next();
        if ids.next().is_some() {
            return false;
        }
        if let Some(new) = new
            && !self
                .checks
                .sessions
                .bind(key(new.as_bytes()), a.agent.id, now)
        {
            return false;
        }
        let ended = status.is_success() || status == StatusCode::NOT_FOUND;
        if *method == Method::DELETE
            && ended
            && let Some(id) = sent
        {
            self.checks.sessions.unbind(&key(id));
        }
        true
    }
}

/// A request that passed steps 1–5.
struct Inbound {
    route: Route,
    method: Method,
    path: String,
    query: String,
    header: String,
    headers: hyper::HeaderMap,
    body: Bytes,
}

/// What the result record needs beyond `Admitted`.
struct Facts {
    did: fort_core::ids::DecisionId,
    method: Method,
    req_bytes: u64,
    started: fort_core::MonotonicInstant,
}

/// The result of a request that may have reached the tool server: written exactly once, by
/// `finish` or, if the request is dropped first (the client went away), on drop as 599.
struct Pending {
    inner: Option<(Admitted, Facts)>,
    clock: Arc<dyn Clock>,
}

impl Pending {
    fn new(a: Admitted, f: Facts, clock: Arc<dyn Clock>) -> Self {
        Self {
            inner: Some((a, f)),
            clock,
        }
    }

    /// The send ended without a response. A stop while waiting for the tool server leaves the
    /// outcome unknown, so it is recorded as 599.
    fn send_failed(self, e: SendError) -> Early {
        match e {
            SendError::Relay(e) => {
                self.finish(e.http_status(), 0);
                e.into()
            }
            SendError::Cut => {
                self.finish(CUT_STATUS, 0);
                RelayError::AgentStopped.into()
            }
        }
    }

    fn admitted(&self) -> Option<&Admitted> {
        self.inner.as_ref().map(|(a, _)| a)
    }

    fn finish(mut self, status: u16, resp_bytes: u64) {
        if let Some((a, f)) = self.inner.take() {
            record(self.clock.as_ref(), a, &f, status, resp_bytes);
        }
    }
}

impl Drop for Pending {
    fn drop(&mut self) {
        if let Some((a, f)) = self.inner.take() {
            record(self.clock.as_ref(), a, &f, CUT_STATUS, 0);
        }
    }
}

/// Writes `tool_call_result` into the reserved slot; the permits and in-flight count go with it.
fn record(clock: &dyn Clock, a: Admitted, f: &Facts, status: u16, resp_bytes: u64) {
    let facts = ResultFacts {
        agent: a.agent.id,
        decision_id: f.did,
        server: a.server,
        method: f.method.as_str().to_owned(),
        status,
        duration: clock.monotonic().saturating_duration_since(f.started),
        req_bytes: f.req_bytes,
        resp_bytes,
        rev: a.serving.rev,
    };
    if let Ok(rec) = result_record(facts, clock.now()) {
        drop(a.slot.record(rec));
    } else {
        tracing::warn!("tool_call_result could not be built");
    }
}
