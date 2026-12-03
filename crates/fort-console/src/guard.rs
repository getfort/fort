//! The API request path on the console listener (design/17 §3.3, CON-003, CON-004, CON-009):
//! content type, exact `Origin`, session, CSRF and admission, all before the body is read;
//! then every client credential is removed, the session's bearer is injected, and the same API
//! service (`DeadlineLayer` → router → `AuthzLayer`) handles the call.

use std::sync::Arc;

use fort_core::clock::Clock;
use tonic::body::Body;
use tonic::codegen::http::{self, HeaderMap, HeaderName, HeaderValue, StatusCode, header};
use tonic::transport::server::TcpConnectInfo;
use tower::ServiceExt as _;
use zeroize::Zeroizing;

use crate::auth_routes::{SESSION_COOKIE, cookie_value, json_error};
use crate::grpcweb::{SessionCtx, WebApi};
use crate::metrics::{ConsoleMetrics, Rejected};
use crate::rand::{ct_eq, sha256};
use crate::session::{EndReason, Entry, Forward, Refusal, SessionStore};

/// The binary gRPC-web content type, the only one accepted (no text mode, no JSON).
const GRPC_WEB_PROTO: &str = "application/grpc-web+proto";
/// The CSRF header the SPA sends.
pub(crate) const CSRF_HEADER: &str = "x-fort-csrf";

/// A refusal before the API: status, the body's code, the metric reason.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Refused {
    pub(crate) status: StatusCode,
    pub(crate) code: &'static str,
    pub(crate) reason: Rejected,
}

const fn refused(status: StatusCode, code: &'static str, reason: Rejected) -> Refused {
    Refused {
        status,
        code,
        reason,
    }
}

/// The one value of header `name`; `None` if absent, repeated or not text.
pub(crate) fn one<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    let mut all = headers.get_all(name).iter();
    let first = all.next()?;
    all.next().is_none().then(|| first.to_str().ok()).flatten()
}

/// Step 1: binary gRPC-web, optionally with parameters.
fn binary_grpc_web(headers: &HeaderMap) -> bool {
    one(headers, "content-type").is_some_and(|ct| {
        let media = ct.split(';').next().unwrap_or_default().trim();
        media.eq_ignore_ascii_case(GRPC_WEB_PROTO)
    })
}

/// Steps 2–4, shared with `POST /auth/logout`: exact `Origin`, the session cookie, the CSRF
/// token in constant time.
pub(crate) fn checked_session(
    headers: &HeaderMap,
    origin: &str,
    sessions: &SessionStore,
) -> Result<Arc<Entry>, Refused> {
    if one(headers, "origin") != Some(origin) {
        return Err(refused(StatusCode::FORBIDDEN, "origin", Rejected::Origin));
    }
    let id = cookie_value(headers, SESSION_COOKIE).ok_or(refused(
        StatusCode::UNAUTHORIZED,
        "no_session",
        Rejected::NoSession,
    ))?;
    let e = sessions.lookup(&sha256(id.as_bytes())).ok_or(refused(
        StatusCode::UNAUTHORIZED,
        "session_ended",
        Rejected::NoSession,
    ))?;
    let csrf = one(headers, CSRF_HEADER).unwrap_or_default();
    if !ct_eq(csrf.as_bytes(), e.csrf_text().as_bytes()) {
        return Err(refused(StatusCode::FORBIDDEN, "csrf", Rejected::Csrf));
    }
    Ok(e)
}

/// The guard in front of the API.
#[derive(Clone)]
pub(crate) struct Guard {
    pub(crate) origin: String,
    pub(crate) sessions: SessionStore,
    pub(crate) metrics: Arc<ConsoleMetrics>,
    pub(crate) clock: Arc<dyn Clock>,
    pub(crate) api: WebApi,
}

/// The headers forwarded to the API: the client's, minus every credential and the content
/// negotiation the guard sets itself (step 6).
fn forwarded(client: &HeaderMap, bearer: Option<&str>) -> Option<HeaderMap> {
    let dropped = [
        header::AUTHORIZATION,
        header::COOKIE,
        HeaderName::from_static(CSRF_HEADER),
        HeaderName::from_static("x-fort-session-generation"),
        header::ACCEPT,
        header::CONTENT_TYPE,
        header::CONTENT_LENGTH,
    ];
    let mut out = HeaderMap::with_capacity(client.len());
    for (k, v) in client {
        if !dropped.contains(k) {
            out.append(k.clone(), v.clone());
        }
    }
    // A local session carries no wire credential: its verified caller rides as an
    // extension that only the console's API entry accepts (design/18 §3).
    if let Some(bearer) = bearer {
        let value = Zeroizing::new(format!("Bearer {bearer}"));
        let mut auth = HeaderValue::from_str(&value).ok()?;
        auth.set_sensitive(true);
        out.insert(header::AUTHORIZATION, auth);
    }
    out.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static(GRPC_WEB_PROTO),
    );
    out.insert(header::ACCEPT, HeaderValue::from_static(GRPC_WEB_PROTO));
    Some(out)
}

/// Step 6: a fresh request with no client credential, the session's bearer (OIDC) or its
/// verified caller (local), and only the connection info and session context as extensions.
fn fresh_request(
    req: http::Request<Body>,
    conn: TcpConnectInfo,
    admitted: crate::session::Admitted,
) -> Option<http::Request<Body>> {
    let (parts, body) = req.into_parts();
    let bearer = match &admitted.forward {
        Forward::Bearer(b) => Some(b.as_str()),
        Forward::Local(_) => None,
    };
    let headers = forwarded(&parts.headers, bearer)?;
    let mut fwd = http::Request::new(body);
    *fwd.method_mut() = parts.method;
    *fwd.uri_mut() = parts.uri;
    *fwd.version_mut() = parts.version;
    *fwd.headers_mut() = headers;
    fwd.extensions_mut().insert(conn);
    fwd.extensions_mut().insert(SessionCtx {
        token: admitted.token,
    });
    if let Forward::Local(caller) = admitted.forward {
        fwd.extensions_mut().insert(caller);
    }
    Some(fwd)
}

/// Stamp only the admitted entry, never an inner-service value or a newer browser cookie.
fn with_session_generation(
    mut response: http::Response<Body>,
    entry: &Entry,
) -> http::Response<Body> {
    let Ok(generation) = HeaderValue::from_str(&entry.ui_generation.text()) else {
        return json_error(StatusCode::INTERNAL_SERVER_ERROR, "internal").map(Body::new);
    };
    response
        .headers_mut()
        .insert("x-fort-session-generation", generation);
    response
}

impl Guard {
    fn reject(&self, r: Refused) -> http::Response<Body> {
        self.metrics.reject(r.reason, self.clock.monotonic());
        json_error(r.status, r.code).map(Body::new)
    }

    /// Handles one `POST /fort.v1.<Service>/<Method>`.
    pub(crate) async fn handle(self, req: http::Request<Body>) -> http::Response<Body> {
        // 1.
        if !binary_grpc_web(req.headers()) {
            let r = refused(
                StatusCode::UNSUPPORTED_MEDIA_TYPE,
                "content_type",
                Rejected::ContentType,
            );
            return self.reject(r);
        }
        // 2–4.
        let e = match checked_session(req.headers(), &self.origin, &self.sessions) {
            Ok(e) => e,
            Err(r) => return self.reject(r),
        };
        let Some(conn) = req.extensions().get::<TcpConnectInfo>().cloned() else {
            return json_error(StatusCode::INTERNAL_SERVER_ERROR, "internal").map(Body::new);
        };
        let Some(peer) = conn.remote_addr() else {
            return json_error(StatusCode::INTERNAL_SERVER_ERROR, "internal").map(Body::new);
        };
        // 5.
        let admitted = match self.sessions.admit(&e, peer).await {
            Ok(a) => a,
            Err(Refusal::Ended) => {
                let r = refused(
                    StatusCode::UNAUTHORIZED,
                    "session_ended",
                    Rejected::NoSession,
                );
                return self.reject(r);
            }
            Err(Refusal::Expired) => {
                let r = refused(StatusCode::UNAUTHORIZED, "expired", Rejected::Expired);
                return self.reject(r);
            }
        };
        // 6.
        let Some(fwd) = fresh_request(req, conn, admitted) else {
            return json_error(StatusCode::INTERNAL_SERVER_ERROR, "internal").map(Body::new);
        };
        // 7.
        let Ok(resp) = self.api.clone().oneshot(fwd).await;
        // 8. The API refused the injected bearer (e.g. a disabled principal, AUTH-012). The
        //    authz layer answers every refusal trailers-only (`Status::into_http`), so the
        //    status is in the headers, which tonic-web keeps.
        let unauthenticated = resp
            .headers()
            .get("grpc-status")
            .is_some_and(|s| s.as_bytes() == b"16");
        if unauthenticated {
            self.sessions.end(&e, EndReason::Rejected);
            return json_error(StatusCode::UNAUTHORIZED, "session_ended").map(Body::new);
        }
        with_session_generation(resp, &e)
    }
}

#[cfg(test)]
#[path = "guard_tests.rs"]
mod tests;
