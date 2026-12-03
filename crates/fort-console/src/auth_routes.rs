//! The console's own routes (design/17 §2.2): `/auth/login`, `/auth/callback`, `/auth/session`
//! and `/auth/logout`, plus the cookie, page and error helpers they share. Every answer is
//! `Cache-Control: no-store` and none carries a token.

use std::sync::Arc;

use axum::Router;
use axum::body::Body;
use axum::extract::State;
use axum::response::{IntoResponse as _, Response};
use axum::routing::{get, post};
use fort_core::clock::Clock;
use serde_json::json;
use tonic::codegen::http::{HeaderMap, HeaderValue, StatusCode, header};

use crate::config::Resolved;
use crate::guard;
use crate::idp::IdpClient;
use crate::login::{self, PendingLogins};
use crate::metrics::ConsoleMetrics;
use crate::rand::sha256;
use crate::ratelimit::LoginLimiter;
use crate::record::Recorder;
use crate::session::{EndReason, SessionStore};
use crate::tokens::TokenChecks;

/// The session cookie (CON-002).
pub(crate) const SESSION_COOKIE: &str = "__Host-fort_session";
/// The single-use login cookie that carries `state` (CON-007).
pub(crate) const LOGIN_COOKIE: &str = "__Host-fort_login";

/// What the `/auth` handlers share.
pub(crate) struct AuthState {
    pub(crate) resolved: Resolved,
    /// The IdP client; `None` on a local-only console.
    pub(crate) idp: Option<Arc<IdpClient>>,
    pub(crate) pending: PendingLogins,
    pub(crate) login_limit: LoginLimiter,
    pub(crate) sessions: SessionStore,
    /// The OIDC token checks; `None` on a local-only console.
    pub(crate) checks: Option<Arc<TokenChecks>>,
    pub(crate) recorder: Recorder,
    /// Local sign-in, when `auth.local.enabled`.
    pub(crate) local: Option<crate::local::LocalState>,
    /// The local confirmation backend; its routes need `local` too.
    pub(crate) confirm: Option<Arc<dyn fort_authn::local::LocalConfirmation>>,
    /// The apply confirmation backend; its routes need `local` too.
    pub(crate) apply_confirm: Option<Arc<dyn fort_authn::local::LocalApplyConfirmation>>,
    pub(crate) metrics: Arc<ConsoleMetrics>,
    pub(crate) clock: Arc<dyn Clock>,
}

impl AuthState {
    /// A failed sign-in: counted, a fixed page with a "Try again" link, the login cookie
    /// cleared. No IdP text is echoed.
    pub(crate) fn refuse(&self, status: StatusCode, code: &'static str) -> Response {
        self.metrics.login(code);
        let title = match code {
            "login_refused" => "Sign-in was cancelled",
            "idp_unavailable" => "The sign-in service did not answer",
            "ledger_unavailable" => "Sign-in could not be recorded",
            _ => "Sign-in failed",
        };
        let mut resp = page(status, title, code, true);
        append_cookie(&mut resp, &clear_cookie(LOGIN_COOKIE));
        resp
    }
}

/// The answer to a peer over `console.login_rate_limit` (SPA-414): 429, the code
/// `login_rate_limited` in the page like every other sign-in refusal, and `Retry-After`. No
/// cookie is set and nothing is stored.
pub(crate) fn rate_limited(st: &AuthState, retry_after: u64) -> Response {
    st.metrics.login("login_rate_limited");
    let mut resp = page(
        StatusCode::TOO_MANY_REQUESTS,
        "Too many sign-in attempts",
        "login_rate_limited",
        true,
    );
    if let Ok(v) = HeaderValue::from_str(&retry_after.to_string()) {
        resp.headers_mut().insert(header::RETRY_AFTER, v);
    }
    resp
}

/// The `/auth` routes; other methods on them answer 405.
/// OIDC sign-in only with an issuer, and the local routes only with `auth.local` (design/18
/// §6); an absent route answers 404.
pub(crate) fn router(state: Arc<AuthState>) -> Router {
    let mut r = Router::new()
        .route("/auth/session", get(session))
        .route("/auth/logout", post(logout));
    if state.idp.is_some() {
        r = r.route("/auth/callback", get(login::callback));
    }
    // With local sign-in on, `/auth/login` is the entry (local only: a redirect; both: a
    // chooser; `method=oidc`: the OIDC login). Without it, the OIDC login itself.
    if state.local.is_some() {
        r = r.route("/auth/login", get(crate::local::entry::login));
    } else if state.idp.is_some() {
        r = r.route("/auth/login", get(login::login));
    }
    if state.local.is_some() {
        r = crate::local::routes(r);
        if state.confirm.is_some() {
            r = crate::local::confirm_routes(r);
        }
        if state.apply_confirm.is_some() {
            r = crate::local::apply_confirm_routes(r);
        }
    }
    r.with_state(state)
}

/// The one value of cookie `name` across every `cookie` header; `None` if absent or repeated.
pub(crate) fn cookie_value<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    let mut found = headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .filter_map(|kv| kv.trim().split_once('='))
        .filter(|(k, _)| *k == name)
        .map(|(_, v)| v);
    let first = found.next()?;
    found.next().is_none().then_some(first)
}

/// The session cookie for a new session id (CON-002): no `Max-Age`, a browser-session cookie.
pub(crate) fn session_cookie(id: &str) -> String {
    format!("{SESSION_COOKIE}={id}; HttpOnly; Secure; SameSite=Strict; Path=/")
}

/// A cookie that deletes `name`.
pub(crate) fn clear_cookie(name: &str) -> String {
    let same_site = if name == SESSION_COOKIE {
        "Strict"
    } else {
        "Lax"
    };
    format!("{name}=; HttpOnly; Secure; SameSite={same_site}; Path=/; Max-Age=0")
}

pub(crate) fn append_cookie(resp: &mut Response, cookie: &str) {
    if let Ok(v) = HeaderValue::from_str(cookie) {
        resp.headers_mut().append(header::SET_COOKIE, v);
    }
}

pub(crate) fn no_store(mut resp: Response) -> Response {
    resp.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    resp
}

/// A redirect with cookies.
pub(crate) fn redirect(status: StatusCode, location: &str, cookies: &[String]) -> Response {
    let mut resp = Response::new(Body::empty());
    *resp.status_mut() = status;
    if let Ok(v) = HeaderValue::from_str(location) {
        resp.headers_mut().insert(header::LOCATION, v);
    } else {
        *resp.status_mut() = StatusCode::INTERNAL_SERVER_ERROR;
        return no_store(resp);
    }
    for c in cookies {
        append_cookie(&mut resp, c);
    }
    no_store(resp)
}

/// A plain page of fixed text (never request data).
pub(crate) fn page(status: StatusCode, title: &str, text: &str, try_again: bool) -> Response {
    let link = if try_again {
        r#"<p><a href="/auth/login">Try again</a></p>"#
    } else {
        ""
    };
    let html = format!(
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><title>{title}</title>\
         </head><body><h1>{title}</h1><p>{text}</p>{link}</body></html>"
    );
    let mut resp = (status, html).into_response();
    resp.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/html; charset=utf-8"),
    );
    no_store(resp)
}

/// A JSON refusal `{"error": code}`.
pub(crate) fn json_error(status: StatusCode, code: &'static str) -> Response {
    let mut resp = (status, json!({ "error": code }).to_string()).into_response();
    resp.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    no_store(resp)
}

/// `GET /auth/session`: the SPA's view of its session, or 401. It does not count as activity.
async fn session(State(st): State<Arc<AuthState>>, headers: HeaderMap) -> Response {
    let entry = cookie_value(&headers, SESSION_COOKIE)
        .and_then(|id| st.sessions.lookup(&sha256(id.as_bytes())))
        .filter(|e| st.sessions.live(e));
    let Some(e) = entry else {
        return json_error(StatusCode::UNAUTHORIZED, "session_ended");
    };
    // A local session is verified again here (CON-008): a revoked one shows nothing.
    if matches!(st.sessions.verify_local(&e).await, Some(Err(()))) {
        return json_error(StatusCode::UNAUTHORIZED, "session_ended");
    }
    let info = st.sessions.info(&e);
    let body = json!({
        "principal_display": info.display,
        "session_generation": info.session_generation,
        "environment_name": st.resolved.environment_name,
        "expires_at_ms": info.expires_at_ms,
        "idle_expires_at_ms": info.idle_expires_at_ms,
        "csrf_token": info.csrf,
    });
    let mut resp = (StatusCode::OK, body.to_string()).into_response();
    resp.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    no_store(resp)
}

/// `POST /auth/logout`: origin, session and CSRF as for API calls; ends the session.
async fn logout(State(st): State<Arc<AuthState>>, headers: HeaderMap) -> Response {
    let now = st.clock.monotonic();
    let e = match guard::checked_session(&headers, &st.resolved.origin, &st.sessions) {
        Ok(e) => e,
        Err(r) => {
            st.metrics.reject(r.reason, now);
            return json_error(r.status, r.code);
        }
    };
    st.sessions.end(&e, EndReason::Logout);
    let mut resp = Response::new(Body::empty());
    *resp.status_mut() = StatusCode::NO_CONTENT;
    append_cookie(&mut resp, &clear_cookie(SESSION_COOKIE));
    no_store(resp)
}
