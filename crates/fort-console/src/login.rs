//! Sign-in by authorization code with PKCE (design/17 §3.1, D1, CON-007). fortd alone holds
//! `nonce` and the PKCE verifier; the browser carries only `state`, in the authorization
//! redirect and the `__Host-fort_login` cookie. Each pending login is single use and lives at
//! most 10 minutes.

use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use axum::Extension;
use axum::extract::{Query, State};
use axum::response::Response;
use fort_core::clock::Clock;
use fort_core::time::MonotonicInstant;
use openidconnect::reqwest::Url;
use tonic::codegen::http::{HeaderMap, StatusCode, header};
use tonic::transport::server::TcpConnectInfo;
use zeroize::Zeroizing;

use crate::auth_routes::{
    AuthState, LOGIN_COOKIE, SESSION_COOKIE, clear_cookie, cookie_value, page, rate_limited,
    redirect, session_cookie,
};
use crate::idp::IdpClient;
use crate::rand::{bytes32, challenge, ct_eq, sha256, token32};
use crate::session::{EndReason, Entry, UiGeneration};
use crate::tokens::{CheckError, Expect, TokenChecks};

/// How long a pending login lives (CON-007).
pub(crate) const PENDING_TTL: Duration = Duration::from_mins(10);

/// One pending login. No `Debug`: it holds the nonce and verifier.
struct Pending {
    nonce: Zeroizing<String>,
    verifier: Zeroizing<String>,
    return_path: String,
    created: MonotonicInstant,
}

#[derive(Default)]
struct Book {
    by_state: HashMap<[u8; 32], Pending>,
    order: VecDeque<[u8; 32]>,
}

/// The pending logins, keyed by SHA-256(state), bounded by `console.max_pending_logins`.
pub(crate) struct PendingLogins {
    book: Mutex<Book>,
    capacity: usize,
    clock: Arc<dyn Clock>,
}

impl PendingLogins {
    pub(crate) fn new(capacity: usize, clock: Arc<dyn Clock>) -> Self {
        Self {
            book: Mutex::new(Book::default()),
            capacity,
            clock,
        }
    }

    fn put(&self, state: &str, p: Pending) {
        let now = self.clock.monotonic();
        let mut b = self.book.lock().unwrap_or_else(PoisonError::into_inner);
        let Book { by_state, order } = &mut *b;
        by_state.retain(|_, v| now.saturating_duration_since(v.created) <= PENDING_TTL);
        order.retain(|k| by_state.contains_key(k));
        while by_state.len() >= self.capacity.max(1) {
            let Some(oldest) = order.pop_front() else {
                break;
            };
            by_state.remove(&oldest);
        }
        let key = sha256(state.as_bytes());
        by_state.insert(key, p);
        order.push_back(key);
    }

    /// Removes the pending login for `state`; returns it only if it is at most 10 minutes old.
    fn take(&self, state: &str) -> Option<Pending> {
        let now = self.clock.monotonic();
        let mut b = self.book.lock().unwrap_or_else(PoisonError::into_inner);
        let key = sha256(state.as_bytes());
        let p = b.by_state.remove(&key)?;
        b.order.retain(|k| *k != key);
        (now.saturating_duration_since(p.created) <= PENDING_TTL).then_some(p)
    }

    /// How many logins are pending.
    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.book
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .by_state
            .len()
    }
}

/// The `WebKit` engine (Safari and every iOS browser), which drops `Secure` cookies from
/// plain-HTTP loopback origins (bug 232088); Chrome, Edge and Firefox on desktop are not it.
pub(crate) fn webkit(headers: &HeaderMap) -> bool {
    let ua = headers
        .get(header::USER_AGENT)
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default();
    ua.contains("AppleWebKit")
        && !["Chrome/", "Chromium/", "Edg/"]
            .iter()
            .any(|b| ua.contains(b))
}

/// A same-origin path to return to after sign-in, else `/`.
pub(crate) fn return_path(raw: Option<&String>) -> String {
    match raw {
        Some(p)
            if p.starts_with('/')
                && !p.starts_with("//")
                && !p.starts_with("/\\")
                && p.len() <= 2048
                && !p.chars().any(char::is_control) =>
        {
            p.clone()
        }
        _ => "/".to_owned(),
    }
}

/// `GET /auth/login?return=<path>`.
pub(crate) async fn login(
    State(st): State<Arc<AuthState>>,
    Extension(conn): Extension<TcpConnectInfo>,
    headers: HeaderMap,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    // SPA-414: first, before any work or any stored state; no peer address, no sign-in.
    let Some(peer) = conn.remote_addr() else {
        return st.refuse(StatusCode::INTERNAL_SERVER_ERROR, "internal");
    };
    if let Err(retry_after) = st.login_limit.admit(peer.ip()) {
        return rate_limited(&st, retry_after);
    }
    if st.resolved.plain_http && webkit(&headers) {
        return page(
            StatusCode::OK,
            "Use the HTTPS console or another browser",
            "Safari can't sign in to a console served over plain HTTP. Use the console's HTTPS \
             address, or sign in with Chrome, Edge or Firefox.",
            false,
        );
    }
    let back = return_path(q.get("return"));
    let (Some(idp), Some(oidc)) = (&st.idp, &st.resolved.oidc) else {
        return st.refuse(StatusCode::NOT_FOUND, "not_found");
    };
    let Ok(endpoints) = idp.endpoints().await else {
        return st.refuse(StatusCode::BAD_GATEWAY, "idp_unavailable");
    };
    let (Some(state), Some(nonce), Some(verifier)) = (token32(), token32(), token32()) else {
        return st.refuse(StatusCode::INTERNAL_SERVER_ERROR, "internal");
    };
    let Ok(mut url) = Url::parse(&endpoints.authorize) else {
        return st.refuse(StatusCode::BAD_GATEWAY, "idp_unavailable");
    };
    let mut scopes: Vec<&str> = vec!["openid"];
    scopes.extend(
        oidc.issuer
            .scopes
            .iter()
            .map(String::as_str)
            .filter(|s| *s != "openid"),
    );
    url.query_pairs_mut()
        .append_pair("response_type", "code")
        .append_pair("client_id", &oidc.client_id)
        .append_pair("redirect_uri", &oidc.redirect_uri)
        .append_pair("scope", &scopes.join(" "))
        .append_pair("state", &state)
        .append_pair("nonce", &nonce)
        .append_pair("code_challenge", &challenge(&verifier))
        .append_pair("code_challenge_method", "S256");
    let created = st.clock.monotonic();
    let pending = Pending {
        nonce,
        verifier,
        return_path: back,
        created,
    };
    st.pending.put(&state, pending);
    let cookie = format!(
        "{LOGIN_COOKIE}={}; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=600",
        state.as_str()
    );
    redirect(StatusCode::FOUND, url.as_str(), &[cookie])
}

/// Callback steps 1–2: the query's `state` equals the login cookie's (constant time), and its
/// pending login is taken: single use, at most 10 minutes old.
fn take_pending(
    st: &AuthState,
    headers: &HeaderMap,
    q: &HashMap<String, String>,
) -> Result<Pending, (StatusCode, &'static str)> {
    let cookie = cookie_value(headers, LOGIN_COOKIE);
    let state = q.get("state");
    let matched = match (cookie, state) {
        (Some(c), Some(s)) => ct_eq(c.as_bytes(), s.as_bytes()),
        _ => false,
    };
    let Some(state) = state.filter(|_| matched) else {
        return Err((StatusCode::BAD_REQUEST, "login_state_mismatch"));
    };
    st.pending
        .take(state)
        .ok_or((StatusCode::BAD_REQUEST, "login_expired"))
}

/// Stores a new session. A sign-in on a browser that still holds a session replaces it: the
/// old cookie stops working at once, even if it was copied elsewhere.
/// The OIDC collaborators; all present exactly when an issuer is configured.
fn oidc_parts(st: &AuthState) -> Option<(&IdpClient, &TokenChecks, &crate::config::OidcResolved)> {
    Some((
        st.idp.as_deref()?,
        st.checks.as_deref()?,
        st.resolved.oidc.as_ref()?,
    ))
}

pub(crate) fn store_session(st: &AuthState, headers: &HeaderMap, entry: Arc<Entry>) {
    if let Some(old) = cookie_value(headers, SESSION_COOKIE)
        .and_then(|id| st.sessions.lookup(&sha256(id.as_bytes())))
    {
        st.sessions.end(&old, EndReason::Logout);
    }
    st.sessions.insert(entry);
}

/// `GET /auth/callback?code&state` (design/17 §3.1 steps 1–9). The login cookie is cleared on
/// every answer.
pub(crate) async fn callback(
    State(st): State<Arc<AuthState>>,
    Extension(conn): Extension<TcpConnectInfo>,
    headers: HeaderMap,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    callback_with_generation(
        State(st),
        Extension(conn),
        headers,
        Query(q),
        UiGeneration::generate,
    )
    .await
}

/// An IdP error or absent code never reaches the exchange, and its text is never shown.
fn sign_in_code(query: &HashMap<String, String>) -> Option<&str> {
    match (query.get("error"), query.get("code")) {
        (None, Some(code)) if !code.is_empty() => Some(code),
        _ => None,
    }
}

/// Steps 4–7: the code exchange with the verifier, then the bearer through the API's
/// authenticator and the ID token, its sub and nonce. The issuer is the session's.
async fn exchange(
    st: &AuthState,
    code: &str,
    pending: &Pending,
    peer: std::net::SocketAddr,
) -> Result<(crate::tokens::Verified, fort_core::identity::IssuerName), (StatusCode, &'static str)>
{
    let (idp, checks, oidc) = oidc_parts(st).ok_or((StatusCode::NOT_FOUND, "not_found"))?;
    let set = idp
        .exchange_code(code, &pending.verifier, &oidc.redirect_uri)
        .await
        .map_err(|_| (StatusCode::BAD_GATEWAY, "idp_unavailable"))?;
    let expect = Expect::SignIn {
        nonce: &pending.nonce,
    };
    match checks.check(set, peer, expect).await {
        Ok(v) => Ok((v, oidc.settings.name.clone())),
        Err(CheckError::Idp) => Err((StatusCode::BAD_GATEWAY, "idp_unavailable")),
        Err(CheckError::Rejected) => Err((StatusCode::FORBIDDEN, "login_rejected")),
    }
}

/// The same authentication and refusal path for production and deterministic factory tests.
async fn callback_with_generation<F>(
    State(st): State<Arc<AuthState>>,
    Extension(conn): Extension<TcpConnectInfo>,
    headers: HeaderMap,
    Query(q): Query<HashMap<String, String>>,
    make_generation: F,
) -> Response
where
    F: FnOnce() -> Option<UiGeneration> + Send,
{
    let Some(peer) = conn.remote_addr() else {
        return st.refuse(StatusCode::INTERNAL_SERVER_ERROR, "internal");
    };
    let pending = match take_pending(&st, &headers, &q) {
        Ok(p) => p,
        Err((status, code)) => return st.refuse(status, code),
    };
    // 3. The IdP refused, or sent no code. Its text is never shown.
    let Some(code) = sign_in_code(&q) else {
        return st.refuse(StatusCode::BAD_REQUEST, "login_refused");
    };
    // 4–7.
    let (v, issuer) = match exchange(&st, code, &pending, peer).await {
        Ok(found) => found,
        Err((status, why)) => return st.refuse(status, why),
    };
    // 8. Independent UI metadata is created only after verified sign-in.
    let Some(generation) = make_generation() else {
        return st.refuse(StatusCode::INTERNAL_SERVER_ERROR, "internal");
    };
    // The session is recorded before its cookie exists.
    let (Some(id), Some(csrf)) = (token32(), bytes32()) else {
        return st.refuse(StatusCode::INTERNAL_SERVER_ERROR, "internal");
    };
    let entry = Arc::new(Entry::new(
        sha256(id.as_bytes()),
        csrf,
        generation,
        v,
        st.clock.as_ref(),
    ));
    if !st
        .recorder
        .login(entry.principal, issuer, entry.prefix(), peer)
        .await
    {
        return st.refuse(StatusCode::SERVICE_UNAVAILABLE, "ledger_unavailable");
    }
    store_session(&st, &headers, entry.clone());
    st.metrics.login("ok");
    tracing::info!(session = %entry.prefix(), principal = %entry.principal, "console sign-in");
    // 9. Back to where the person started.
    let cookies = [session_cookie(&id), clear_cookie(LOGIN_COOKIE)];
    redirect(StatusCode::SEE_OTHER, &pending.return_path, &cookies)
}

#[cfg(test)]
#[path = "login_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "login/callback_generation_tests.rs"]
mod callback_generation_tests;
