//! The local route handlers (design/18 §§2–3, §6). Each POST runs [`forms::preflight`] and its
//! CSRF check before reading the body. A new normal session is recorded in the ledger
//! (`console_local_login`) before its cookie is set; if that fails there is no session.
//! Every answer is `no-store` JSON or a fixed page; no password, handle or username is echoed.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use std::collections::HashMap;

use axum::extract::{Extension, Query, Request, State};
use axum::response::{IntoResponse as _, Response};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use fort_authn::local::{LocalLogin, LoginOutcome, SetupError, SetupHandle};
use fort_core::local_auth::{LocalAuthError, LocalPassword, LocalSessionHandle};
use serde_json::{Value, json};
use tonic::codegen::http::{HeaderMap, HeaderValue, StatusCode, header};
use tonic::transport::server::TcpConnectInfo;

use super::forms::{self, Refusal};
use super::pages::{self, Page};
use super::{LOGIN_CONTEXT_COOKIE, LocalState, SETUP_COOKIE};
use crate::auth_routes::{
    AuthState, SESSION_COOKIE, append_cookie, clear_cookie, cookie_value, no_store, session_cookie,
};
use crate::guard::{self, CSRF_HEADER, one};
use crate::login::store_session;
use crate::rand::{b64, bytes32, ct_eq, sha256, token32};
use crate::session::{Credential, EndReason, Entry, UiGeneration};

/// A pre-sign-in context's lifetime.
const LOGIN_TTL: Duration = Duration::from_mins(10);

pub(super) fn answer(status: StatusCode, body: &Value, cookies: &[String]) -> Response {
    let mut resp = (status, body.to_string()).into_response();
    resp.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    for c in cookies {
        append_cookie(&mut resp, c);
    }
    no_store(resp)
}

pub(super) fn refuse((status, code): Refusal) -> Response {
    answer(status, &json!({ "error": code, "reload": true }), &[])
}

fn not_found() -> Response {
    answer(StatusCode::NOT_FOUND, &json!({ "error": "not_found" }), &[])
}

/// The `x-fort-csrf` header equals `csrf`, in constant time.
fn csrf_matches(headers: &HeaderMap, csrf: &[u8; 32]) -> bool {
    let sent = one(headers, CSRF_HEADER).unwrap_or_default();
    ct_eq(sent.as_bytes(), b64(csrf).as_bytes())
}

/// The same answer for every sign-in failure (AUTH-018), and the server's own refusals.
fn auth_failed(e: LocalAuthError) -> Response {
    let (status, code, message) = match e {
        LocalAuthError::Invalid => (
            StatusCode::UNAUTHORIZED,
            "invalid",
            "Wrong username or password.",
        ),
        LocalAuthError::RateLimited => (
            StatusCode::TOO_MANY_REQUESTS,
            "rate_limited",
            "Too many attempts. Wait a minute.",
        ),
        LocalAuthError::Busy | LocalAuthError::Unavailable => (
            StatusCode::SERVICE_UNAVAILABLE,
            "unavailable",
            "Fort is busy. Try again.",
        ),
    };
    let body = json!({ "error": code, "message": message, "reload": true });
    answer(status, &body, &[clear_cookie(LOGIN_CONTEXT_COOKIE)])
}

fn setup_failed(e: SetupError) -> Response {
    let (status, code, message, reload) = match e {
        SetupError::Rejected(rule) => {
            (StatusCode::BAD_REQUEST, "rejected", rule.to_string(), false)
        }
        SetupError::Invalid => (
            StatusCode::UNAUTHORIZED,
            "invalid",
            "That did not work. Sign in again.".to_owned(),
            false,
        ),
        SetupError::RateLimited => (
            StatusCode::TOO_MANY_REQUESTS,
            "rate_limited",
            "Too many attempts. Wait a minute.".to_owned(),
            false,
        ),
        SetupError::Busy | SetupError::Unavailable => (
            StatusCode::SERVICE_UNAVAILABLE,
            "unavailable",
            "Fort is busy. Try again.".to_owned(),
            false,
        ),
    };
    answer(
        status,
        &json!({ "error": code, "message": message, "reload": reload }),
        &[],
    )
}

pub(super) fn peer_of(conn: &TcpConnectInfo) -> Option<SocketAddr> {
    conn.remote_addr()
}

/// `GET /auth/local/login`: a fresh one-use context and the page. Each request stores state,
/// so each one counts against the peer's `console.login_rate_limit` first, as the OIDC page's
/// does (design/17 step 0); a refused peer stores nothing.
pub(crate) async fn login_page(
    State(st): State<Arc<AuthState>>,
    Extension(conn): Extension<TcpConnectInfo>,
    headers: HeaderMap,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    let Some(local) = &st.local else {
        return not_found();
    };
    let Some(peer) = peer_of(&conn) else {
        return refuse((StatusCode::INTERNAL_SERVER_ERROR, "internal"));
    };
    if let Err(retry_after) = st.login_limit.admit(peer.ip()) {
        return crate::auth_routes::rate_limited(&st, retry_after);
    }
    // WebKit refuses `__Host-` and `Secure` cookies over plain HTTP, so it could never hold the
    // context: say so instead of failing every POST (as the OIDC page does).
    if st.resolved.plain_http && crate::login::webkit(&headers) {
        return crate::auth_routes::page(
            StatusCode::OK,
            "Use the HTTPS console or another browser",
            "Safari can't sign in to a console served over plain HTTP. Use the console's HTTPS \
             address, or sign in with Chrome, Edge or Firefox.",
            false,
        );
    }
    let (Some(cookie), Some(csrf)) = (token32(), bytes32()) else {
        return refuse((StatusCode::INTERNAL_SERVER_ERROR, "internal"));
    };
    let text = b64(csrf.as_ref());
    // A same-origin path to go to after sign-in (the apply confirmation link, M08h5), kept on the
    // server with the context: the page never carries it, so a form cannot change it.
    let back = crate::login::return_path(q.get("return"));
    let back = if back == "/" { String::new() } else { back };
    local
        .logins
        .put(sha256(cookie.as_bytes()), csrf, back, LOGIN_TTL);
    let mut resp = pages::render(Page::Login, &text);
    let secs = LOGIN_TTL.as_secs();
    let c = format!(
        "{LOGIN_CONTEXT_COOKIE}={}; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age={secs}",
        cookie.as_str()
    );
    append_cookie(&mut resp, &c);
    resp
}

/// `POST /auth/local/login`: Origin, context and CSRF before the body; then sign-in.
pub(crate) async fn login(
    State(st): State<Arc<AuthState>>,
    Extension(conn): Extension<TcpConnectInfo>,
    req: Request,
) -> Response {
    let Some(local) = &st.local else {
        return not_found();
    };
    let (parts, body) = req.into_parts();
    let headers = parts.headers;
    if let Err(r) = forms::preflight(&headers, &st.resolved.origin) {
        return refuse(r);
    }
    let ctx = cookie_value(&headers, LOGIN_CONTEXT_COOKIE)
        .and_then(|c| local.logins.take_labelled(&sha256(c.as_bytes())));
    let Some(back) = ctx.and_then(|(c, back)| csrf_matches(&headers, &c).then_some(back)) else {
        return refuse((StatusCode::FORBIDDEN, "csrf"));
    };
    let Some(peer) = peer_of(&conn) else {
        return refuse((StatusCode::INTERNAL_SERVER_ERROR, "internal"));
    };
    let fields = match forms::read(body).await {
        Ok(f) => f,
        Err(r) => return refuse(r),
    };
    let (Some(user), Some(pass)) = (fields.get("username"), fields.get("password")) else {
        return auth_failed(LocalAuthError::Invalid);
    };
    let Ok(pass) = LocalPassword::new(pass.to_owned()) else {
        return auth_failed(LocalAuthError::Invalid);
    };
    match local.auth.login(user, &pass, peer.ip()).await {
        Ok(LoginOutcome::Session(l)) => {
            start(&st, local, &headers, l, peer, (user.to_owned(), &back)).await
        }
        Ok(LoginOutcome::Setup(s)) => {
            let (cookie, Some(csrf)) = (URL_SAFE_NO_PAD.encode(s.handle.as_bytes()), bytes32())
            else {
                return refuse((StatusCode::INTERNAL_SERVER_ERROR, "internal"));
            };
            let left = s
                .expires_at
                .duration_since(fort_core::Clock::now(&*st.clock))
                .unwrap_or(Duration::ZERO);
            local
                .setups
                .put(sha256(cookie.as_bytes()), csrf, user.to_owned(), left);
            let set = format!(
                "{SETUP_COOKIE}={cookie}; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age={}",
                left.as_secs()
            );
            let cookies = [set, clear_cookie(LOGIN_CONTEXT_COOKIE)];
            answer(
                StatusCode::OK,
                &json!({ "redirect": "/auth/local/setup" }),
                &cookies,
            )
        }
        Err(e) => auth_failed(e),
    }
}

/// `GET /auth/local/setup`: the page for a live setup ticket, else back to sign-in.
pub(crate) async fn setup_page(State(st): State<Arc<AuthState>>, headers: HeaderMap) -> Response {
    let Some(local) = &st.local else {
        return not_found();
    };
    let ctx =
        cookie_value(&headers, SETUP_COOKIE).and_then(|c| local.setups.get(&sha256(c.as_bytes())));
    match ctx {
        Some((csrf, _)) => pages::render(Page::Setup, &b64(csrf.as_ref())),
        None => crate::auth_routes::redirect(
            StatusCode::SEE_OTHER,
            "/auth/local/login",
            &[clear_cookie(SETUP_COOKIE)],
        ),
    }
}

/// `POST /auth/local/setup`: setup authority and CSRF before the body; then the permanent
/// password and a fresh normal session.
pub(crate) async fn setup(
    State(st): State<Arc<AuthState>>,
    Extension(conn): Extension<TcpConnectInfo>,
    req: Request,
) -> Response {
    let Some(local) = &st.local else {
        return not_found();
    };
    let (parts, body) = req.into_parts();
    let headers = parts.headers;
    if let Err(r) = forms::preflight(&headers, &st.resolved.origin) {
        return refuse(r);
    }
    let Some(cookie) = cookie_value(&headers, SETUP_COOKIE) else {
        return refuse((StatusCode::UNAUTHORIZED, "no_setup"));
    };
    let key = sha256(cookie.as_bytes());
    let Some((csrf, label)) = local.setups.get(&key) else {
        return refuse((StatusCode::UNAUTHORIZED, "no_setup"));
    };
    if !csrf_matches(&headers, &csrf) {
        return refuse((StatusCode::FORBIDDEN, "csrf"));
    }
    let handle = URL_SAFE_NO_PAD
        .decode(cookie)
        .ok()
        .and_then(|b| <[u8; 32]>::try_from(b.as_slice()).ok())
        .map(SetupHandle::from_bytes);
    let (Some(handle), Some(peer)) = (handle, peer_of(&conn)) else {
        return refuse((StatusCode::UNAUTHORIZED, "no_setup"));
    };
    let fields = match forms::read(body).await {
        Ok(f) => f,
        Err(r) => return refuse(r),
    };
    let new = fields
        .get("new")
        .and_then(|p| LocalPassword::new(p.to_owned()).ok());
    let confirm = fields
        .get("confirm")
        .and_then(|p| LocalPassword::new(p.to_owned()).ok());
    let (Some(new), Some(confirm)) = (new, confirm) else {
        return setup_failed(SetupError::Rejected(
            fort_authn::local::PasswordRule::Length,
        ));
    };
    match local.auth.setup(&handle, &new, &confirm, peer.ip()).await {
        Ok(l) => {
            local.setups.remove(&key);
            start(&st, local, &headers, l, peer, (label, "")).await
        }
        Err(SetupError::Invalid) => {
            local.setups.remove(&key);
            let body =
                json!({ "error": "invalid", "message": "This setup has ended. Sign in again." });
            answer(
                StatusCode::UNAUTHORIZED,
                &body,
                &[clear_cookie(SETUP_COOKIE)],
            )
        }
        Err(e) => setup_failed(e),
    }
}

/// `POST /auth/local/password`: a normal local session and its CSRF (checked by the guard's
/// rule) before the body; every session of the person ends, this one included.
pub(crate) async fn change_password(
    State(st): State<Arc<AuthState>>,
    Extension(conn): Extension<TcpConnectInfo>,
    req: Request,
) -> Response {
    let Some(local) = &st.local else {
        return not_found();
    };
    let (parts, body) = req.into_parts();
    let headers = parts.headers;
    if let Err(r) = forms::preflight(&headers, &st.resolved.origin) {
        return refuse(r);
    }
    let e = match guard::checked_session(&headers, &st.resolved.origin, &st.sessions) {
        Ok(e) if st.sessions.live(&e) => e,
        Ok(_) => return refuse((StatusCode::UNAUTHORIZED, "session_ended")),
        Err(r) => return refuse((r.status, r.code)),
    };
    let Credential::Local { handle, .. } = &e.cred else {
        return refuse((StatusCode::BAD_REQUEST, "not_local"));
    };
    let Some(peer) = peer_of(&conn) else {
        return refuse((StatusCode::INTERNAL_SERVER_ERROR, "internal"));
    };
    let fields = match forms::read(body).await {
        Ok(f) => f,
        Err(r) => return refuse(r),
    };
    let pw = |name: &str| {
        fields
            .get(name)
            .and_then(|p| LocalPassword::new(p.to_owned()).ok())
    };
    let (Some(current), Some(new), Some(confirm)) = (pw("current"), pw("new"), pw("confirm"))
    else {
        return setup_failed(SetupError::Invalid);
    };
    match local
        .auth
        .change_password(handle, &current, &new, &confirm, peer.ip())
        .await
    {
        Ok(()) => {
            st.sessions.end(&e, EndReason::Logout);
            let body = json!({ "redirect": "/auth/local/login" });
            answer(StatusCode::OK, &body, &[clear_cookie(SESSION_COOKIE)])
        }
        Err(err) => setup_failed(err),
    }
}

/// A fort-authn session not yet stored in the console; released when dropped while armed.
struct Unstored<'a> {
    auth: &'a fort_authn::local::LocalAuth,
    handle: Option<LocalSessionHandle>,
}

impl Drop for Unstored<'_> {
    fn drop(&mut self) {
        if let Some(h) = self.handle.take() {
            self.auth.release(&h);
        }
    }
}

/// A new normal session from `l`: recorded, stored, then its cookie (CON-002).
async fn start(
    st: &AuthState,
    local: &LocalState,
    headers: &HeaderMap,
    l: LocalLogin,
    peer: SocketAddr,
    (display, back): (String, &str),
) -> Response {
    // Until its console entry is stored, the fort-authn session is released on any return and
    // if this request is dropped while the ledger write runs: nothing is left allocated.
    let mut unstored = Unstored {
        auth: &local.auth,
        handle: Some(LocalSessionHandle::from_bytes(*l.handle.as_bytes())),
    };
    let (Some(id), Some(csrf), Some(generation)) = (token32(), bytes32(), UiGeneration::generate())
    else {
        return refuse((StatusCode::INTERNAL_SERVER_ERROR, "internal"));
    };
    let status = l.status.clone();
    if !st.recorder.local_login(&status, peer).await {
        return answer(
            StatusCode::SERVICE_UNAVAILABLE,
            &json!({ "error": "ledger_unavailable", "reload": true }),
            &[],
        );
    }
    let entry = Arc::new(Entry::local(
        sha256(id.as_bytes()),
        csrf,
        generation,
        l,
        display,
        st.clock.as_ref(),
    ));
    store_session(st, headers, entry);
    unstored.handle = None;
    st.metrics.login("ok");
    let cookies = [
        session_cookie(&id),
        clear_cookie(LOGIN_CONTEXT_COOKIE),
        clear_cookie(SETUP_COOKIE),
    ];
    let to = if back.is_empty() { "/" } else { back };
    answer(StatusCode::OK, &json!({ "redirect": to }), &cookies)
}
