//! `GET` and `POST /auth/local/confirm/<challenge-id>` (design/18 §4, M25c). The page is opened
//! from inside the console, so the `SameSite=Strict` session cookie goes with it; the POST carries
//! the same Origin and CSRF checks as every local POST, before its body is read. The password is
//! checked for exactly the challenge in the path, by [`LocalConfirmation`], which is the only
//! thing that can turn it into a decision. Every response is `no-store`.

use std::sync::Arc;

use axum::extract::{Extension, Path, Request, State};
use axum::response::Response;
use fort_authn::local::{ConfirmError, ConfirmOutcome, ConfirmRefusal};
use fort_core::ChallengeId;
use fort_core::local_auth::{LocalPassword, LocalSessionHandle};
use serde_json::json;
use tonic::codegen::http::{HeaderMap, StatusCode};
use tonic::transport::server::TcpConnectInfo;

use super::confirm_page;
use super::forms;
use super::handlers::{answer, peer_of, refuse};
use crate::auth_routes::{AuthState, SESSION_COOKIE, cookie_value};
use crate::guard;
use crate::rand::sha256;
use crate::session::{Credential, Entry};

/// The confirmation page's address for `id`.
fn action(id: ChallengeId) -> String {
    format!("/auth/local/confirm/{id}")
}

/// The session's local entry, from the cookie alone (a GET carries no CSRF token). An OIDC
/// session, an ended one and no session at all are the same: nothing.
pub(super) fn local_entry(st: &AuthState, headers: &HeaderMap) -> Option<Arc<Entry>> {
    let id = cookie_value(headers, SESSION_COOKIE)?;
    let e = st.sessions.lookup(&sha256(id.as_bytes()))?;
    (st.sessions.live(&e) && matches!(e.cred, Credential::Local { .. })).then_some(e)
}

fn handle_of(e: &Entry) -> Option<&LocalSessionHandle> {
    match &e.cred {
        Credential::Local { handle, .. } => Some(handle),
        Credential::Oidc(_) => None,
    }
}

/// `GET`: the call to confirm, or one fixed page. Nothing about the call is loaded before
/// every authority check passed (that is [`LocalConfirmation::preview`]'s order).
pub(crate) async fn page(
    State(st): State<Arc<AuthState>>,
    Path(raw): Path<String>,
    headers: HeaderMap,
) -> Response {
    let (Some(confirm), true) = (st.confirm.as_ref(), st.local.is_some()) else {
        return confirm_page::neutral();
    };
    let Ok(id) = raw.parse::<ChallengeId>() else {
        return confirm_page::neutral();
    };
    let Some(e) = local_entry(&st, &headers) else {
        return confirm_page::sign_in_first();
    };
    let Some(handle) = handle_of(&e) else {
        return confirm_page::sign_in_first();
    };
    match confirm.preview(handle, id).await {
        Ok(view) => confirm_page::render(&view, &e.csrf_text(), &action(id)),
        Err(ConfirmError::Refused(_)) => confirm_page::ended(),
        Err(_) => confirm_page::neutral(),
    }
}

/// `POST`: Origin, content type and length, then the session and its CSRF, all before the body;
/// then the password, checked fresh for this challenge.
pub(crate) async fn submit(
    State(st): State<Arc<AuthState>>,
    Extension(conn): Extension<TcpConnectInfo>,
    Path(raw): Path<String>,
    req: Request,
) -> Response {
    let (Some(confirm), true) = (st.confirm.as_ref(), st.local.is_some()) else {
        return refuse((StatusCode::NOT_FOUND, "not_found"));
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
    let (Some(handle), Some(peer)) = (handle_of(&e), peer_of(&conn)) else {
        return refuse((StatusCode::UNAUTHORIZED, "session_ended"));
    };
    let Ok(id) = raw.parse::<ChallengeId>() else {
        return reply(&Err(ConfirmError::NotFound));
    };
    let fields = match forms::read(body).await {
        Ok(f) => f,
        Err(r) => return refuse(r),
    };
    let Some(password) = fields
        .get("password")
        .and_then(|p| LocalPassword::new(p.to_owned()).ok())
    else {
        return reply(&Err(ConfirmError::WrongPassword { remaining: 0 }));
    };
    reply(&confirm.confirm(handle, id, &password, peer.ip()).await)
}

/// The answer for `result`: one fixed message, never any call data, password or account.
fn reply(result: &Result<ConfirmOutcome, ConfirmError>) -> Response {
    let (status, message, done, last) = match result {
        Ok(ConfirmOutcome::Approved) => (
            StatusCode::OK,
            "Approved. You can close this tab and return to the console.".to_owned(),
            true,
            true,
        ),
        Ok(ConfirmOutcome::Denied) => (
            StatusCode::OK,
            "Denied. You can close this tab and return to the console.".to_owned(),
            true,
            true,
        ),
        Ok(ConfirmOutcome::Recorded { have, need }) => (
            StatusCode::OK,
            format!(
                "Recorded ({have} of {need}). Another person must confirm before it takes effect."
            ),
            true,
            true,
        ),
        Err(ConfirmError::WrongPassword { remaining }) => (
            StatusCode::UNAUTHORIZED,
            format!("Wrong password. {remaining} attempts left."),
            false,
            false,
        ),
        Err(ConfirmError::Refused(why)) => (
            StatusCode::CONFLICT,
            refusal_text(*why).to_owned(),
            false,
            true,
        ),
        Err(ConfirmError::RateLimited) => (
            StatusCode::TOO_MANY_REQUESTS,
            "Too many attempts. Wait a minute.".to_owned(),
            false,
            false,
        ),
        Err(ConfirmError::Busy | ConfirmError::Unavailable) => (
            StatusCode::SERVICE_UNAVAILABLE,
            "Fort is busy. Try again.".to_owned(),
            false,
            false,
        ),
        Err(ConfirmError::NotFound) => (
            StatusCode::NOT_FOUND,
            "This confirmation is not available.".to_owned(),
            false,
            true,
        ),
    };
    // The messages are fixed text the script sets with `textContent`, never markup.
    answer(
        status,
        &json!({ "message": message, "done": done, "final": last }),
        &[],
    )
}

const fn refusal_text(why: ConfirmRefusal) -> &'static str {
    match why {
        ConfirmRefusal::Expired => "This confirmation expired. Start it again from the console.",
        ConfirmRefusal::Cancelled => "This confirmation was cancelled.",
        ConfirmRefusal::AlreadyUsed => "This confirmation was already used.",
        ConfirmRefusal::Abandoned => "Too many wrong passwords. Start it again from the console.",
        ConfirmRefusal::Stopped => "The agent is stopped, so this cannot be approved now.",
        ConfirmRefusal::PolicyChanged => "The policy changed. Start it again from the console.",
        ConfirmRefusal::NotAllowed => "You cannot decide this approval here.",
        ConfirmRefusal::OidcRequired => {
            "This approval needs your organisation's sign-in. Use that instead."
        }
    }
}
