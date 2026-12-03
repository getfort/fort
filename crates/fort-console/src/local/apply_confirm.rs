//! `GET` and `POST /auth/local/apply/<challenge-id>` (design/18 §4, M08h5): a local person
//! confirms a policy pre-approval for a service account with their password. The page is opened
//! from the person's own session, from a link in a terminal, Slack or mail: a cross-site
//! navigation does not carry the `SameSite=Strict` cookie, so with no session the page says only
//! to sign in first, and the sign-in returns here. The POST has the same Origin and CSRF checks as
//! every local POST, before its body is read. The password is checked for exactly the challenge
//! in the path, by [`LocalApplyConfirmation`], which is the only thing that can record the
//! pre-approval. Every response is `no-store`, and no failure says why.

use std::sync::Arc;

use axum::extract::{Extension, Path, Request, State};
use axum::response::Response;
use fort_authn::local::{ApplyConfirmOutcome, ConfirmError};
use fort_core::ChallengeId;
use fort_core::local_auth::{LocalPassword, LocalSessionHandle};
use serde_json::json;
use tonic::codegen::http::{HeaderMap, StatusCode};
use tonic::transport::server::TcpConnectInfo;

use super::apply_confirm_page as page_of;
use super::confirm_page;
use super::forms;
use super::handlers::{answer, peer_of, refuse};
use crate::auth_routes::{AuthState, SESSION_COOKIE, cookie_value};
use crate::guard;
use crate::rand::sha256;
use crate::session::{Credential, Entry};

/// The confirmation page's address for `id`.
fn action(id: ChallengeId) -> String {
    format!("/auth/local/apply/{id}")
}

/// The session's local entry, from the cookie alone (a GET carries no CSRF token). An OIDC
/// session, an ended one and no session at all are the same: nothing.
fn local_entry(st: &AuthState, headers: &HeaderMap) -> Option<Arc<Entry>> {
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

/// `GET`: the change to confirm, or one fixed page. Nothing of the stored row is shown before
/// every authority check passed (that is [`LocalApplyConfirmation::preview`]'s order); without a
/// session, nothing at all but the request to sign in.
pub(crate) async fn page(
    State(st): State<Arc<AuthState>>,
    Path(raw): Path<String>,
    headers: HeaderMap,
) -> Response {
    let (Some(confirm), true) = (st.apply_confirm.as_ref(), st.local.is_some()) else {
        return confirm_page::neutral();
    };
    let Ok(id) = raw.parse::<ChallengeId>() else {
        return confirm_page::neutral();
    };
    let Some(e) = local_entry(&st, &headers) else {
        return page_of::sign_in_first(&action(id));
    };
    let Some(handle) = handle_of(&e) else {
        return page_of::sign_in_first(&action(id));
    };
    match confirm.preview(handle, id).await {
        Ok(view) => page_of::render(&view, &e.csrf_text(), &action(id)),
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
    let (Some(confirm), true) = (st.apply_confirm.as_ref(), st.local.is_some()) else {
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

/// The answer for `result`: one fixed message, never any diff data, password or account.
fn reply(result: &Result<ApplyConfirmOutcome, ConfirmError>) -> Response {
    let (status, message, done, last) = match result {
        Ok(ApplyConfirmOutcome::Confirmed { .. }) => (
            StatusCode::OK,
            "Pre-approved. You can close this tab; the apply can now continue.",
            true,
            true,
        ),
        Err(ConfirmError::WrongPassword { remaining }) => {
            return answer(
                StatusCode::UNAUTHORIZED,
                &json!({
                    "message": format!("Wrong password. {remaining} attempts left."),
                    "done": false,
                    "final": false
                }),
                &[],
            );
        }
        Err(ConfirmError::Refused(_)) => (
            StatusCode::CONFLICT,
            "This confirmation is no longer valid. Start it again from the command line.",
            false,
            true,
        ),
        Err(ConfirmError::RateLimited) => (
            StatusCode::TOO_MANY_REQUESTS,
            "Too many attempts. Wait a minute.",
            false,
            false,
        ),
        Err(ConfirmError::Busy | ConfirmError::Unavailable) => (
            StatusCode::SERVICE_UNAVAILABLE,
            "Fort is busy. Try again.",
            false,
            false,
        ),
        Err(ConfirmError::NotFound) => (
            StatusCode::NOT_FOUND,
            "This confirmation is not available.",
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
