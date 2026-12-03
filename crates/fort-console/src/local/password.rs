//! `GET /auth/local/password` (design/18 §6, M25d): the change-password page. M25b's
//! `POST /auth/local/password` does the change; this page is its form. It needs a normal local
//! session: with none it shows only a link to sign in (the return path re-encoded), and nothing
//! about any account. The form carries the session's CSRF token, never a password in the URL.

use std::sync::Arc;

use axum::extract::State;
use axum::response::Response;
use tonic::codegen::http::{HeaderMap, StatusCode};

use super::confirm::local_entry;
use super::confirm_page::{escape_html, html, shell};
use super::entry::local_login_url;
use super::pages::{self, Page};
use crate::auth_routes::AuthState;

/// The page's own address, as the return path of the "sign in first" link.
const PATH: &str = "/auth/local/password";

/// The form for a local session, else the sign-in link.
pub(crate) async fn page(State(st): State<Arc<AuthState>>, headers: HeaderMap) -> Response {
    if st.local.is_none() {
        return html(StatusCode::NOT_FOUND, shell("Not found", "", ""));
    }
    if let Some(e) = local_entry(&st, &headers) {
        return pages::render(Page::Password, &e.csrf_text());
    }
    let link = escape_html(&local_login_url(PATH));
    let inner = format!(
        "<p>Sign in first, then change your password.</p>\n<p><a href=\"{link}\">Sign in</a></p>"
    );
    html(StatusCode::UNAUTHORIZED, shell("Sign in first", "", &inner))
}
