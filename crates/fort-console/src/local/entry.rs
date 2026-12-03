//! `GET /auth/login` when local sign-in is on (design/17 §2.2, design/18 §6, M25d): the one entry
//! the SPA sends a signed-out browser to.
//!
//! - local only: a 303 to `/auth/local/login`, with the return path carried along;
//! - local and OIDC, no `method`: a page that offers both;
//! - `method=oidc`: the existing OIDC login, unchanged (same route, same checks, same cookies).
//!
//! The return path passes the same same-origin check as the OIDC login's and is re-encoded as
//! one query value; a foreign, control-character or over-long value is dropped. Every field
//! written into a page goes through `escape_html`, every answer is `no-store`, and no page names
//! an account or a count.

use std::collections::HashMap;
use std::fmt::Write as _;
use std::sync::Arc;

use axum::extract::{Extension, Query, State};
use axum::response::Response;
use tonic::codegen::http::{HeaderMap, StatusCode};
use tonic::transport::server::TcpConnectInfo;

use super::confirm_page::{escape_html, html, shell};
use crate::auth_routes::{AuthState, no_store, redirect};
use crate::login::{login as oidc_login, return_path};

/// `value` percent-encoded for one query parameter: everything but the unreserved characters.
pub(crate) fn encode(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for b in value.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => {
                out.push(char::from(b));
            }
            other => {
                let _ = write!(out, "%{other:02X}");
            }
        }
    }
    out
}

/// `/auth/local/login`, with `back` as its `return` unless it is the root.
pub(crate) fn local_login_url(back: &str) -> String {
    if back == "/" {
        "/auth/local/login".to_owned()
    } else {
        format!("/auth/local/login?return={}", encode(back))
    }
}

/// The entry.
pub(crate) async fn login(
    State(st): State<Arc<AuthState>>,
    conn: Extension<TcpConnectInfo>,
    headers: HeaderMap,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    let oidc = st.idp.is_some();
    if st.local.is_none() || q.get("method").is_some_and(|m| m == "oidc") {
        return oidc_login(State(st), conn, headers, Query(q)).await;
    }
    let back = return_path(q.get("return"));
    let local = local_login_url(&back);
    if !oidc {
        return no_store(redirect(StatusCode::SEE_OTHER, &local, &[]));
    }
    let sso = if back == "/" {
        "/auth/login?method=oidc".to_owned()
    } else {
        format!("/auth/login?method=oidc&return={}", encode(&back))
    };
    let inner = format!(
        "<p><a href=\"{}\">Sign in with a username and password</a></p>\n\
         <p><a href=\"{}\">Sign in with your organisation's single sign-on</a></p>",
        escape_html(&local),
        escape_html(&sso)
    );
    html(StatusCode::OK, shell("Sign in to Fort", "", &inner))
}
