//! Local-password sign-in on the console (design/18 §§2–3, §6; AUTH-014…018). Present only with
//! `auth.local.enabled`:
//!
//! - `GET`/`POST /auth/local/login`: a ten-minute pre-sign-in cookie and CSRF token, then the
//!   username and password;
//! - `GET`/`POST /auth/local/setup`: setup-only authority (`__Host-fort_setup`) after a
//!   temporary password, then the permanent password;
//! - `POST /auth/local/password`: a normal session, its CSRF and the current password.
//!
//! Every POST checks the exact `Origin` and the synchroniser CSRF token (an `x-fort-csrf`
//! header the page's script sends) before reading a bounded body, and answers `no-store`.
//! Normal sessions are the console's own (CON-002); the setup cookie never reaches the API.

mod apply_confirm;
pub(crate) mod apply_confirm_page;
mod confirm;
pub(crate) mod confirm_page;
mod contexts;
pub(crate) mod entry;
mod forms;
pub(crate) mod frame;
mod handlers;
pub(crate) mod pages;
mod password;

use std::sync::Arc;

use axum::Router;
use axum::routing::get;
use fort_authn::local::LocalAuth;
use fort_core::clock::Clock;

use crate::auth_routes::AuthState;
pub(crate) use contexts::Contexts;

/// The pre-sign-in cookie: one use, ten minutes.
pub(crate) const LOGIN_CONTEXT_COOKIE: &str = "__Host-fort_local_login";
/// The setup-only cookie (design/18 §2); never a normal session.
pub(crate) const SETUP_COOKIE: &str = "__Host-fort_setup";

/// What the local routes share.
pub(crate) struct LocalState {
    pub(crate) auth: Arc<LocalAuth>,
    /// Pre-sign-in contexts, keyed by their cookie's SHA-256.
    pub(crate) logins: Contexts,
    /// Setup pages' CSRF, keyed by the setup cookie's SHA-256.
    pub(crate) setups: Contexts,
}

impl LocalState {
    /// The state over `auth`, each context map bounded by `cap`.
    pub(crate) fn new(auth: Arc<LocalAuth>, cap: usize, clock: Arc<dyn Clock>) -> Self {
        Self {
            auth,
            logins: Contexts::new(cap, clock.clone()),
            setups: Contexts::new(cap, clock),
        }
    }
}

/// Adds the local confirmation routes (design/18 §4); present only with a confirmation backend.
pub(crate) fn confirm_routes(r: Router<Arc<AuthState>>) -> Router<Arc<AuthState>> {
    r.route(
        "/auth/local/confirm/{id}",
        get(confirm::page).post(confirm::submit),
    )
}

/// Adds the apply confirmation routes (design/18 §4, M08h5); present only with its backend.
pub(crate) fn apply_confirm_routes(r: Router<Arc<AuthState>>) -> Router<Arc<AuthState>> {
    r.route(
        "/auth/local/apply/{id}",
        get(apply_confirm::page).post(apply_confirm::submit),
    )
}

/// Adds the local routes to the `/auth` router.
pub(crate) fn routes(r: Router<Arc<AuthState>>) -> Router<Arc<AuthState>> {
    r.route(
        "/auth/local/login",
        get(handlers::login_page).post(handlers::login),
    )
    .route(
        "/auth/local/setup",
        get(handlers::setup_page).post(handlers::setup),
    )
    .route(
        "/auth/local/password",
        get(password::page).post(handlers::change_password),
    )
}
