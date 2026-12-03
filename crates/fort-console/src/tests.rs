//! End-to-end tests of the console in process: the fake IdP, the real `OidcAuthenticator` over
//! the fake store, and fort-api's real router (or a stub API for the stream tests), all behind
//! `console_service`.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::too_many_lines,
    clippy::format_collect,
    clippy::format_push_string,
    reason = "tests: a failed setup or assertion should panic"
)]

mod api_path;
pub(crate) mod approval_world;
mod caps;
mod conn_limits;
pub(crate) mod flow;
mod generation;
mod generation_guard;
pub(crate) mod harness;
mod lifetime;
mod local;
mod local_admin_forwarder;
mod local_apply_confirm;
mod local_confirm;
mod local_confirm_real;
mod local_entry;
mod local_posts;
mod local_style;
pub(crate) mod local_world;
mod scrub;
mod served;
mod signin;
mod stop;
mod streams;
pub(crate) mod web;
