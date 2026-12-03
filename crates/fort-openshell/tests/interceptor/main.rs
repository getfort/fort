//! The gateway-interceptor shell driven over Unix sockets by `fort-testkit`'s `MockGateway`
//! (design/07 §7). One test target; each module is one area.

#![allow(
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::too_many_lines,
    clippy::many_single_char_names
)]

mod audit;
mod auth;
mod evaluate;
mod manifest;
mod peer;
mod support;
mod vectors;
