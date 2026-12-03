//! The supervisor-middleware shell driven over TLS by `fort-testkit`'s `MockSupervisor`
//! (design/02 §13.3). One test target; each module is one area.

#![allow(clippy::unwrap_used, clippy::panic, clippy::indexing_slicing)]

mod describe;
mod evaluate;
mod jwks;
mod jwt;
mod server;
mod support;
mod validate;
