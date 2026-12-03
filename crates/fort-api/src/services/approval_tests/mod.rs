//! `ApprovalService` through `router()`: the authz layer, then the handlers over a real
//! `ApprovalBook` on `FakeStore`, with a scripted device flow (or the real one over the fake
//! IdP, `vectors.rs`). Every test runs on tokio's paused clock, which Fort's clock follows.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::unreachable
)]

pub(super) mod calls;
mod counted;
pub(super) mod fakes;
pub(super) mod local;
mod local_confirm;
mod poller;
mod read;
mod seed;
mod stepup;
pub(super) mod support;
mod vectors;
mod watch;
