//! `IdentityService` through `router()` (M07e3): the real authz layer and handlers over
//! M07e2's service, `FakeStore` and a set engine. `tokens` and `roles` cover the RPCs and their
//! guards, `bootstrap` the admin-socket sequences, `watches` cancellation and rescopes.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod bootstrap;
mod engine;
mod hold;
mod local_admin;
mod local_admin_audit;
mod local_admin_authority;
mod local_admin_person;
mod local_admin_rebuild;
mod projects;
mod roles;
mod support;
mod tokens;
mod watches;
