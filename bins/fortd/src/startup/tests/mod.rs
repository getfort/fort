//! In-process start-up and shutdown tests (M08i2 §4, coordinator decision `M08i2-dev no`).

// Test helpers panic on failure; the no-panic rule covers production paths (engineering-standards §5).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod api;
mod apply_step_up;
mod approved;
mod authz_health;
mod binding;
mod bundle;
mod calls;
mod console_defaults;
mod console_http;
mod console_metrics;
mod disk_metric;
mod engine_hold;
mod failures;
mod heads;
mod jwks;
mod keys;
mod ledger_health;
mod ledger_read;
mod ledger_record;
mod lifecycle;
mod oidc;
mod overrun;
mod probe;
mod project_authz;
mod provider_lint;
mod ready;
mod ready_settle;
mod repair;
mod restart;
pub(crate) mod seed;
mod seed_approval;
mod shutdown;
mod shutdown_streams;
mod startup;
mod stores;
mod support;
mod tools;
mod wrap;
