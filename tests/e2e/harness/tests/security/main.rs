//! The threat-model suite (task M18d, design/12 §7): attacks a freshly installed Fort the way
//! the threat model says an attacker would, and checks that each fails. Run only by
//! `cargo xtask e2e --suite security` on a disposable machine; the checks in `coverage` need no
//! machine and run everywhere.

#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    reason = "test support: a failed step fails the test"
)]

#[path = "../../../common/mod.rs"]
mod common;
#[path = "../../../common/driver/driver.rs"]
mod shared;

mod approvals;
mod bypass;
mod coverage;
mod driver;
mod drivers;
mod evidence;
mod file_audit;
mod gate_direct;
mod identity;
mod model_ca;
mod operator;
mod platform;
mod probe;
mod relay_direct;
mod scan;
mod scrub;
mod scrub_paths;
mod steplog;
mod supply;
mod table;
mod world;
mod z_destructive;
mod z_disk;
mod zz_clock;
