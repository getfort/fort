//! The `ops` suite (task M18c): the install and its operations on a fresh disposable machine.
//! Run only by `cargo xtask e2e --suite ops`, as root, under the egress guard: it refuses a used
//! host, mounts a 6 GiB loop filesystem at `/var/lib/fort`, installs Fort several times, and
//! ends on a serving shipped fortd. Every step before `ops_009_backup_retention` runs the
//! shipped binary, and `ops/steps.jsonl` names the binary each step ran (decision 2); the first,
//! `ops_006_hash_mismatch`, starts with no Fort installed and is recorded `none` (SPA-714).

#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    reason = "test support: a failed step fails the test"
)]

#[path = "../../../common/mod.rs"]
mod common;
#[path = "../control/support/ctx.rs"]
#[allow(dead_code, reason = "shared by both suites; each uses part of it")]
mod ctx;
#[path = "../../../common/driver/driver.rs"]
mod driver;
#[path = "../enforcement/grpc.rs"]
#[allow(dead_code, reason = "M18b's shared helper; this suite uses part of it")]
mod grpc;
#[path = "../enforcement/ledger.rs"]
#[allow(dead_code, reason = "M18b's shared helper; this suite uses part of it")]
mod ledger;
#[path = "../control/steps/replay.rs"]
#[allow(
    dead_code,
    reason = "the control suite's OTLP helper; this suite uses its ingest probe"
)]
mod replay;
mod setup;
mod steps;
#[path = "../control/support/mod.rs"]
#[allow(
    dead_code,
    reason = "shared with the control suite; this suite uses part of it"
)]
mod support;
mod synth;
#[path = "../enforcement/util.rs"]
#[allow(dead_code, reason = "M18b's shared helper; this suite uses part of it")]
mod util;

#[cfg(test)]
#[path = "ops_checks_tests.rs"]
mod ops_checks_tests;
#[cfg(test)]
#[path = "ops_tests.rs"]
mod ops_tests;

use steps::{backup, disk, files, health, install, migrate};
use support::Step;

macro_rules! step {
    ($f:path) => {
        (stringify!($f), $f as Step)
    };
}

/// The run order (the plan's "Run order", `ops`).
const ORDER: &[(&str, Step)] = &[
    step!(install::ops_006_hash_mismatch),
    step!(install::ops_005_prereq_block),
    step!(install::ops_003_ready_order),
    step!(install::ops_001_up_twice),
    step!(install::ops_013_bootstrap_once),
    step!(files::ops_008_one_operator_cert),
    step!(files::ops_007_drift),
    step!(health::ops_011_doctor),
    step!(health::ops_012_watchdog),
    step!(disk::ops_017_disk_low),
    step!(backup::ops_015_backup_restore),
    step!(migrate::ops_004_migrate_from_n_minus_1),
    // The only two on synthetic releases (decision 2), then the shipped fortd recovered.
    step!(migrate::ops_009_backup_retention),
    step!(migrate::ops_004_newer_schema_refuses),
];

/// The hold removed, the derived-supervisor switch undone, and a serving shipped fortd for
/// M18a's finish when the pre-chain copies exist and fortd isn't serving. The loop filesystem
/// stays mounted.
fn restore(ctx: &mut ctx::Ctx) -> util::Res<()> {
    support::hold::release()?;
    // The switch is undone first (a failed restore is a failure), and stays off: the recovery's
    // `fort up` below must not switch it on again.
    fort_e2e::supervisor::restore_supervisor_if_left()
        .map_err(|e| format!("restoring gateway.toml after the supervisor switch: {e}"))?;
    ctx.switched = None;
    let prechain = std::path::Path::new("/var/lib/fort/e2e-prechain/state.db").exists();
    if prechain && !(support::active("fortd") && support::doctor(ctx).is_ok_and(|(ok, _)| ok)) {
        migrate::recover_serving(ctx)?;
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "runs only through cargo xtask e2e on a disposable machine"]
async fn e2e_ops() {
    let plan = support::plan(ORDER);
    let (mut ctx, _ca) = match setup::begin(&plan).await {
        Ok(c) => c,
        Err(e) => panic!("setup: {e}"),
    };
    let outcome = support::run_all(&mut ctx, ORDER)
        .and_then(|blocked| support::switch::check_config_drift(&ctx).map(|()| blocked));
    let restored = restore(&mut ctx);
    let blocked = match outcome {
        Ok(b) => b,
        Err(e) => panic!("{e}"),
    };
    if let Err(e) = restored {
        panic!("restore: {e}");
    }
    // The suite says a blocked step is its only failure (M20a's release gate).
    if blocked {
        fort_e2e::record_blocked_only("ops");
    }
    assert!(
        !blocked,
        "blocked: a step recorded a blocked result; see ops/steps.jsonl"
    );
}
