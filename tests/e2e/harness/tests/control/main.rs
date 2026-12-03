//! The `control` suite (task M18c): the control plane and its evidence on the real OpenShell
//! v0.1.5 gateway, with the merged SRE example and the shared driver agent. Run only by
//! `cargo xtask e2e --suite control`, as root on a fresh disposable machine, under the egress
//! guard: named steps in a fixed order on one install, the ones that break state on purpose last.
//! Each step is recorded in `<run>/control/steps.jsonl` in the format M20a's
//! `release e2e-result` reads, after `plan.json`.

#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    reason = "test support: a failed step fails the test"
)]

#[path = "../../../common/mod.rs"]
mod common;
#[path = "support/ctx.rs"]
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
#[path = "../enforcement/obs.rs"]
#[allow(dead_code, reason = "M18b's shared helper; this suite uses part of it")]
mod obs;
mod setup;
mod steps;
#[allow(
    dead_code,
    reason = "shared with the ops suite; this suite uses part of it"
)]
mod support;
#[path = "../enforcement/util.rs"]
#[allow(dead_code, reason = "M18b's shared helper; this suite uses part of it")]
mod util;

#[cfg(test)]
#[path = "support_tests.rs"]
mod support_tests;
#[cfg(test)]
#[path = "table_literal_tests.rs"]
mod table_literal_tests;

use support::Step;

macro_rules! step {
    ($f:path) => {
        (stringify!($f), $f as Step)
    };
}

/// The run order (the plan's "Run order").
const ORDER: &[(&str, Step)] = &[
    step!(steps::apply::e2e_apply_sre_example),
    step!(steps::evidence::led_e2e_otlp_from_supervisor),
    step!(steps::evidence::led_003_e2e_export_verify),
    step!(steps::reconcile::e2e_restart_daemon_mid_create),
    step!(steps::stop::e2e_stop_switch_survives_restart),
    step!(steps::telemetry::ops_002_telemetry_off),
    step!(steps::reconcile::e2e_out_of_band_policy_corrected),
    step!(steps::adopt::e2e_wipe_state_and_adopt),
    // The rollback step leaves `ledger.db` behind `state.db` on purpose (fortd keeps serving);
    // accepting the heads then puts D15 right, and so is last.
    step!(steps::evidence::led_e2e_rollback),
    step!(steps::evidence::led_e2e_accept_heads),
    // After the evidence steps: an active global policy stops every agent (it is cleared again).
    step!(steps::global::e2e_global_policy_absence_vs_active),
];

/// Puts back what a failed step may have left: fortd's hold, and `gateway.toml` (checked
/// against `install.json`).
fn restore(ctx: &ctx::Ctx) -> util::Res<()> {
    support::hold::release()?;
    // The derived-supervisor switch is undone first: a failed restore is a failure.
    fort_e2e::supervisor::restore_supervisor_if_left()
        .map_err(|e| format!("restoring gateway.toml after the supervisor switch: {e}"))?;
    let path = "/etc/openshell/gateway.toml";
    let now = support::sha256_file(std::path::Path::new(path));
    util::ensure(
        now == support::recorded_sha(path)?,
        "gateway.toml differs from install.json",
    )?;
    support::wait_active("openshell-gateway", std::time::Duration::from_mins(1))?;
    // The rollback step leaves fortd serving on purpose; anything else must be serving too.
    support::wait_active("fortd", std::time::Duration::from_mins(1))?;
    let _ = ctx;
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "runs only through cargo xtask e2e on a disposable machine"]
async fn e2e_control() {
    let plan = support::plan(ORDER);
    let (mut ctx, _ca) = match setup::begin(&plan).await {
        Ok(c) => c,
        Err(e) => panic!("setup: {e}"),
    };
    let outcome = setup::install(&mut ctx)
        .map_err(|e| format!("setup: {e}"))
        .and_then(|()| support::run_all(&mut ctx, ORDER))
        .and_then(|blocked| support::switch::check_config_drift(&ctx).map(|()| blocked));
    let restored = restore(&ctx);
    let blocked = match outcome {
        Ok(b) => b,
        Err(e) => panic!("{e}"),
    };
    if let Err(e) = restored {
        panic!("restore: {e}");
    }
    // A blocked step is never green (`M18c-6 2a`), and the suite says that is its only failure
    // (M20a's release gate).
    if blocked {
        fort_e2e::record_blocked_only("control");
    }
    assert!(
        !blocked,
        "blocked: a step recorded `blocked: [live]`; see control/steps.jsonl"
    );
}
