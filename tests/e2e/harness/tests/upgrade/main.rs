//! The `upgrade` suite (task M26a): a published v0.0.0 install (OpenShell v0.1.5) with running
//! agents, upgraded in place by this build's `fort up` (OpenShell v0.1.9), keeping its databases,
//! ledger and agent records. Run only by `cargo xtask e2e --suite upgrade`, as root on a fresh
//! disposable machine, under the egress guard, and only once v0.0.0 is published: staging reads
//! `tests/e2e/upgrade/from.toml` and refuses an unpublished pin (`xtask/src/e2e/previous.rs`).
//!
//! The steps follow the card's Acceptance in order: what the old install holds is recorded, the
//! new `fort up` runs over it, and then every agent is back under a new generation on v0.1.9's
//! supervisor, the gateway's `openshell.db` is migrated, stop and start work, a governed call is
//! decided, the provider registered before the upgrade resolves its credential, and each ledger
//! chain continues and verifies across the upgrade. It reuses the `control` suite's context and
//! helpers through `#[path]`, as `ops` does.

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
#[allow(dead_code, reason = "shared by the suites; each uses part of it")]
mod ctx;
#[path = "../../../common/driver/driver.rs"]
mod driver;
#[path = "../enforcement/grpc.rs"]
#[allow(dead_code, reason = "M18b's shared helper; this suite uses part of it")]
mod grpc;
#[path = "../enforcement/ledger.rs"]
#[allow(dead_code, reason = "M18b's shared helper; this suite uses part of it")]
mod ledger;
mod setup;
mod steps;
#[path = "../control/support/mod.rs"]
#[allow(
    dead_code,
    reason = "shared with the control suite; this suite uses part of it"
)]
mod support;
#[path = "../enforcement/util.rs"]
#[allow(dead_code, reason = "M18b's shared helper; this suite uses part of it")]
mod util;

#[cfg(test)]
#[path = "upgrade_tests.rs"]
mod upgrade_tests;

use support::Step;

macro_rules! step {
    ($f:path) => {
        (stringify!($f), $f as Step)
    };
}

/// The run order: the record of the old install, the upgrade, then the card's checks.
const ORDER: &[(&str, Step)] = &[
    step!(steps::upgrade_record_before),
    step!(steps::upgrade_fort_up_in_place),
    step!(steps::rtm_008_e2e_every_agent_new_generation),
    step!(steps::upgrade_supervisor_digest_is_v019),
    step!(steps::upgrade_gateway_db_migrated),
    step!(steps::upgrade_stop_and_start),
    step!(steps::upgrade_governed_call_decided),
    // After the digest check: the derived supervisor is switched on for the one model call.
    step!(steps::upgrade_provider_credential_resolves),
    step!(steps::upgrade_ledger_chains_continue),
];

/// fortd's hold released and the derived-supervisor switch undone, for M18a's finish.
fn restore() -> util::Res<()> {
    support::hold::release()?;
    fort_e2e::supervisor::restore_supervisor_if_left()
        .map_err(|e| format!("restoring gateway.toml after the supervisor switch: {e}"))
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "runs only through cargo xtask e2e on a disposable machine"]
async fn e2e_upgrade() {
    let plan = support::plan(ORDER);
    let (mut ctx, previous, _ca) = match setup::begin(&plan).await {
        Ok(c) => c,
        Err(e) => panic!("setup: {e}"),
    };
    let outcome = setup::install_previous(&mut ctx, &previous)
        .map_err(|e| format!("setup: {e}"))
        .and_then(|()| support::run_all(&mut ctx, ORDER));
    let restored = restore();
    let blocked = match outcome {
        Ok(b) => b,
        Err(e) => panic!("{e}"),
    };
    if let Err(e) = restored {
        panic!("restore: {e}");
    }
    if blocked {
        fort_e2e::record_blocked_only("upgrade");
    }
    assert!(
        !blocked,
        "blocked: a step recorded a blocked result; see upgrade/steps.jsonl"
    );
}
