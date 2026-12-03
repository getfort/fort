//! The enforcement suite (task M18b): every enforcement contract that needs the real OpenShell
//! v0.1.5 gateway (gate, interceptor, relay, providers, tool host, firewall, Claude Code). Run
//! only by `cargo xtask e2e --suite enforcement`, as root on a disposable machine, under the
//! egress guard, on one install: named steps in a fixed order, the destructive ones last. A
//! failed step stops the run; `ctx::restore` runs anyway. `plan.json` names every step first;
//! each step records itself in `<run>/enforcement/steps.jsonl` (`steplog`, M20a's format). The
//! parsers' unit tests run in plain `cargo nextest`.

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
mod driver;

mod certs;
mod ctx;
mod fixtures;
mod grpc;
mod hold;
mod ledger;
mod obs;
mod pcap;
mod profiles;
mod settle;
mod steplog;
mod steps;
mod util;

#[path = "fixtures_tests.rs"]
mod fixtures_tests;
#[cfg(test)]
#[path = "fortd_down_tests.rs"]
mod fortd_down_tests;
#[cfg(test)]
#[path = "grpc_tests.rs"]
mod grpc_tests;
#[cfg(test)]
#[path = "guard_tests.rs"]
mod guard_tests;
#[cfg(test)]
#[path = "hold_tests.rs"]
mod hold_tests;
#[cfg(test)]
#[path = "inspect_tests.rs"]
mod inspect_tests;
#[cfg(test)]
#[path = "ledger_tests.rs"]
mod ledger_tests;
#[cfg(test)]
#[path = "needs_auth_tests.rs"]
mod needs_auth_tests;
#[cfg(test)]
#[path = "obs_tests.rs"]
mod obs_tests;
#[cfg(test)]
#[path = "pcap_tests.rs"]
mod pcap_tests;
#[cfg(test)]
#[path = "profiles_tests.rs"]
mod profiles_tests;
#[cfg(test)]
#[path = "settle_tests.rs"]
mod settle_tests;
#[cfg(test)]
#[path = "steplog_tests.rs"]
mod steplog_tests;
#[cfg(test)]
#[path = "stop_aim_tests.rs"]
mod stop_aim_tests;
#[cfg(test)]
#[path = "stop_timing_tests.rs"]
mod stop_timing_tests;
#[cfg(test)]
#[path = "util_tests.rs"]
mod util_tests;

use std::time::Instant;

use ctx::Ctx;
use steps::{
    claude, firewall, gate, gateway, interceptor, mcp_vectors, providers, providers_auth, toolhost,
};
use util::Res;

type Step = fn(&mut Ctx) -> Res<()>;

macro_rules! step {
    ($f:path) => {
        (stringify!($f), $f as Step)
    };
}

/// Deploys `policy/`: the second provider, the tool secret, the apply, then `echo` healthy and
/// the four agents running. Vertex is not part of it (PRV-008 deploys `vtx` itself).
fn deploy(ctx: &mut Ctx) -> Res<()> {
    fixtures::register_ok(ctx, "gpt")?;
    let token = ctx.keys.tool_token.clone();
    fixtures::tool_secret(ctx, "e2e-tool-token", &token)?;
    fixtures::apply(ctx, fixtures::V1)?;
    fixtures::wait_healthy(ctx, &["echo"])?;
    ctx.wait_all_ready()
}

/// The run order (the plan's "Order of work" step 6).
pub const ORDER: &[(&str, Step)] = &[
    step!(gateway::e2e_icp_gateway_starts_with_exact_bindings),
    step!(gateway::e2e_prv_sentinel_lint),
    step!(deploy),
    step!(gateway::e2e_gateway_starts),
    step!(interceptor::e2e_icp_post_commit_ledger),
    step!(interceptor::e2e_icp_no_supervisor_sync),
    step!(providers::prv_007_catalog_equals_rendered),
    step!(providers::prv_002_declared_provider_reaches),
    step!(providers::prv_002_undeclared_host_denied),
    step!(providers::prv_002_unlisted_binary_denied),
    step!(providers::prv_credential_endpoint_mismatch),
    step!(providers_auth::prv_anthropic_default_refuses_bearer_key),
    step!(providers_auth::prv_anthropic_bearer_provider_reaches),
    // Evidence only (M26a): never fails on a difference.
    step!(mcp_vectors::mcp_v019_transport_vectors),
    step!(toolhost::tlh_e2e_container_inspect),
    step!(toolhost::tlh_e2e_env_scan),
    step!(toolhost::tlh_e2e_relay_listener),
    step!(toolhost::tlh_e2e_relay_without_and_replayed_attestation),
    step!(toolhost::tlh_e2e_digest_pinned),
    step!(providers::prv_008_sandbox_env_scan),
    step!(gate::e2e_gate_allow_deny_ask),
    step!(claude::e2e_prv_001_telemetry_paths_denied),
    step!(claude::e2e_enf_024_claude_code_stopped_agent),
    step!(interceptor::e2e_icp_advisor_inert),
    step!(interceptor::e2e_icp_copied_operator_cert_denied),
    step!(firewall::ops_016_firewall),
    // Destructive: fortd down (twice), then the gateway's client CA edited and restored.
    step!(interceptor::e2e_icp_fortd_down_writes_fail_closed),
    step!(gateway::gateway_refuses_start_without_fortd),
    step!(interceptor::e2e_icp_foreign_operator_denied),
];

fn run_all(ctx: &mut Ctx) -> Res<()> {
    for (name, f) in ORDER {
        let start = (
            Instant::now(),
            steplog::sha256_file(std::path::Path::new(steplog::LIVE_FORTD)),
        );
        let result = f(ctx);
        ctx.record(name, &start, result)?;
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "runs only through cargo xtask e2e on a disposable machine"]
async fn e2e_enforcement() {
    let mut ctx = match ctx::setup().await {
        Ok(c) => c,
        Err(e) => panic!("setup: {e}"),
    };
    // Every planned step, in run order, before the first (M20a reads it; setup and restore
    // are not steps).
    let planned = steplog::write_plan(&ctx.env.run.join("enforcement"), ORDER.iter().map(|s| s.0));
    let outcome = planned
        .and_then(|()| ctx::install(&mut ctx))
        .map_err(|e| format!("setup: {e}"))
        .and_then(|()| run_all(&mut ctx));
    let restored = ctx::restore(&ctx);
    if let Err(e) = outcome {
        panic!("{e}");
    }
    if let Err(e) = restored {
        panic!("restore: {e}");
    }
    // A blocked result is never green (Q8): the suite reports it and fails, and says that is
    // its only failure (M20a's release gate).
    if !ctx.blocked.is_empty() {
        fort_e2e::record_blocked_only("enforcement");
    }
    assert!(
        ctx.blocked.is_empty(),
        "blocked: {}",
        ctx.blocked.join(", ")
    );
}
