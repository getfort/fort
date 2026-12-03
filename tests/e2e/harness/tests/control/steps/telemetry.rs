//! No telemetry over a ten-minute lifecycle window (OPS-002, L-A4).

use fort_e2e::selftest;

use crate::common::data::TELEMETRY_HOSTS;
use crate::ctx::Ctx;
use crate::ledger;
use crate::support::sre::{Extra, Variant, redeploy};
use crate::util::{Context as _, Res, ensure, now_ms};

const WINDOW_S: u64 = 600;
const LIFECYCLE: [&str; 4] = [
    "runtime_sandbox_committed",
    "runtime_policy_committed",
    "runtime_provider_committed",
    "runtime_sandbox_delete_committed",
];

/// `ops_002_telemetry_off`.
pub fn ops_002_telemetry_off(ctx: &mut Ctx) -> Res<()> {
    // contract: OPS-002
    let pid = crate::support::show_u64("openshell-gateway", "MainPID")?;
    let environ = std::fs::read(format!("/proc/{pid}/environ")).ctx("gateway environ")?;
    let vars: Vec<&[u8]> = environ.split(|b| *b == 0).collect();
    ensure(
        vars.contains(&b"OPENSHELL_TELEMETRY_ENABLED=false".as_slice()),
        "the gateway's telemetry is not off",
    )?;
    // The lifecycle side: apply and remove a throwaway agent until the window is long enough.
    while now_ms() / 1000 < ctx.since_s + WINDOW_S {
        ctx.extras.push(Extra {
            name: "tele-tmp".to_owned(),
            script: None,
        });
        redeploy(ctx, Variant::Base, true)?;
        ctx.extras.retain(|e| e.name != "tele-tmp");
        redeploy(ctx, Variant::Base, true)?;
    }
    ensure(
        now_ms() / 1000 >= ctx.since_s + WINDOW_S,
        "the window is under 600 s",
    )?;
    let all = ledger::export(ctx)?;
    let commits: usize = LIFECYCLE
        .iter()
        .map(|k| ledger::of_kind(&all, k).len())
        .sum();
    ensure(
        commits >= 10,
        format!("only {commits} lifecycle commits in the window"),
    )?;
    // The stub's query log must be readable: an unreadable one would pass every name.
    let queries = std::fs::read_to_string(ctx.env.run.join("dns/queries.log"))
        .ctx("the DNS stub's query log")?;
    let seen = selftest::read(&ctx.env.run)?;
    for host in TELEMETRY_HOSTS {
        ensure(!queries.contains(host), format!("a query for {host}"))?;
        // A refused name is a query too, and the strict stub never resolves a telemetry host, so
        // a connection to one could not be matched to an address here: the names are the check.
        ensure(
            !seen.names.iter().any(|n| n.name.contains(host)),
            format!("a refused query for {host}"),
        )?;
    }
    Ok(())
}
