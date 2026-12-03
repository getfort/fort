//! The gateway with Fort's extensions: it starts with both interceptor registrations and the
//! middleware, accepts Fort's sentinel profile, and refuses to start while fortd is down.

use std::time::Duration;

use serde_json::{Value, json};

use crate::ctx::{Ctx, FortdDown};
use crate::driver::{Outcome, Script};
use crate::grpc::Grpc;
use crate::ledger;
use crate::obs::{active, journal, journal_count, now_s};
use crate::settle::Since;
use crate::util::{Context as _, Res, ensure, stdout, wait_until};

const GATEWAY: &str = "openshell-gateway";

/// The interceptor bindings the gateway reports at start: 29 validate (OpenShell v0.1.9's
/// interceptable RPCs less `StopSandbox`, owner decision `1A` on #442, M26a) and 12
/// `post_commit` (L-F2). v0.1.5 had 25 validate, so 37.
const BINDINGS: &str = "bindings=41";

/// `e2e_icp_gateway_starts_with_exact_bindings`: [`BINDINGS`], both registrations at protocol
/// major 1 with no minor (baseline B-3).
pub fn e2e_icp_gateway_starts_with_exact_bindings(ctx: &mut Ctx) -> Res<()> {
    // contract: ICP-007
    let lines = journal(GATEWAY, ctx.since_s)?;
    ensure(
        lines
            .iter()
            .any(|l| l.contains("gateway interceptors initialized") && l.contains(BINDINGS)),
        format!(
            "no `gateway interceptors initialized {BINDINGS}` in the gateway's journal since {} ({} lines read)",
            ctx.since_s,
            lines.len()
        ),
    )?;
    let info = Grpc::operator(&ctx.env.root).gateway_info()?;
    let exts = info["extensions"].as_array().cloned().unwrap_or_default();
    for name in ["fort", "fort-audit"] {
        let reg = exts
            .iter()
            .find(|e| {
                e["kind"] == "EXTENSION_KIND_GATEWAY_INTERCEPTOR" && e["configuredName"] == name
            })
            .ctx(&format!("GetGatewayInfo registration {name}"))?;
        ensure(
            reg["protocolMajor"] == 1,
            format!("{name}: protocolMajor {}", reg["protocolMajor"]),
        )?;
        let minor = reg
            .get("protocolMinor")
            .and_then(Value::as_u64)
            .unwrap_or(0);
        ensure(minor == 0, format!("{name}: protocolMinor {minor}"))?;
    }
    Ok(())
}

/// The profile source the gateway names for the profiles Fort serves.
const FORT_PROFILE_SOURCE: &str = "interceptor/fort";

/// What the gateway's own lint of a served profile must say. v0.1.5 answers `valid: false` with
/// one `error` diagnostic on field `id` whose message is word for word "provider profile '<id>'
/// is managed by source 'interceptor/fort' and cannot be overwritten" (design/08 §9 item 11,
/// SPA-493), because Fort serves the profile itself. That, for a profile this lint sent, is the
/// only error that passes; any other error, an unattributed one, or `valid: false` with nothing
/// to explain it fails (as the production adapter does, `fort-openshell`'s `profile_lint`).
pub fn sentinel_lint_verdict(lint: &Value, sent: &[&str]) -> Res<()> {
    let diagnostics = lint["diagnostics"].as_array().cloned().unwrap_or_default();
    let mut explained = false;
    for d in &diagnostics {
        let severity = d["severity"].as_str().unwrap_or_default();
        if ["warning", "info"]
            .iter()
            .any(|b| severity.eq_ignore_ascii_case(b))
        {
            continue;
        }
        let id = d["profileId"].as_str().unwrap_or_default();
        let managed = format!(
            "provider profile '{id}' is managed by source '{FORT_PROFILE_SOURCE}' and cannot be overwritten"
        );
        let documented = sent.contains(&id)
            && d["field"] == "id"
            && severity.eq_ignore_ascii_case("error")
            && d["message"] == managed.as_str();
        ensure(documented, format!("the sentinel's lint has an error: {d}"))?;
        explained = true;
    }
    ensure(
        lint["valid"] == true || explained,
        format!("the sentinel does not lint, and nothing explains it: {lint}"),
    )
}

/// `e2e_prv_sentinel_lint` (owner decision on #168): the gateway's own lint accepts the
/// sentinel profile; the first provider registration, which fortd refuses until a `Ready`
/// lint, succeeds.
pub fn e2e_prv_sentinel_lint(ctx: &mut Ctx) -> Res<()> {
    // Positive first: fortd allows provider writes only after a Ready lint (M10c E6).
    crate::fixtures::register_ok(ctx, "claude")?;
    let grpc = Grpc::operator(&ctx.env.root);
    let profiles = grpc.list_profiles(&ctx.workspace)?;
    let sentinel = profiles
        .iter()
        .find(|p| p["id"] == "arc-fort-probe-sentinel")
        .ctx("the served sentinel profile")?;
    let body = json!({"workspaceScope": {"workspace": ctx.workspace},
                      "profiles": [{"profile": sentinel, "source": sentinel["source"]}]});
    let lint = grpc.ok("LintProviderProfiles", &body)?;
    sentinel_lint_verdict(&lint, &["arc-fort-probe-sentinel"])?;
    // The lint loop's first minute: no rejection line.
    let first_minute = ctx.since_s + 60;
    while now_s() < first_minute + 5 {
        std::thread::sleep(Duration::from_secs(1));
    }
    let rejected = journal_count("fortd", ctx.since_s, |l| {
        l.contains("the gateway rejected served provider profiles")
    })?;
    ensure(
        rejected == 0,
        format!("{rejected} lint rejection line(s) in fortd's journal"),
    )
}

/// `e2e_gateway_starts`: the gateway is up with Fort's middleware, and a governed `initialize`
/// from `drv` is evaluated (the shared handshake allowed, with an OCSF middleware record).
pub fn e2e_gateway_starts(ctx: &mut Ctx) -> Res<()> {
    // contract: ENF-020
    ensure(active(GATEWAY), "the gateway is not active")?;
    let failed = journal_count(GATEWAY, ctx.since_s, |l| {
        l.contains("middleware registration failed")
    })?;
    ensure(
        failed == 0,
        "a `middleware registration failed` line since the install",
    )?;
    let path = ctx
        .env
        .root
        .join("tests/e2e/common/driver/scripts/handshake.json");
    let script = Script::from_json(&std::fs::read_to_string(path).ctx("handshake script")?)?;
    let report = super::drive(ctx, "drv", &script, &[])?;
    for label in ["initialize", "initialized", "tools/list"] {
        let r = report.one(label)?;
        ensure(
            r.outcome == Outcome::Allowed,
            format!("handshake {label}: {r:?}"),
        )?;
    }
    let sandbox = super::sandbox_id(ctx, "drv")?;
    ledger::wait_ocsf(ctx, "an OCSF middleware record for drv", |o| {
        o.rule_type == "middleware" && o.sandbox == sandbox
    })
}

/// `gateway_refuses_start_without_fortd` (design/02 §13.3): with fortd held down the gateway
/// exits 1 naming the middleware (L-A6); once fortd is back the gateway and every agent return.
pub fn gateway_refuses_start_without_fortd(ctx: &mut Ctx) -> Res<()> {
    // contract: ENF-020
    // No restart while the gateway still starts a sandbox (SPA-686). This gateway is the one
    // the install started, before any sandbox existed: it logs no sweep line.
    crate::settle::wait_settled(ctx, Since::Install)?;
    let down = FortdDown::begin()?;
    let t0 = now_s();
    let _ = crate::util::run("systemctl", &["restart", GATEWAY]);
    let line = "middleware registration 'fort-mcp' could not connect";
    wait_until(Duration::from_mins(1), "the gateway's refusal", || {
        ensure(!active("fortd"), "fortd started")?;
        // Matched across lines: the gateway's error is wrapped (SPA-681).
        Ok(crate::obs::journal_mentions(GATEWAY, t0, line)?.then_some(()))
    })?;
    let status = stdout(
        "systemctl",
        &["show", GATEWAY, "-p", "ExecMainStatus", "--value"],
    )?;
    ensure(
        status.trim() == "1",
        format!("the gateway's exit status is {}", status.trim()),
    )?;
    ensure(!active("fortd"), "fortd started")?;
    down.end()?;
    wait_until(
        Duration::from_mins(1),
        "the gateway back (auto-restart)",
        || Ok(active(GATEWAY).then_some(())),
    )?;
    // The restart stopped every sandbox (L-A8): every agent is back, and the gateway settled.
    crate::settle::wait_settled(ctx, Since::Restart)
}
