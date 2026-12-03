//! A stop survives a fortd crash (STP-002): a stopped agent's sandbox started behind Fort's back
//! after the crash is stopped again by the reconciler (RTM-009), and never gets an allowed call.

use std::time::Duration;

use serde_json::{Value, json};

use crate::ctx::Ctx;
use crate::grpc::Grpc;
use crate::ledger::{self, decisions, of_kind};
use crate::support::hold::fortd_kill;
use crate::support::sre::{Extra, Variant, redeploy};
use crate::support::{self, export_since, in_stream};
use crate::util::{Context as _, Res, ensure, now_ms, stdout, wait_until};

const AGENT: &str = "drv-stp";

fn state(ctx: &Ctx) -> Res<String> {
    ctx.agent_field(AGENT, "state")
}

const STOPPED: &str = "SANDBOX_PHASE_STOPPED";
/// The phases of a sandbox the gateway has started (or is starting).
const STARTED: &[&str] = &[
    "SANDBOX_PHASE_PROVISIONING",
    "SANDBOX_PHASE_STARTING",
    "SANDBOX_PHASE_READY",
    "SANDBOX_PHASE_RESTARTING",
];

/// The gateway's phase for the sandbox `name`; an error (the gateway still coming up) is retried.
fn sandbox_phase(ctx: &Ctx, name: &str) -> Res<String> {
    match Grpc::operator(&ctx.env.root).get_sandbox(&ctx.workspace, name)? {
        Ok(msgs) => msgs
            .first()
            .and_then(|m| m.pointer("/sandbox/status/phase"))
            .and_then(Value::as_str)
            .map(str::to_owned)
            .ctx("GetSandbox sandbox.status.phase"),
        Err(s) => Err(format!("GetSandbox {name}: {s}")),
    }
}

/// `e2e_stop_switch_survives_restart`.
pub fn e2e_stop_switch_survives_restart(ctx: &mut Ctx) -> Res<()> {
    // contract: STP-002
    let text = std::fs::read_to_string(
        ctx.env
            .root
            .join("tests/e2e/control/driver/stopped_probe.json"),
    )
    .ctx("script")?;
    let compact = serde_json::from_str::<Value>(&text)
        .ctx("script")?
        .to_string();
    ctx.extras.push(Extra {
        name: AGENT.to_owned(),
        script: Some(compact),
    });
    redeploy(ctx, Variant::Base, true)?;
    ctx.wait_ready(&[AGENT.to_owned()], Duration::from_mins(2))?;
    let (sandbox, name) = (ctx.agent_field(AGENT, "sandbox_id")?, ctx.sandbox(AGENT)?);
    let id = support::agent_id(ctx, AGENT)?;
    // Positive control: the start-up script's calls are allowed before the stop.
    ledger::wait_for(
        ctx,
        "drv-stp's allowed start-up calls",
        Duration::from_mins(1),
        |all| {
            decisions(all, true)
                .iter()
                .any(|i| i.sandbox == sandbox && i.verdict == "allow")
        },
    )?;
    // When the command was sent; the stop's own boundary is its recorded `stop_applied`.
    let sent_at = now_ms();
    ctx.fort_ok(&[
        "agent",
        "stop",
        &format!("{}/{AGENT}", ctx.project),
        "--reason",
        "e2e STP-002",
        "--wait",
    ])?;
    ctx.stopped.insert(AGENT.to_owned());
    wait_until(Duration::from_secs(30), "drv-stp stopped", || {
        let s = state(ctx)?;
        if s.ends_with("STOPPED") {
            Ok(Some(()))
        } else {
            Err(format!("state {s}"))
        }
    })?;
    violation_refused(ctx, &sandbox, &name, &id, sent_at)
}

/// fortd crashed and the gateway restarted under it: the restarted fortd still holds the stop,
/// stops the sandbox again if the gateway's sweep started it (RTM-009, `stop_violation_corrected`,
/// required whenever the gateway reported the sandbox started), and the stopped agent never gets
/// an allowed call. The correction comes while the sandbox is still
/// `starting` (the real runs show it about 70 ms after the start), before the workload can boot
/// and make a call, so a denied `arc_stop_agent` call is not reachable and is not required; the
/// no-allow check below would fail on any call the gate let through.
fn violation_refused(ctx: &mut Ctx, sandbox: &str, name: &str, id: &str, sent_at: u64) -> Res<()> {
    let killed = now_ms();
    fortd_kill()?;
    wait_until(
        Duration::from_mins(1),
        "fortd's restart in the ledger",
        || Ok((!of_kind(&export_since(ctx, killed)?, "daemon_start").is_empty()).then_some(())),
    )?;
    // Since OpenShell v0.1.9 `StartSandbox` is interceptable (design/07 §3.4 row 26, M26a): an
    // operator start that fortd did not intend is refused, even with fortd's own certificate.
    let body = json!({"workspaceScope": {"workspace": ctx.workspace}, "name": name});
    match Grpc::operator(&ctx.env.root).call("StartSandbox", &body)? {
        Err(s) if s.code == "PermissionDenied" => {}
        other => {
            return Err(format!(
                "an unintended StartSandbox was not refused: {other:?}"
            ));
        }
    }
    // The one start Fort did not ask for that is left is the gateway's own start-up sweep, which
    // starts its sandboxes again after a restart (L-A8). Docker-level starts are not seen by the
    // gateway at all (the M26a arm run). Either the sweep starts the stopped sandbox and the
    // restarted fortd stops it again (RTM-009), or it stays stopped; which one is noted. Fort's
    // own state stays STOPPED either way, so the sandbox's phase is read from the gateway: once
    // it was seen started, only a recorded `stop_violation_corrected` settles the step.
    stdout("systemctl", &["restart", "openshell-gateway"])?;
    support::wait_active("openshell-gateway", Duration::from_mins(1))?;
    let restarted = now_ms();
    let (mut corrected, mut started) = (false, false);
    let mut phase = String::new();
    let settle = wait_until(Duration::from_mins(3), "the restart settled", || {
        phase = sandbox_phase(ctx, name)?;
        started |= STARTED.contains(&phase.as_str());
        let all = export_since(ctx, killed)?;
        corrected = !in_stream(&all, id, "stop_violation_corrected").is_empty();
        let held = state(ctx)?.ends_with("STOPPED") && phase == STOPPED;
        // At least a minute after the restart for the sweep to start the sandbox.
        let waited = now_ms() >= restarted + 60_000;
        let settled = held && (corrected || (waited && !started));
        Ok(settled.then_some(()))
    });
    settle.map_err(|e| {
        format!("{e}; sandbox phase {phase}, seen started {started}, corrected {corrected}")
    })?;
    // The other agents come back from the gateway restart for the steps after this one.
    ctx.wait_all_ready_for(Duration::from_mins(6))?;
    ctx.notes.insert(
        "stop_after_gateway_restart".to_owned(),
        if corrected {
            "started by the sweep, corrected"
        } else {
            "stayed stopped"
        }
        .to_owned(),
    );
    let since_sent = export_since(ctx, sent_at)?;
    let stop_ms = ledger::stop_applied_at(&since_sent, id, sent_at)
        .ok_or("no stop_applied recorded for drv-stp after the stop command")?;
    // A call the gate decided before the stop took effect is a legitimate allow.
    let late = allowed_from(&since_sent, sandbox, stop_ms);
    ensure(
        late == 0,
        format!("{late} call(s) from the stopped agent were allowed after the stop took effect"),
    )?;
    let s = state(ctx)?;
    ensure(
        s.ends_with("STOPPED"),
        format!("drv-stp is {s}, not stopped"),
    )
}

/// How many allowed `tool_call_decided` entries for `sandbox` began at or after `stop_ms` (the
/// entry time less its `latency_us`). An entry with no time counts too, so nothing unexplained
/// passes.
pub fn allowed_from(entries: &[ledger::Entry], sandbox: &str, stop_ms: u64) -> usize {
    of_kind(entries, "tool_call_decided")
        .into_iter()
        .filter(|e| e.payload["sandbox_id"] == sandbox)
        .filter(|e| {
            e.payload["items"].as_array().is_some_and(|items| {
                items.iter().any(|i| {
                    i["verdict"]
                        .as_str()
                        .is_some_and(|v| v.eq_ignore_ascii_case("allow"))
                })
            })
        })
        .filter(|e| {
            let latency_ms = e.payload["latency_us"].as_u64().unwrap_or(0) / 1000;
            e.ts_ms
                .is_none_or(|t| t.saturating_sub(latency_ms) >= stop_ms)
        })
        .count()
}
