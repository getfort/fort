//! The gateway settled after a restart, before the suite restarts it again (SPA-686).
//!
//! A starting gateway starts every sandbox again, one after another (L-A8). If the gateway is
//! restarted while it is still starting one, OpenShell v0.1.5 keeps that sandbox's
//! `driver_operation_pending` claim for good: only the task that owned the start clears it
//! ("owner loss ... do not clear it. While set, cleanup cannot complete and retry/deletion
//! remain blocked", `SandboxProvisioning` in openshell.proto). No published call brings that
//! sandbox back, so its agent never runs again. The suite tests Fort, not that defect: before
//! each restart it waits until the gateway itself shows its start-up done. Fort's own agent
//! state lags the gateway (after a restart with fortd down it can still read RUNNING from
//! before), and a claim is set only while one start runs, so neither alone proves it. The wait
//! fails the step at its deadline; it is never skipped.

use std::time::{Duration, Instant};

use serde_json::{Value, json};

use crate::ctx::Ctx;
use crate::grpc::Grpc;
use crate::util::{Res, stdout};

/// The whole wait, from its start, as one deadline: the same 2 minutes as
/// [`Ctx::wait_all_ready`]. Each probe has its own time-out (grpcurl's `-max-time`, the
/// `fort` CLI's), so one hung probe can run past it; the wait then fails.
const SETTLE: Duration = Duration::from_mins(2);

/// The gateway's snapshot must show it settled this many times in a row, [`SAMPLE_GAP`] apart:
/// a single sample can fall between two sandbox starts, when no claim is set.
const SAMPLES: u32 = 3;
const SAMPLE_GAP: Duration = Duration::from_secs(1);
/// How often an agent's state is read, as `util::wait_state` does.
const AGENT_GAP: Duration = Duration::from_millis(500);

/// At most this many `ListSandboxes` pages per sample: a gateway that keeps handing out tokens
/// fails the sample instead of looping.
const MAX_PAGES: usize = 50;

const GATEWAY: &str = "openshell-gateway";
/// What OpenShell v0.1.5 logs once its start-up sweep is over (`compute/mod.rs`), whenever it
/// started, failed or missed at least one sandbox.
const SWEEP_DONE: &str = "Sandbox start sweep complete";
const READY: &str = "SANDBOX_PHASE_READY";

/// What keeps `page` (a `ListSandboxes` answer) from being settled for the agents' sandboxes
/// `names`: one absent or not Ready, or any sandbox whose driver operation is still pending.
/// Empty when settled.
pub fn unsettled(page: &Value, names: &[String]) -> Vec<String> {
    let sandboxes = page["sandboxes"].as_array().map(Vec::as_slice);
    let sandboxes = sandboxes.unwrap_or_default();
    let name = |s: &Value| s["metadata"]["name"].as_str().unwrap_or("?").to_owned();
    let mut out = Vec::new();
    for want in names {
        match sandboxes.iter().find(|s| name(s) == *want) {
            None => out.push(format!("{want} absent")),
            Some(s) if s["status"]["phase"] != READY => {
                let phase = s["status"]["phase"].as_str().unwrap_or("no phase");
                out.push(format!("{want} {phase}"));
            }
            Some(_) => {}
        }
    }
    let pending = sandboxes
        .iter()
        .filter(|s| s["status"]["provisioning"]["driverOperationPending"] == true);
    out.extend(pending.map(|s| format!("{} pending", name(s))));
    out
}

/// The next page token, or `None` when the listing is done. A token seen before, or one past
/// [`MAX_PAGES`], fails the read.
pub fn next_token(page: &Value, seen: &mut Vec<String>) -> Res<Option<String>> {
    let token = page["nextPageToken"].as_str().unwrap_or_default();
    if token.is_empty() {
        return Ok(None);
    }
    if seen.iter().any(|t| t == token) || seen.len() >= MAX_PAGES {
        return Err(format!(
            "ListSandboxes paging did not end (token {token} after {} pages)",
            seen.len()
        ));
    }
    seen.push(token.to_owned());
    Ok(Some(token.to_owned()))
}

/// Every sandbox in the suite's workspace, every page, as one `{sandboxes: [...]}`.
fn list(ctx: &Ctx) -> Res<Value> {
    let grpc = Grpc::operator(&ctx.env.root);
    let (mut all, mut token, mut seen) = (Vec::new(), String::new(), Vec::new());
    loop {
        let body = json!({"workspaceScope": {"workspace": ctx.workspace}, "pageToken": token});
        let page = grpc.ok("ListSandboxes", &body)?;
        all.extend(page["sandboxes"].as_array().cloned().unwrap_or_default());
        match next_token(&page, &mut seen)? {
            Some(next) => token = next,
            None => return Ok(json!({ "sandboxes": all })),
        }
    }
}

/// Which gateway process a wait follows: the one `ctx::install` started, before any sandbox
/// existed (its sweep starts nothing, so it never logs [`SWEEP_DONE`]), or one the suite started
/// with its own restart, which must log it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Since {
    /// The gateway from the install: no sweep line is required.
    Install,
    /// A restart the suite made: the current invocation's sweep line is required.
    Restart,
}

/// Whether a sample may count, given `since` and whether the current gateway invocation has
/// logged its sweep line (`None`: not read, since a wait after the install does not need it).
pub fn sweep_ok(since: Since, logged: Option<bool>) -> bool {
    match since {
        Since::Install => true,
        Since::Restart => logged == Some(true),
    }
}

/// The running gateway process finished its start-up sweep: its own systemd invocation's
/// journal has [`SWEEP_DONE`] (an earlier process's line never counts).
fn sweep_done() -> Res<bool> {
    let id = stdout(
        "systemctl",
        &["show", GATEWAY, "-p", "InvocationID", "--value"],
    )?;
    let id = id.trim();
    if id.is_empty() {
        return Err("the gateway has no running invocation".to_owned());
    }
    let filter = format!("_SYSTEMD_INVOCATION_ID={id}");
    let lines = stdout("journalctl", &[&filter, "-o", "cat", "--no-pager"])?;
    Ok(lines.contains(SWEEP_DONE))
}

/// One look at the gateway: its sweep done when `since` needs it, then [`unsettled`] on a
/// fresh snapshot.
fn sample(ctx: &Ctx, since: Since) -> Res<()> {
    let logged = match since {
        Since::Install => None,
        Since::Restart => Some(sweep_done()?),
    };
    if !sweep_ok(since, logged) {
        return Err("the gateway's start-up sweep has not finished".to_owned());
    }
    let names = ctx
        .deployed
        .iter()
        .map(|a| ctx.sandbox(a))
        .collect::<Res<Vec<_>>>()?;
    let left = unsettled(&list(ctx)?, &names);
    if left.is_empty() {
        Ok(())
    } else {
        Err(left.join(", "))
    }
}

/// Probes until `probe` answers `Ok` `want` times in a row, `gap` apart. The deadline is
/// checked after every probe, before its answer counts: a probe that answers at or past the
/// deadline fails the wait, whatever it answered.
pub fn poll(
    deadline: Instant,
    what: &str,
    want: u32,
    gap: Duration,
    mut probe: impl FnMut() -> Res<()>,
) -> Res<()> {
    let (mut streak, mut last) = (0, String::from("no observation"));
    loop {
        let answer = probe();
        if Instant::now() >= deadline {
            let last = answer.err().unwrap_or(last);
            return Err(format!(
                "timed out waiting for {what} ({streak} of {want} in a row); last: {last}"
            ));
        }
        match answer {
            Ok(()) => streak += 1,
            Err(e) => (streak, last) = (0, e),
        }
        if streak >= want {
            return Ok(());
        }
        std::thread::sleep(gap.min(deadline.saturating_duration_since(Instant::now())));
    }
}

/// The gateway settled on [`SAMPLES`] samples in a row, then every deployed agent running in
/// Fort, all by one deadline taken now; after a restart the suite made (`since`), each sample
/// also needs the new process's sweep line. A restart is safe only after this. It fails at the
/// deadline, also when the last probe answers late (a probe already running finishes first).
pub fn wait_settled(ctx: &Ctx, since: Since) -> Res<()> {
    let deadline = Instant::now() + SETTLE;
    let what = format!("the gateway to settle within {SETTLE:?}");
    poll(deadline, &what, SAMPLES, SAMPLE_GAP, || sample(ctx, since))?;
    for name in &ctx.deployed {
        let what = format!("agent {name} running within {SETTLE:?}");
        poll(deadline, &what, 1, AGENT_GAP, || {
            let state = ctx.agent_state(name)?;
            if state.ends_with("RUNNING") {
                Ok(())
            } else {
                Err(format!("state {state}"))
            }
        })?;
    }
    Ok(())
}

/// Whether the cleanup restarts the gateway: only when it changed a config file and the gateway
/// has settled. An unsettled gateway is never restarted (that restart is the wedge), and an
/// unchanged one needs none.
pub fn cleanup_restarts(changed: bool, settled: bool) -> bool {
    changed && settled
}

/// The run's cleanup (`ctx::restore`): both `gateway.toml` edits undone first (the foreign CA,
/// the derived supervisor image), then at most one restart, only once the gateway has settled,
/// then a wait for it to settle again. The wait before it requires no sweep line: the gateway
/// may still be the one `ctx::install` started, whose sweep logs none, and every agent sandbox
/// `Ready` already rules out a sweep in progress (one it has not started is not `Ready`).
/// Unsettled, the files stay restored for the gateway's next start and this says why.
pub fn restore_gateway(ctx: &Ctx) -> Res<()> {
    let foreign = crate::certs::restore_gateway_toml_if_left()?;
    let supervisor =
        fort_e2e::supervisor::restore_supervisor_file_if_left().map_err(|e| e.to_string())?;
    let changed = foreign || supervisor;
    if !changed {
        return Ok(());
    }
    let settled = wait_settled(ctx, Since::Install);
    if !cleanup_restarts(changed, settled.is_ok()) {
        let why = settled.err().unwrap_or_default();
        return Err(format!(
            "gateway.toml restored, gateway not restarted while unsettled: {why}"
        ));
    }
    stdout("systemctl", &["restart", GATEWAY])?;
    // With agents deployed, the new process starts their sandboxes and logs its sweep line.
    let since = if ctx.deployed.is_empty() {
        Since::Install
    } else {
        Since::Restart
    };
    wait_settled(ctx, since)
}
