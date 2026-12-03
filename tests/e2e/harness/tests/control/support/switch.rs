//! The derived supervisor image in the `control` and `ops` suites (M18c; the plan's "Gate 3"
//! section). The sandbox proxy trusts only its supervisor image's certificate store, so a suite
//! with the `model-ca` marker runs its sandboxes on the supervisor image `cargo xtask e2e` derived
//! (the pinned one plus the fake model server's CA) by pointing the INSTALLED `gateway.toml` at
//! it. That edit changes the file's bytes, so every check of `gateway.toml` against `install.json`
//! goes through [`expected_gateway_sha`], D07 is read through [`expect_d07`], and a `fort up` that
//! puts the file back is followed by [`after_up`].

use std::collections::BTreeSet;
use std::net::TcpStream;
use std::path::Path;
use std::time::Duration;

use serde_json::Value;

use super::{active, recorded_sha, sha256_file};
use crate::ctx::Ctx;
use crate::ledger;
use crate::util::{Context as _, Res, ensure, stdout, wait_until};

/// The installed gateway's config.
pub const GATEWAY_TOML: &str = "/etc/openshell/gateway.toml";

/// Where the gateway listens (`openshell-gateway`'s `bind`).
const GATEWAY_ADDR: &str = "127.0.0.1:17670";

/// The derived image's reference from the run's `images.json` (`supervisor_proof.image`), when
/// the run derived one.
fn derived_image(ctx: &Ctx) -> Res<Option<String>> {
    let text = std::fs::read_to_string(ctx.env.run.join("images.json")).ctx("images.json")?;
    let doc: Value = serde_json::from_str(&text).ctx("images.json")?;
    match doc.get("supervisor_derived").and_then(Value::as_bool) {
        Some(true) => Ok(doc
            .pointer("/supervisor_proof/image")
            .and_then(Value::as_str)
            .map(str::to_owned)),
        Some(false) => Ok(None),
        None => Err("images.json: supervisor_derived is missing or not a boolean".to_owned()),
    }
}

/// The gateway answers on its port (bounded wait: a restart has just returned).
fn wait_gateway() -> Res<()> {
    wait_until(Duration::from_mins(1), "the gateway listening", || {
        Ok(TcpStream::connect(GATEWAY_ADDR).is_ok().then_some(()))
    })
}

fn sha_of_toml() -> Res<String> {
    let sha = sha256_file(Path::new(GATEWAY_TOML));
    ensure(!sha.is_empty(), "gateway.toml cannot be hashed")?;
    Ok(sha)
}

/// Switches the installed gateway to the derived supervisor image and records the switched
/// file's sha256 as the one the suite expects. The run must have derived an image.
pub fn on(ctx: &mut Ctx) -> Res<()> {
    ensure(
        derived_image(ctx)?.is_some(),
        "the run has no derived supervisor image (is the suite's model-ca marker there?)",
    )?;
    fort_e2e::supervisor::use_derived_supervisor(&ctx.env.run).ctx("the derived supervisor")?;
    wait_gateway()?;
    ctx.switched = Some(sha_of_toml()?);
    Ok(())
}

/// Puts the original `gateway.toml` back for a step that needs an untouched install, and waits
/// for the gateway; [`on`] switches again afterwards.
pub fn off(ctx: &mut Ctx) -> Res<()> {
    fort_e2e::supervisor::restore_supervisor_if_left().ctx("restoring gateway.toml")?;
    wait_gateway()?;
    ctx.switched = None;
    Ok(())
}

/// Where `fort_e2e::supervisor` keeps the backup of `gateway.toml` it makes when the derived
/// supervisor is switched on.
const SUPERVISOR_BACKUP: &str = "/run/fort-e2e/gateway.toml.supervisor-orig";

/// Forgets that backup without touching `gateway.toml`: after a `fort up` that has just put the
/// original back, the backup holds nothing the file does not, and the next switch may save a new
/// one. (A path that drifted from the library's would leave the backup in place, and the next
/// switch refuses it: loud, never silent.)
fn forget_backup() -> std::io::Result<()> {
    match std::fs::remove_file(SUPERVISOR_BACKUP) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e),
        _ => Ok(()),
    }
}

/// After a `fort up`: it puts `gateway.toml` back (OPS-001 treats the switch as a hand edit), so
/// the switch is applied again, the gateway restarted, and the agents waited for (the restart
/// stops and starts every sandbox). Nothing when the switch is off, when the file is still the
/// switched one, or when fortd is not serving (a refused or failed `fort up`: the next one
/// applies it).
pub fn after_up(ctx: &mut Ctx) -> Res<()> {
    let Some(expected) = ctx.switched.clone() else {
        return Ok(());
    };
    if sha256_file(Path::new(GATEWAY_TOML)) == expected || !active("fortd") {
        return Ok(());
    }
    forget_backup().ctx("forgetting the old backup")?;
    on(ctx)?;
    if ctx.deployed.is_empty() {
        return Ok(());
    }
    ctx.wait_all_ready()?;
    let first = ctx
        .deployed
        .iter()
        .next()
        .cloned()
        .ctx("a deployed agent")?;
    assert_supervisor_image(ctx, &first)
}

/// What `gateway.toml` must hash to now: the switched file's sha256 while the switch is on,
/// `install.json`'s record otherwise.
pub fn expected_gateway_sha(ctx: &Ctx) -> Res<String> {
    match &ctx.switched {
        Some(sha) => Ok(sha.clone()),
        None => recorded_sha(GATEWAY_TOML),
    }
}

/// D07 as the suite expects it. With the switch off it is `ok`. With it on, the doctor compares
/// the switched file with `install.json`, so D07 must be not `ok`, name `gateway.toml`, name no
/// other file `install.json` records, and the file must hash to what the suite recorded.
pub fn expect_d07(ctx: &Ctx, level: &str, detail: &str) -> Res<()> {
    if ctx.switched.is_none() {
        return ensure(level == "ok", format!("D07: {level} {detail}"));
    }
    ensure(
        sha_of_toml()? == expected_gateway_sha(ctx)?,
        "gateway.toml is not the switched file the suite recorded",
    )?;
    ensure(
        level != "ok" && detail.contains("gateway.toml"),
        format!("D07 does not report the switched gateway.toml: {level} {detail}"),
    )?;
    let record = std::fs::read_to_string("/var/lib/fort/install.json").ctx("install.json")?;
    let record: Value = serde_json::from_str(&record).ctx("install.json")?;
    let others: Vec<&str> = record["rendered"]
        .as_object()
        .into_iter()
        .flat_map(|m| m.keys().map(String::as_str))
        .filter(|p| *p != GATEWAY_TOML && detail.contains(p))
        .collect();
    ensure(
        others.is_empty(),
        format!("D07 reports other drifted files too: {others:?}"),
    )
}

/// The supervisor container of `agent`'s sandbox runs the derived image (`Config.Image` is
/// `supervisor_proof.image`): a restarted gateway is not assumed to have taken it.
pub fn assert_supervisor_image(ctx: &Ctx, agent: &str) -> Res<()> {
    let want = derived_image(ctx)?.ctx("a derived supervisor image")?;
    let id = ctx.agent_field(agent, "sandbox_id")?;
    ensure(!id.is_empty(), format!("{agent} has no sandbox id"))?;
    // The gateway starts every sandbox again after a restart, so for a moment an agent can read
    // running while its supervisor container is not there yet (ops run 18, `ops_011`): wait for it.
    let container = wait_until(
        Duration::from_mins(2),
        &format!("{agent}'s supervisor container"),
        || {
            let names = stdout(
                "docker",
                &[
                    "ps",
                    "-a",
                    "--filter",
                    &format!("name={id}"),
                    "--format",
                    "{{.Names}}",
                ],
            )?;
            Ok(names
                .lines()
                .find(|n| n.ends_with("-supervisor"))
                .map(str::to_owned))
        },
    )?;
    let image = stdout(
        "docker",
        &["inspect", "--format", "{{.Config.Image}}", &container],
    )?;
    ensure(
        runs_image(image.trim(), &want),
        format!("{agent}'s supervisor runs {}, not {want}", image.trim()),
    )
}

/// Every agent that should run (deployed, not stopped) has a running supervisor container that was
/// started at or after `since` (Unix ms) and healthy: the gateway's start-up sweep after a restart
/// has reached its sandbox and the supervisor is up, so `running` is not a stale answer.
pub fn restarted_since(ctx: &Ctx, since: u64, limit: Duration) -> Res<()> {
    let agents: Vec<String> = ctx.deployed.difference(&ctx.stopped).cloned().collect();
    for agent in agents {
        wait_until(
            limit,
            &format!("{agent}'s supervisor container restarted after the gateway"),
            || {
                let id = ctx.agent_field(&agent, "sandbox_id")?;
                let names = stdout(
                    "docker",
                    &[
                        "ps",
                        "-a",
                        "--filter",
                        &format!("name={id}"),
                        "--format",
                        "{{.Names}}",
                    ],
                )?;
                let Some(container) = names.lines().find(|n| n.ends_with("-supervisor")) else {
                    return Err("no supervisor container yet".to_owned());
                };
                let state = stdout(
                    "docker",
                    &[
                        "inspect",
                        "--format",
                        "{{.State.Running}} {{.State.StartedAt}} {{if .State.Health}}{{.State.Health.Status}}{{else}}none{{end}}",
                        container,
                    ],
                )?;
                let fields: Vec<&str> = state.split_whitespace().collect();
                let [running, at, health] = fields.as_slice() else {
                    return Err(format!("an unreadable container state: {state}"));
                };
                let started = crate::ledger::rfc3339_ms(at).ok_or("an unreadable StartedAt")?;
                // The supervisor's own health check, and the gateway's own phase for the
                // sandbox: until both say up the sandbox is still starting, and a restart of
                // the gateway then strands it (SPA-660). The health check alone passes seconds
                // before the sandbox is ready (control run 38).
                if *running == "true" && started >= since && matches!(*health, "healthy" | "none") {
                    let name = ctx.sandbox(&agent)?;
                    let phase = sandbox_phase(ctx, &name)?;
                    if phase == "SANDBOX_PHASE_READY" {
                        Ok(Some(()))
                    } else {
                        Err(format!("the gateway says {name} is {phase}"))
                    }
                } else {
                    Err(format!(
                        "running {running}, started {started} ms (want >= {since}), health {health}"
                    ))
                }
            },
        )?;
    }
    Ok(())
}

/// The phase the gateway reports for a sandbox (`GetSandbox`), as its enum name; the response's
/// top-level keys when it carries none, so a different shape fails loudly.
fn sandbox_phase(ctx: &Ctx, name: &str) -> Res<String> {
    let answer = crate::grpc::Grpc::operator(&ctx.env.root).get_sandbox(&ctx.workspace, name)?;
    let msgs = answer.map_err(|s| format!("GetSandbox {name}: {s}"))?;
    let first = msgs.first().ok_or("GetSandbox answered nothing")?;
    ["/sandbox/phase", "/sandbox/status/phase", "/phase"]
        .iter()
        .find_map(|p| first.pointer(p).and_then(Value::as_str))
        .map(str::to_owned)
        .ok_or_else(|| {
            format!(
                "no phase in GetSandbox: {}",
                first.to_string().chars().take(300).collect::<String>()
            )
        })
}

/// Whether a container's `Config.Image` is `want` (a pinned `name@sha256:<id>` reference): the
/// reference itself, or its image id, which is what the gateway's container create reports
/// when it names the image by id (the id of a loaded image is the digest in its pin).
pub fn runs_image(config_image: &str, want: &str) -> bool {
    let id = want.rsplit_once('@').map_or("", |(_, d)| d);
    config_image == want || (id.starts_with("sha256:") && config_image == id)
}

/// The `config_drift` paths in `entries` that are neither `gateway.toml` nor deliberate.
pub fn unexpected_drift(paths: &[String], deliberate: &BTreeSet<String>) -> Vec<String> {
    paths
        .iter()
        .filter(|p| p.as_str() != GATEWAY_TOML && !deliberate.contains(*p))
        .cloned()
        .collect()
}

/// The one `config_drift` entry a first start records: `install.json` against no recorded hash
/// (an all-zero `expected`). It is the documented case in design/11's "Config drift detected at
/// runtime" row: a tick while `fort up` runs (the files are rendered at S13–S17, the record saved
/// at S24) can record one `config_drift` for a file it just rewrote, and the next tick after S24
/// clears it. Seen in the first full real run (M18c run 27); not a changed file. `gateway.toml`
/// has no ledger entry by design: fortd skips the root-only files, `doctor` D07 and `fort up`
/// check them (OPS-007).
pub fn is_first_start_baseline(path: &str, expected: &str) -> bool {
    path == "/var/lib/fort/install.json"
        && expected.len() == 64
        && expected.bytes().all(|b| b == b'0')
}

/// The suite fails on a `config_drift` entry for any file but `gateway.toml`, the files a step
/// drifted on purpose (`ctx.deliberate_drift`) and the first start's one `install.json` entry
/// ([`is_first_start_baseline`], at most once). The pins come from the first full real run (the
/// artefacts keep the ledger).
pub fn check_config_drift(ctx: &Ctx) -> Res<()> {
    let all = ledger::export(ctx)?;
    let mut baseline_seen = false;
    let paths: Vec<String> = ledger::of_kind(&all, "config_drift")
        .iter()
        .filter(|e| {
            let first_start = is_first_start_baseline(
                e.payload["path"].as_str().unwrap_or_default(),
                e.payload["expected"].as_str().unwrap_or_default(),
            );
            let skip = first_start && !baseline_seen;
            baseline_seen |= first_start;
            !skip
        })
        // An entry with no readable path is not skipped: it is unexpected drift.
        .map(|e| e.payload["path"].as_str().unwrap_or("<no path>").to_owned())
        .collect();
    let bad = unexpected_drift(&paths, &ctx.deliberate_drift);
    ensure(
        bad.is_empty(),
        format!("config_drift for files other than gateway.toml: {bad:?}"),
    )
}
