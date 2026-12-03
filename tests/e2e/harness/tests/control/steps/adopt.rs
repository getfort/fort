//! State loss and adoption (RTM-003, RTM-014): labelled sandboxes re-linked when only the
//! mappings are lost, stopped when the state is wiped, deleted once a new bundle is applied, and
//! a foreign sandbox never touched. The foreign sandbox is made inside `ForeignWindow`
//! (`M18c-6 2a`), a short `allowlist` registration of `fort` without its `CreateSandbox` binding.

use std::collections::BTreeSet;
use std::time::Duration;

use serde_json::{Value, json};

use crate::ctx::Ctx;
use crate::grpc::Grpc;
use crate::ledger::{self, Entry, of_kind};
use crate::support::hold::FortdHold;
use crate::support::sql::{self, STATE_DB};
use crate::support::{self, export_since, in_stream, label, managed_sandboxes, sha256_file};
use crate::util::{Context as _, Res, ensure, now_ms, stdout, wait_until};

const GATEWAY_TOML: &str = "/etc/openshell/gateway.toml";
const FOREIGN: &str = "e2e-foreign";
const CREATE: &str = "rpc = \"openshell.v1.OpenShell/CreateSandbox\"";
/// The binding that makes Fort refuse a gateway-global `UpdateConfig` (ICP-002).
pub const UPDATE_CONFIG: &str = "rpc = \"openshell.v1.OpenShell/UpdateConfig\"";

/// `gateway.toml` with the `fort` registration set to `allowlist` and its `CreateSandbox`
/// binding dropped; every other binding, `fort-audit` and the profile source stay.
pub fn allowlist_without_create(text: &str) -> Res<String> {
    allowlist_without(text, CREATE)
}

/// As [`allowlist_without_create`], for the `fort` binding whose line is `binding` (`rpc = "…"`).
pub fn allowlist_without(text: &str, binding: &str) -> Res<String> {
    let mut out: Vec<String> = Vec::new();
    let (mut owner, mut block, mut changed, mut dropped) =
        (String::new(), Vec::<String>::new(), false, false);
    let flush =
        |block: &mut Vec<String>, owner: &str, out: &mut Vec<String>, dropped: &mut bool| {
            if owner == "fort" && block.iter().any(|l| l.trim() == binding) {
                *dropped = true;
            } else {
                out.append(block);
            }
            block.clear();
        };
    for line in text.lines() {
        let t = line.trim();
        if t.starts_with('[') {
            flush(&mut block, &owner, &mut out, &mut dropped);
            if t == "[[openshell.gateway.interceptors]]" {
                owner.clear();
            }
        }
        if let Some(name) = t
            .strip_prefix("name")
            .and_then(|r| r.trim_start().strip_prefix('='))
            && block.is_empty()
            && owner.is_empty()
        {
            name.trim().trim_matches('"').clone_into(&mut owner);
        }
        let mut l = line.to_owned();
        if owner == "fort" && t.starts_with("binding_policy") && t.ends_with("\"exact\"") {
            l = l.replace("\"exact\"", "\"allowlist\"");
            changed = true;
        }
        if t == "[[openshell.gateway.interceptors.bindings]]" || !block.is_empty() {
            block.push(l);
        } else {
            out.push(l);
        }
    }
    flush(&mut block, &owner, &mut out, &mut dropped);
    ensure(
        changed && dropped,
        format!("gateway.toml has no exact `fort` registration with a `{binding}` binding"),
    )?;
    Ok(out.join("\n") + "\n")
}

/// The window: the edited `gateway.toml` and a restarted gateway. Dropping it (or `close`)
/// restores the file byte for byte and restarts the gateway, even when the step fails.
pub struct ForeignWindow {
    original: Vec<u8>,
    open: bool,
}

fn restart_gateway(ctx: &Ctx) -> Res<()> {
    stdout("systemctl", &["restart", "openshell-gateway"])?;
    wait_until(Duration::from_mins(1), "the gateway serving", || {
        Grpc::operator(&ctx.env.root)
            .gateway_info()
            .map(|_| Some(()))
    })
}

impl ForeignWindow {
    /// Edits `gateway.toml` and restarts the gateway. The second member is the gateway's refusal
    /// of the edited allowlist (it did not come up serving), the only failure here that may be
    /// `blocked: [live]`; every other error is a failure. The window restores the file either way.
    fn open(ctx: &Ctx) -> Res<(Self, Option<String>)> {
        Self::open_without(ctx, CREATE)
    }

    /// As [`Self::open`], dropping the `fort` binding whose line is `binding`.
    pub fn open_without(ctx: &Ctx, binding: &str) -> Res<(Self, Option<String>)> {
        ensure(
            std::path::Path::new("/etc/fort-e2e-disposable").exists()
                || std::env::var("GITHUB_ACTIONS").is_ok(),
            "the gateway.toml window opens only on the disposable host",
        )?;
        let original = std::fs::read(GATEWAY_TOML).ctx("gateway.toml")?;
        let window = Self {
            original,
            open: true,
        };
        let edited = allowlist_without(&String::from_utf8_lossy(&window.original), binding)?;
        std::fs::write(GATEWAY_TOML, edited).ctx("edit gateway.toml")?;
        // Nothing may be starting when the gateway restarts: an earlier step's restart can have
        // left a sandbox still coming up while its agent already reads `running` (control run 37:
        // the window's restart 11 s after another one stranded both agents' sandboxes).
        agents_back(ctx, 0)?;
        let since = crate::util::now_ms();
        let refused = restart_gateway(ctx).err();
        if refused.is_none() {
            // The gateway starts every sandbox again. Restarting it again while one is still
            // starting leaves that sandbox in Provisioning for good (the first live runs: "Retaining
            // pending driver operation during gateway recovery"), so the agents are running before
            // the foreign sandbox is made and the window closes.
            agents_back(ctx, since)?;
        }
        Ok((window, refused))
    }

    /// Restores the file, restarts the gateway, and checks the hash and D07 before anything else.
    pub fn close(mut self, ctx: &Ctx) -> Res<()> {
        // Closed only once the file is back: a failed restore leaves the window open, and
        // dropping it tries again.
        std::fs::write(GATEWAY_TOML, &self.original).ctx("restore gateway.toml")?;
        self.open = false;
        let since = crate::util::now_ms();
        restart_gateway(ctx)?;
        ensure(
            sha256_file(std::path::Path::new(GATEWAY_TOML))
                == support::switch::expected_gateway_sha(ctx)?,
            "gateway.toml is not the file the suite expects (install.json's, or the switched one)",
        )?;
        let (level, detail) = support::check(&support::doctor(ctx)?.1, "D07")?;
        support::switch::expect_d07(ctx, &level, &detail)
            .map_err(|e| format!("D07 after the window: {e}"))?;
        agents_back(ctx, since)
    }
}

/// The agents running again after a gateway restart (at `since`, Unix ms) under a live fortd.
/// An agent reads `running` for a moment after the restart, before the gateway's start-up sweep
/// has touched its sandbox, and a second restart then (the window's close) leaves a sandbox that
/// is still starting stuck for good (control run 35: `pending`, `sandbox_lost`). So the sandboxes'
/// supervisor containers must have been started after the restart first, and only then the agents
/// must be running. Recovery has taken over two minutes, so the limit is 6; a recovery over 2 is
/// printed, so a slow one is told from a stuck one in the log.
pub fn agents_back(ctx: &Ctx, since: u64) -> Res<()> {
    let started = std::time::Instant::now();
    support::switch::restarted_since(ctx, since, Duration::from_mins(3))?;
    ctx.wait_all_ready_for(Duration::from_mins(6))?;
    if started.elapsed() > Duration::from_mins(2) {
        eprintln!(
            "agents running again {} s after the gateway restart",
            started.elapsed().as_secs()
        );
    }
    Ok(())
}

impl Drop for ForeignWindow {
    fn drop(&mut self) {
        if self.open {
            let _ = std::fs::write(GATEWAY_TOML, &self.original);
            let _ = stdout("systemctl", &["restart", "openshell-gateway"]);
        }
    }
}

/// What making the foreign sandbox came to: made (its id), or refused by the gateway.
enum Foreign {
    Made(String),
    Refused(String),
}

/// The foreign sandbox: no labels, a deny-all policy, no write intent. Only the gateway's refusal
/// of the edited allowlist or of `CreateSandbox` is [`Foreign::Refused`]; any other error, a
/// failed restore included, is an error (ENF-011).
fn create_foreign(ctx: &Ctx) -> Res<Foreign> {
    let (window, refused) = ForeignWindow::open(ctx)?;
    if let Some(why) = refused {
        window.close(ctx)?;
        return Ok(Foreign::Refused(format!(
            "the gateway did not come up with the edited allowlist: {why}"
        )));
    }
    let image = ctx.images.get("driver").ctx("driver image")?;
    let body = json!({"workspaceScope": {"workspace": ctx.workspace}, "name": FOREIGN,
                      "spec": {"template": {"image": image}, "policy": foreign_policy()}});
    let made = Grpc::operator(&ctx.env.root).call("CreateSandbox", &body);
    // The gateway restarts when the window closes: a sandbox whose container is not made yet would
    // come back with no backend and never run. So it is Ready before the window closes.
    let ready = match &made {
        Ok(Ok(msgs)) if !msgs.is_empty() => foreign_ready(ctx),
        _ => Ok(()),
    };
    window.close(ctx)?;
    ready?;
    match made? {
        Err(status) => Ok(Foreign::Refused(format!(
            "CreateSandbox was refused by the gateway: {} {}",
            status.code, status.message
        ))),
        Ok(msgs) => {
            let id = msgs
                .first()
                .and_then(|m| m["sandbox"]["metadata"]["id"].as_str())
                .unwrap_or_default()
                .to_owned();
            ensure(!id.is_empty(), "CreateSandbox returned no id")?;
            // Still Ready once the gateway is back.
            foreign_ready(ctx)?;
            Ok(Foreign::Made(id))
        }
    }
}

/// Deny-all for the network (no rule, no middleware), with the filesystem baseline a sandbox needs
/// to start at all: an empty policy leaves the workload unable to run `/bin/bash` (the supervisor
/// reports `Permission denied`) and the sandbox never gets Ready. The baseline is the one Fort's
/// own compiled policies carry (`fort-openshell`'s `compile::filesystem`).
fn foreign_policy() -> Value {
    json!({
        "version": 1,
        "filesystem": {
            "includeWorkdir": false,
            "readOnly": ["/app", "/dev/urandom", "/etc", "/lib", "/proc", "/usr", "/var/log"],
            "readWrite": ["/dev/null", "/tmp"],
        },
        "landlock": {"compatibility": "best_effort"},
    })
}

fn foreign_ready(ctx: &Ctx) -> Res<()> {
    wait_until(Duration::from_mins(2), "e2e-foreign ready", || {
        let got = Grpc::operator(&ctx.env.root).get_sandbox(&ctx.workspace, FOREIGN)?;
        let phase = got.ok().and_then(|m| {
            m.first()?["sandbox"]["status"]["phase"]
                .as_str()
                .map(str::to_owned)
        });
        Ok(phase.filter(|p| p.ends_with("READY")).map(drop))
    })
}

/// The crash agents' sandbox ids and their create ops (`fort.io/op-id` is an annotation).
fn crash_sandboxes(ctx: &Ctx) -> Res<Vec<(String, String, String, String)>> {
    let grpc = Grpc::operator(&ctx.env.root);
    let mut out = Vec::new();
    for e in ctx.extras.iter().filter(|e| e.name.starts_with("crash-")) {
        let name = ctx.sandbox(&e.name)?;
        let got = grpc
            .get_sandbox(&ctx.workspace, &name)?
            .map_err(|s| format!("GetSandbox {name}: {}", s.message))?;
        let meta = &got.first().ctx("GetSandbox")?["sandbox"]["metadata"];
        let (id, op) = (
            meta["id"].as_str().unwrap_or_default(),
            meta["annotations"]["fort.io/op-id"]
                .as_str()
                .unwrap_or_default(),
        );
        // `meta` is already the metadata: its labels are directly under it.
        let generation = meta["labels"]["fort.io/generation"]
            .as_str()
            .unwrap_or_default();
        ensure(
            !id.is_empty() && !op.is_empty() && !generation.is_empty(),
            format!("{name}: no id, op-id or fort.io/generation"),
        )?;
        out.push((
            e.name.clone(),
            id.to_owned(),
            op.to_owned(),
            generation.to_owned(),
        ));
    }
    Ok(out)
}

/// RTM-003: only the mappings lost; each crash agent's sandbox is adopted, not recreated.
fn relink(ctx: &Ctx) -> Res<()> {
    let crash = crash_sandboxes(ctx)?;
    ensure(!crash.is_empty(), "no crash agents to re-link")?;
    let hold = FortdHold::begin()?;
    let mut stmts: Vec<(&str, Value)> = Vec::new();
    for (_, id, op, _) in &crash {
        stmts.push(("DELETE FROM sandboxes WHERE sandbox_id = ?", json!([id])));
        stmts.push(("DELETE FROM runtime_ops WHERE id = ?", json!([op])));
    }
    let changed = sql::edit(STATE_DB, &stmts)?;
    ensure(
        changed.iter().all(|n| *n == 1),
        format!("the re-link deletes changed {changed:?} rows"),
    )?;
    let since = now_ms();
    hold.end()?;
    for (agent, id, _, generation) in &crash {
        let aid = support::agent_id(ctx, agent)?;
        wait_until(Duration::from_mins(2), &format!("{agent} adopted"), || {
            let all = export_since(ctx, since)?;
            Ok(in_stream(&all, &aid, "sandbox_adopted")
                .iter()
                .any(|e| e.payload["sandbox_id"] == id.as_str())
                .then_some(()))
        })?;
        ctx.wait_ready(std::slice::from_ref(agent), Duration::from_mins(2))?;
        ensure(
            ctx.agent_field(agent, "sandbox_id")? == *id,
            format!("{agent} has a new sandbox"),
        )?;
        let live = managed_sandboxes(ctx)?
            .into_iter()
            .find(|s| s["metadata"]["id"] == id.as_str())
            .ctx("adopted sandbox")?;
        ensure(
            label(&live, "fort.io/generation") == generation,
            format!("{agent}'s generation moved"),
        )?;
        let all = export_since(ctx, since)?;
        ensure(
            in_stream(&all, &aid, "deploy_requested").is_empty(),
            format!("{agent} was redeployed, not adopted"),
        )?;
        let adopted = sql::scalar(
            STATE_DB,
            "SELECT adopted FROM sandboxes WHERE sandbox_id = ?",
            &json!([id]),
        )?;
        ensure(adopted == "1", format!("{agent}'s new row is not adopted"))?;
    }
    Ok(())
}

fn orphaned(all: &[Entry], id: &str, action: &str) -> bool {
    of_kind(all, "sandbox_orphaned")
        .iter()
        .any(|e| e.payload["sandbox_id"] == id && e.payload["action"] == action)
}

/// RTM-014, no bundle: every labelled sandbox stopped, none deleted.
fn wipe_without_bundle(ctx: &Ctx) -> Res<BTreeSet<String>> {
    let ids: BTreeSet<String> = managed_sandboxes(ctx)?
        .iter()
        .filter_map(|s| s["metadata"]["id"].as_str().map(str::to_owned))
        .collect();
    let hold = FortdHold::begin()?;
    let aside = "/var/lib/fort/e2e-wipe";
    std::fs::create_dir_all(aside).ctx("wipe dir")?;
    for suffix in ["", "-wal", "-shm"] {
        let f = format!("{STATE_DB}{suffix}");
        if std::path::Path::new(&f).exists() {
            stdout("mv", &[&f, aside])?;
        }
    }
    let since = now_ms();
    hold.end()?;
    // The new state has no bootstrap admin: issue one before any API call.
    ctx.fort_ok(&["admin", "bootstrap"])?;
    wait_until(
        Duration::from_mins(2),
        "every labelled sandbox orphaned and stopped",
        || {
            let all = export_since(ctx, since)?;
            Ok(ids
                .iter()
                .all(|id| orphaned(&all, id, "stopped"))
                .then_some(()))
        },
    )?;
    // The ledger entry is written before the Stop is sent (it is the intent), so what was done is
    // read from the host: every labelled sandbox still has containers, and none is running. The
    // containers are checked and not a gateway phase because the phase a stopped sandbox reports
    // has not been observed in a real run (the step must not guess an enum name), while the
    // containers are what the gateway's Stop acts on: a stopped sandbox keeps its exited
    // workload container, and a deleted one has none (RTM-014: stopped, not deleted).
    wait_until(
        Duration::from_mins(2),
        "every labelled sandbox's containers stopped",
        || {
            for id in &ids {
                let name = format!("name={id}");
                let all = stdout("docker", &["ps", "-a", "--filter", &name, "-q"])?;
                let running = stdout(
                    "docker",
                    &["ps", "--filter", &name, "--filter", "status=running", "-q"],
                )?;
                if all.trim().is_empty() {
                    return Err(format!("sandbox {id} has no container"));
                }
                if !running.trim().is_empty() {
                    return Err(format!("sandbox {id} still has a running container"));
                }
            }
            Ok(Some(()))
        },
    )?;
    let live: BTreeSet<String> = managed_sandboxes(ctx)?
        .iter()
        .filter_map(|s| s["metadata"]["id"].as_str().map(str::to_owned))
        .collect();
    ensure(
        ids.is_subset(&live),
        "a labelled sandbox was deleted without a bundle",
    )?;
    Ok(ids)
}

/// The kinds of adoption and remediation entry the foreign sandbox must never get.
const REMEDIATION: [&str; 6] = [
    "sandbox_adopted",
    "sandbox_orphaned",
    "drift_detected",
    "drift_corrected",
    "stop_violation_corrected",
    "deploy_requested",
];

fn names_foreign(all: &[Entry], id: &str) -> Option<String> {
    all.iter()
        .filter(|e| REMEDIATION.contains(&e.kind.as_str()) || e.kind == "runtime_write_requested")
        .find(|e| {
            let text = e.payload.to_string();
            text.contains(id) || text.contains(FOREIGN)
        })
        .map(|e| e.kind.clone())
}

/// `e2e_wipe_state_and_adopt`.
pub fn e2e_wipe_state_and_adopt(ctx: &mut Ctx) -> Res<()> {
    // contract: RTM-003
    // contract: RTM-014
    let begun = now_ms();
    let foreign = match create_foreign(ctx)? {
        Foreign::Made(id) => Some(id),
        Foreign::Refused(why) => {
            // `M18c-6 2a`: never green, never skipped; the rest of the step runs. Only the
            // gateway's own refusal gets here.
            ctx.notes.insert("foreign_blocked".to_owned(), why);
            ctx.steps.block("[live]");
            None
        }
    };
    relink(ctx)?;
    let old = wipe_without_bundle(ctx)?;
    let since = now_ms();
    // The wipe took the applier's principal and binding with it: the new daemon does not know
    // them, so the applier signs in again and is bound before the apply.
    ctx.sign_in_applier()?;
    support::deploy_sre(ctx, "sre2", &[])?;
    ctx.extras.clear();
    ctx.stopped.clear();
    wait_until(Duration::from_mins(3), "the old sandboxes deleted", || {
        let all = export_since(ctx, since)?;
        Ok(old
            .iter()
            .all(|id| orphaned(&all, id, "stopped_deleted"))
            .then_some(()))
    })?;
    let live = managed_sandboxes(ctx)?;
    ensure(
        !live
            .iter()
            .any(|s| old.contains(s["metadata"]["id"].as_str().unwrap_or_default())),
        "an old sandbox is still listed",
    )?;
    ensure(
        live.len() == ctx.deployed.len(),
        format!(
            "{} sandboxes for {} sre2 agents",
            live.len(),
            ctx.deployed.len()
        ),
    )?;
    if let Some(id) = foreign {
        let all = export_since(ctx, begun)?;
        ensure(
            names_foreign(&all, &id).is_none(),
            format!("e2e-foreign got {:?}", names_foreign(&all, &id)),
        )?;
        let ws = ctx.workspace.clone();
        ctx.workspace = ledger::workspace(ctx, "sre")?;
        let ready = foreign_ready(ctx);
        ctx.workspace = ws;
        ready?;
    }
    Ok(())
}
