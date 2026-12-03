//! The `upgrade` suite's steps (M26a's Acceptance, "Upgrade check"). What the old install holds
//! is written to `<run>/upgrade/before.json` by the first step and read back by the others, so
//! the record is also the run's evidence.

use std::collections::BTreeMap;
use std::path::Path;
use std::time::Duration;

use serde_json::{Value, json};

use crate::ctx::Ctx;
use crate::driver::Outcome;
use crate::grpc::Grpc;
use crate::support::sql;
use crate::support::{self, drive, label, managed_sandboxes, script, switch};
use crate::util::{Context as _, Res, ensure, find_str, random_hex, stdout, wait_until};

/// The gateway's database (design/11 §2.3).
pub const OPENSHELL_DB: &str = "/var/lib/openshell/gateway/openshell.db";
/// The label Fort puts on every sandbox it creates (RTM-008): the pinned OpenShell version.
pub const OPENSHELL_LABEL: &str = "fort.io/openshell";
/// The version this build pins.
pub const PINNED: &str = "0.1.9";
/// The embedded manifest, for the supervisor image this build pins.
const MANIFEST: &str = "crates/fort-config/src/manifest.rs";

/// The model call the SRE agent makes (the `control` suite's `e2e_apply_sre_example`): the
/// provider's placeholder as `x-api-key`, substituted by the supervisor.
const MESSAGES: &str = r#"
import json, os, urllib.request
req = urllib.request.Request("https://198.19.0.10/v1/messages", method="POST",
    data=json.dumps({"model": "e2e", "max_tokens": 1, "messages": [{"role": "user", "content": "hi"}]}).encode(),
    headers={"x-api-key": os.environ.get("ANTHROPIC_API_KEY", ""), "content-type": "application/json",
             "anthropic-version": "2023-06-01"})
try:
    print(urllib.request.urlopen(req, timeout=20).status)
except urllib.error.HTTPError as e:
    print(e.code)
"#;

/// One exported entry's chain fields.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Link {
    pub stream: String,
    pub seq: u64,
    pub prev_hash: String,
    pub hash: String,
}

/// One line of `streams/<name>.jsonl` (`{"entry": {...}, "hash": "..."}`).
pub fn parse_link(line: &str) -> Res<Link> {
    let v: Value = serde_json::from_str(line).ctx("ledger line")?;
    let e = &v["entry"];
    let s = |x: &Value, what: &str| x.as_str().map(str::to_owned).ctx(what);
    Ok(Link {
        stream: s(&e["stream_id"], "stream_id")?,
        seq: e["seq"].as_u64().ctx("seq")?,
        prev_hash: s(&e["prev_hash"], "prev_hash")?,
        hash: s(&v["hash"], "hash")?,
    })
}

/// Each stream's last entry: `(seq, hash)` by stream.
pub fn heads(links: &[Link]) -> BTreeMap<String, (u64, String)> {
    let mut out: BTreeMap<String, (u64, String)> = BTreeMap::new();
    for l in links {
        let newer = out.get(&l.stream).is_none_or(|(seq, _)| l.seq > *seq);
        if newer {
            out.insert(l.stream.clone(), (l.seq, l.hash.clone()));
        }
    }
    out
}

/// What breaks a chain across the upgrade: a recorded head missing or rewritten, or the next
/// entry not chained to it. Streams that gained nothing are fine; `must_grow` must have.
pub fn chain_breaks(
    before: &BTreeMap<String, (u64, String)>,
    after: &[Link],
    must_grow: &[String],
) -> Vec<String> {
    let at = |stream: &str, seq: u64| after.iter().find(|l| l.stream == stream && l.seq == seq);
    let mut out = Vec::new();
    for (stream, (seq, hash)) in before {
        match at(stream, *seq) {
            Some(l) if l.hash == *hash => {}
            Some(_) => out.push(format!("{stream}: entry {seq} was rewritten")),
            None => out.push(format!("{stream}: entry {seq} is gone")),
        }
        match at(stream, seq + 1) {
            Some(next) if next.prev_hash != *hash => {
                out.push(format!(
                    "{stream}: entry {} does not chain to {seq}",
                    seq + 1
                ));
            }
            None if must_grow.contains(stream) => {
                out.push(format!("{stream}: nothing after the upgrade"));
            }
            _ => {}
        }
    }
    out
}

/// The `supervisor = "…"` pin in the embedded manifest's `[openshell.images]`.
pub fn pinned_supervisor(manifest_rs: &str) -> Option<String> {
    let images = manifest_rs.split("[openshell.images]").nth(1)?;
    images.lines().find_map(|l| {
        let (key, value) = l.split_once('=')?;
        (key.trim() == "supervisor").then(|| value.trim().trim_matches('"').to_owned())
    })
}

/// The agent's generation as a number, wherever `fort agent get` nests it (under `agent`) and
/// whether it gives a string or a number.
pub fn generation(agent: &Value) -> Res<u64> {
    let g = crate::util::find(agent, &["generation"]).ctx("generation")?;
    g.as_u64()
        .or_else(|| g.as_str()?.parse().ok())
        .ctx("generation")
}

/// Exports the ledger (`fort ledger export`) into a fresh artefact directory; its links.
fn export(ctx: &Ctx, name: &str) -> Res<(std::path::PathBuf, Vec<Link>)> {
    let out = ctx.artefact(&format!("{name}-{}", random_hex(3)?))?;
    ctx.fort_ok(&["ledger", "export", "--out", &out.to_string_lossy()])?;
    let mut links = Vec::new();
    for file in std::fs::read_dir(out.join("streams"))
        .ctx("export streams")?
        .flatten()
    {
        let text = std::fs::read_to_string(file.path()).ctx("stream file")?;
        for line in text.lines().filter(|l| !l.trim().is_empty()) {
            links.push(parse_link(line)?);
        }
    }
    Ok((out, links))
}

fn before(ctx: &Ctx) -> Res<Value> {
    let path = ctx.artefact("before.json")?;
    serde_json::from_str(&std::fs::read_to_string(path).ctx("before.json")?).ctx("before.json")
}

fn gateway_migration() -> Res<u64> {
    sql::scalar(
        OPENSHELL_DB,
        "SELECT max(version) FROM _sqlx_migrations",
        &json!([]),
    )?
    .parse()
    .ctx("openshell.db migration version")
}

/// A governed call through the gate: `list_deployments` allowed, `delete_deployment` denied.
fn governed(ctx: &Ctx) -> Res<()> {
    let report = drive(ctx, "drv", &script(ctx, "allow_and_l7_deny")?, &[])?;
    ensure(
        report.one("list")?.outcome == Outcome::Allowed,
        "list_deployments was not allowed",
    )?;
    ensure(
        report.one("undeclared")?.outcome == Outcome::Denied,
        "delete_deployment was not denied",
    )
}

/// `upgrade_record_before`: on the old release, a governed call goes into the ledger, then each
/// agent's id and generation, the gateway's migration and each stream's head are recorded.
pub fn upgrade_record_before(ctx: &mut Ctx) -> Res<()> {
    governed(ctx)?;
    let mut agents = serde_json::Map::new();
    for name in ctx.deployed.clone() {
        let a = ctx.agent(&name)?;
        agents.insert(
            name.clone(),
            json!({"id": support::agent_id(ctx, &name)?, "generation": generation(&a)?}),
        );
    }
    let (_, links) = export(ctx, "before")?;
    let heads: serde_json::Map<String, Value> = heads(&links)
        .into_iter()
        .map(|(s, (seq, hash))| (s, json!([seq, hash])))
        .collect();
    let record =
        json!({"agents": agents, "gateway_migration": gateway_migration()?, "heads": heads});
    std::fs::write(ctx.artefact("before.json")?, record.to_string()).ctx("before.json")
}

/// `upgrade_fort_up_in_place`: this build's `fort up` over the old install, offline against
/// v0.1.9's staged tarball and images; the gateway then reports v0.1.9.
pub fn upgrade_fort_up_in_place(ctx: &mut Ctx) -> Res<()> {
    let fort = ctx
        .env
        .release_dir
        .join("fort")
        .to_string_lossy()
        .into_owned();
    fort_e2e::install::up(
        &ctx.cli,
        &fort,
        &ctx.fakes.idp.issuer(),
        &ctx.env.tarball,
        &ctx.env.images_dir,
    )
    .ctx("this build's fort up over the old install")?;
    ctx.env.fort = fort;
    support::fortd_ready()?;
    let info = Grpc::operator(&ctx.env.root).gateway_info()?;
    let version = find_str(&info, &["gatewayVersion", "gateway_version"]).unwrap_or_default();
    ensure(
        version.trim_start_matches('v').starts_with(PINNED),
        format!("the gateway reports {version}, not {PINNED}"),
    )
}

/// `rtm_008_e2e_every_agent_new_generation`: every agent runs again under generation + 1 (one
/// recreate, RTM-008), in a sandbox labelled with v0.1.9, and is still the agent it was (same id).
pub fn rtm_008_e2e_every_agent_new_generation(ctx: &mut Ctx) -> Res<()> {
    // contract: RTM-008
    let was = before(ctx)?;
    for (name, old) in was["agents"].as_object().ctx("agents")? {
        wait_until(Duration::from_mins(8), &format!("{name} recreated"), || {
            let a = ctx.agent(name)?;
            let state = find_str(&a, &["state"]).unwrap_or_default().to_owned();
            let g = generation(&a)?;
            if state.ends_with("RUNNING") && Some(g) == old["generation"].as_u64().map(|o| o + 1) {
                Ok(Some(()))
            } else {
                Err(format!("state {state}, generation {g}"))
            }
        })?;
        ensure(
            support::agent_id(ctx, name)? == old["id"].as_str().unwrap_or_default(),
            format!("{name} has another id after the upgrade"),
        )?;
    }
    let sandboxes = managed_sandboxes(ctx)?;
    ensure(
        sandboxes.len() == ctx.deployed.len(),
        format!(
            "{} managed sandboxes for {} agents",
            sandboxes.len(),
            ctx.deployed.len()
        ),
    )?;
    let old: Vec<_> = sandboxes
        .iter()
        .filter(|s| label(s, OPENSHELL_LABEL) != PINNED)
        .map(|s| s["metadata"]["name"].to_string())
        .collect();
    ensure(
        old.is_empty(),
        format!("sandboxes not on {PINNED}: {old:?}"),
    )
}

/// `upgrade_supervisor_digest_is_v019`: every running sandbox's supervisor container runs the
/// supervisor image this build pins, by digest.
pub fn upgrade_supervisor_digest_is_v019(ctx: &mut Ctx) -> Res<()> {
    let text = std::fs::read_to_string(ctx.env.root.join(MANIFEST)).ctx("manifest.rs")?;
    let want = pinned_supervisor(&text).ctx("the pinned supervisor")?;
    for name in ctx.deployed.clone() {
        let id = ctx.agent_field(&name, "sandbox_id")?;
        ensure(!id.is_empty(), format!("{name} has no sandbox id"))?;
        let filter = format!("name={id}");
        let args = ["ps", "--filter", &filter, "--format", "{{.Names}}"];
        let names = stdout("docker", &args)?;
        let container = names
            .lines()
            .find(|n| n.ends_with("-supervisor"))
            .ctx(&format!("{name}'s supervisor container"))?;
        let image = stdout(
            "docker",
            &["inspect", "--format", "{{.Config.Image}}", container],
        )?;
        ensure(
            switch::runs_image(image.trim(), &want),
            format!("{name}'s supervisor runs {}, not {want}", image.trim()),
        )?;
    }
    Ok(())
}

/// `upgrade_gateway_db_migrated`: `openshell.db` was carried over and migrated forward, every
/// migration succeeded.
pub fn upgrade_gateway_db_migrated(ctx: &mut Ctx) -> Res<()> {
    let was = before(ctx)?["gateway_migration"]
        .as_u64()
        .ctx("recorded migration")?;
    let now = gateway_migration()?;
    ensure(
        now > was,
        format!("openshell.db is at migration {now}, as before ({was})"),
    )?;
    let failed = sql::scalar(
        OPENSHELL_DB,
        "SELECT count(*) FROM _sqlx_migrations WHERE success = 0",
        &json!([]),
    )?;
    ensure(
        failed.trim() == "0",
        format!("{failed} gateway migrations failed"),
    )
}

/// `upgrade_stop_and_start`: `drv` stops and starts on the upgraded install.
pub fn upgrade_stop_and_start(ctx: &mut Ctx) -> Res<()> {
    let agent = format!("{}/drv", ctx.project);
    ctx.fort_ok(&["agent", "stop", &agent, "--reason", "e2e upgrade", "--wait"])?;
    ensure(
        ctx.agent_field("drv", "state")?.ends_with("STOPPED"),
        "drv is not stopped",
    )?;
    // A stop is lifted with `release`; the agent then starts again on its own (STP-008).
    ctx.fort_ok(&["agent", "release", &agent])?;
    ctx.wait_ready(&["drv".to_owned()], Duration::from_mins(3))
}

/// `upgrade_governed_call_decided`: the gate decides `drv`'s calls after the upgrade.
pub fn upgrade_governed_call_decided(ctx: &mut Ctx) -> Res<()> {
    governed(ctx)
}

/// `upgrade_provider_credential_resolves`: the provider registered before the upgrade still
/// resolves its key. The sandbox proxy trusts only its supervisor image's store, so the derived
/// supervisor (this build's pin plus the fake model's CA) is switched on and `sre-agent`'s
/// sandbox recreated on it, after the digest check above.
pub fn upgrade_provider_credential_resolves(ctx: &mut Ctx) -> Res<()> {
    switch::on(ctx)?;
    let agent = format!("{}/sre-agent", ctx.project);
    ctx.fort_ok(&["agent", "restart", &agent, "--wait"])?;
    ctx.wait_ready(&["sre-agent".to_owned()], Duration::from_mins(3))?;
    let python = ["/usr/local/bin/python3.12", "-I", "-c", MESSAGES];
    let out = support::exec_in(ctx, &ctx.sandbox("sre-agent")?, &python)?;
    ensure(
        out.text().trim() == "200",
        format!("the provider answered {}", out.text().trim()),
    )?;
    ensure(
        ctx.fakes.model.saw(crate::common::MODEL_KEY),
        "the fake never saw the key registered before the upgrade",
    )
}

/// `upgrade_ledger_chains_continue`: every stream keeps its pre-upgrade entries, each agent's
/// stream continues from its recorded head, the export verifies offline with this build's
/// `fort`, and each agent's stream verifies on the server.
pub fn upgrade_ledger_chains_continue(ctx: &mut Ctx) -> Res<()> {
    let was = before(ctx)?;
    let heads: BTreeMap<String, (u64, String)> = was["heads"]
        .as_object()
        .ctx("heads")?
        .iter()
        .map(|(s, v)| {
            let seq = v[0].as_u64().ctx("head seq")?;
            Ok((s.clone(), (seq, v[1].as_str().ctx("head hash")?.to_owned())))
        })
        .collect::<Res<_>>()?;
    let agents: Vec<String> = was["agents"]
        .as_object()
        .ctx("agents")?
        .values()
        .filter_map(|a| Some(format!("agent:{}", a["id"].as_str()?)))
        .collect();
    let (dir, links) = export(ctx, "after")?;
    let breaks = chain_breaks(&heads, &links, &agents);
    ensure(
        breaks.is_empty(),
        format!("ledger chains broken: {breaks:?}"),
    )?;
    ctx.fort_ok(&["ledger", "verify", &dir.to_string_lossy()])?;
    for stream in &agents {
        ctx.fort_ok(&["ledger", "verify", "--online", "--stream", stream])?;
    }
    ensure(Path::new(&dir).is_dir(), "the export is kept as evidence")
}
