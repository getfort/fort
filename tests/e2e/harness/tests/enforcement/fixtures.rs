//! The suite's fixtures: policy bundles rendered from layers, providers registered with their
//! secret on stdin (PRV-004), the tool secret, and the waits for tool servers.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::Duration;

use crate::ctx::{Ctx, PROJECT};
use crate::util::{Context as _, Res, ensure, find_str, random_hex, wait_state, wait_until};

/// The bundles the suite applies, as layers over `policy/`.
pub const V1: &[&str] = &["policy"];
pub const V2: &[&str] = &["policy", "policy-v2"];
pub const BADPIN: &[&str] = &["policy", "policy-v2", "policy-badpin"];
pub const VTX: &[&str] = &["policy", "policy-v2", "policy-vtx"];
/// `policy-v2` plus `provb`, the agent of the `--auth bearer` Anthropic provider (M26a).
pub const BEARER: &[&str] = &["policy", "policy-v2", "policy-bearer"];

/// The fixture directory.
pub fn dir(root: &Path) -> PathBuf {
    root.join("tests/e2e/fixtures/enforcement")
}

/// Whether `agent` runs the shared driver image (which has `driver.py`, not `probe.py`): its
/// declaration in any bundle layer names `${IMAGE_DRIVER}`. An agent no layer declares is an error.
pub fn runs_driver(root: &Path, agent: &str) -> Res<bool> {
    let mut found = false;
    for layer in [
        "policy",
        "policy-v2",
        "policy-badpin",
        "policy-vtx",
        "policy-bearer",
    ] {
        let path = dir(root)
            .join(layer)
            .join("projects")
            .join(PROJECT)
            .join("agents")
            .join(format!("{agent}.yaml"));
        if let Ok(text) = std::fs::read_to_string(&path) {
            if text.contains("${IMAGE_DRIVER}") {
                return Ok(true);
            }
            found = true;
        }
    }
    ensure(found, format!("no bundle layer declares agent {agent}"))?;
    Ok(false)
}

/// `text` with every `${NAME}` from `vars`; an unknown name is an error.
pub fn fill(text: &str, vars: &BTreeMap<&str, String>) -> Res<String> {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(at) = rest.find("${") {
        out.push_str(rest.get(..at).unwrap_or_default());
        let after = rest.get(at + 2..).unwrap_or_default();
        let end = after.find('}').ctx("an unclosed ${")?;
        let name = after.get(..end).unwrap_or_default();
        out.push_str(
            vars.get(name)
                .ok_or_else(|| format!("unknown placeholder ${{{name}}}"))?,
        );
        rest = after.get(end + 1..).unwrap_or_default();
    }
    out.push_str(rest);
    Ok(out)
}

fn copy_into(src: &Path, dst: &Path, vars: &BTreeMap<&str, String>) -> Res<()> {
    for entry in std::fs::read_dir(src)
        .ctx(&format!("read {}", src.display()))?
        .flatten()
    {
        let (from, to) = (entry.path(), dst.join(entry.file_name()));
        if from.is_dir() {
            std::fs::create_dir_all(&to).ctx("mkdir")?;
            copy_into(&from, &to, vars)?;
        } else {
            let text = std::fs::read_to_string(&from).ctx("fixture")?;
            let filled = fill(&text, vars).map_err(|e| format!("{}: {e}", from.display()))?;
            std::fs::write(&to, filled).ctx("rendered fixture")?;
        }
    }
    Ok(())
}

/// The layers copied in order into `out` with the placeholders filled.
pub fn render_into(
    fixtures: &Path,
    layers: &[&str],
    vars: &BTreeMap<&str, String>,
    out: &Path,
) -> Res<()> {
    std::fs::create_dir_all(out).ctx("bundle dir")?;
    for layer in layers {
        copy_into(&fixtures.join(layer), out, vars)?;
    }
    Ok(())
}

/// The placeholder values of this run.
pub fn vars(ctx: &Ctx) -> Res<BTreeMap<&'static str, String>> {
    let img = |n: &str| ctx.images.get(n).cloned().ctx(n);
    Ok(BTreeMap::from([
        ("IMAGE_AGENT", img("agent")?),
        ("IMAGE_TOOL", img("tool")?),
        ("IMAGE_DRIVER", img("driver")?),
        ("FAKE_IP", fort_e2e::install::FAKE_MODEL_ADDR.to_owned()),
    ]))
}

/// `fort apply`'s arguments for the bundle in `dir`, with `--wait` (every agent Ready) or not.
pub fn apply_args(dir: &str, wait: bool) -> Vec<String> {
    let mut args = vec!["apply".to_owned(), "--yes".to_owned()];
    if wait {
        args.push("--wait".to_owned());
    }
    args.push(dir.to_owned());
    args
}

/// Renders `layers` and applies them (`fort apply --yes --wait`); the agents it declares are
/// the deployed set from now on.
pub fn apply(ctx: &mut Ctx, layers: &[&str]) -> Res<()> {
    apply_with(ctx, layers, true)
}

/// [`apply`] without `--wait`: the caller waits for the agents, and decides what one that never
/// gets Ready means (the Vertex agent is `blocked: L-I9`, not a failed step).
pub fn apply_nowait(ctx: &mut Ctx, layers: &[&str]) -> Res<()> {
    apply_with(ctx, layers, false)
}

fn apply_with(ctx: &mut Ctx, layers: &[&str], wait: bool) -> Res<()> {
    let out = ctx.artefact(&format!("bundle-{}-{}", layers.join("+"), random_hex(3)?))?;
    render_into(&dir(&ctx.env.root), layers, &vars(ctx)?, &out)?;
    let args = apply_args(&out.to_string_lossy(), wait);
    ctx.apply_ok(&args.iter().map(String::as_str).collect::<Vec<_>>())?;
    let agents = out.join("projects").join(PROJECT).join("agents");
    ctx.deployed = std::fs::read_dir(&agents)
        .ctx("rendered agents")?
        .flatten()
        .filter_map(|e| Some(e.path().file_stem()?.to_string_lossy().into_owned()))
        .collect();
    Ok(())
}

/// Registers `claude` (anthropic), `gpt` (openai) or `vtx` (vertex); the CLI's output.
pub fn register(ctx: &Ctx, name: &str) -> Res<std::process::Output> {
    let p = ["--name", name, "--project", PROJECT];
    match name {
        "claude" | "gpt" => {
            let kind = if name == "claude" {
                "anthropic"
            } else {
                "openai"
            };
            let mut args = vec!["provider", "add", kind, "--api-key-stdin"];
            args.extend(p);
            let key = if name == "claude" {
                &ctx.keys.claude
            } else {
                &ctx.keys.gpt
            };
            ctx.fort_stdin(&args, key.as_bytes())
        }
        // The key as `Authorization: Bearer` (owner decision `3B` on #442, M0 L-I12).
        "claude-b" => {
            let mut args = vec!["provider", "add", "anthropic", "--auth", "bearer"];
            args.extend(["--api-key-stdin"]);
            args.extend(p);
            ctx.fort_stdin(&args, ctx.keys.claude_bearer.as_bytes())
        }
        "vtx" => {
            let file = ctx.artefact("vtx-key.json")?;
            write_private(&file, ctx.keys.vtx_key_json.as_bytes())?;
            let path = file.to_string_lossy().into_owned();
            let mut args = vec![
                "provider",
                "add",
                "vertex",
                "--region",
                crate::profiles::VTX_REGION,
                "--project-id",
                crate::profiles::VTX_PROJECT,
            ];
            args.extend(["--service-account-key-file", path.as_str()]);
            args.extend(p);
            let out = ctx.fort(&args);
            let _ = std::fs::remove_file(&file);
            out
        }
        other => Err(format!("no provider fixture `{other}`")),
    }
}

/// Registers a provider and requires success.
pub fn register_ok(ctx: &Ctx, name: &str) -> Res<()> {
    let out = register(ctx, name)?;
    ensure(
        out.status.success(),
        format!(
            "provider add {name}: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        ),
    )
}

fn write_private(path: &Path, bytes: &[u8]) -> Res<()> {
    use std::os::unix::fs::OpenOptionsExt as _;
    let mut f = std::fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(path)
        .ctx("private file")?;
    std::io::Write::write_all(&mut f, bytes).ctx("private file")
}

/// Stores the tool secret `name` = `value`, on stdin.
pub fn tool_secret(ctx: &Ctx, name: &str, value: &str) -> Res<()> {
    let target = format!("{PROJECT}/{name}");
    let out = ctx.fort_stdin(
        &["tool", "secret", "set", &target, "--from-stdin"],
        value.as_bytes(),
    )?;
    ensure(
        out.status.success(),
        format!(
            "tool secret set: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        ),
    )
}

/// The tool server's state (`TOOL_SERVER_STATE_READY`, …).
pub fn tool_state(ctx: &Ctx, server: &str) -> Res<String> {
    tool_lookup(ctx, server)?.ctx(&format!("tool server {server} not found"))
}

/// The tool server's state, or `None` when Fort no longer has it (`fort` exit 5, not found).
pub fn tool_lookup(ctx: &Ctx, server: &str) -> Res<Option<String>> {
    let out = ctx.fort(&["tool", "get", &format!("{PROJECT}/{server}"), "--json"])?;
    lookup_of(out.status.code(), &out.stdout, &out.stderr)
}

/// [`tool_lookup`] from `fort tool get --json`'s exit code and output: any other failure is an
/// error, never a removal.
pub fn lookup_of(code: Option<i32>, stdout: &[u8], stderr: &[u8]) -> Res<Option<String>> {
    match code {
        Some(0) => {
            let v: serde_json::Value =
                serde_json::from_slice(stdout).ctx("fort tool get --json")?;
            Ok(Some(
                find_str(&v, &["state"]).unwrap_or_default().to_owned(),
            ))
        }
        Some(5) => Ok(None),
        other => Err(format!(
            "fort tool get exited {other:?}: {}",
            String::from_utf8_lossy(stderr).trim()
        )),
    }
}

/// Waits until `server` is removed (`…REMOVED`, or not found). `fort apply --wait` covers agents,
/// not tool servers. A query that fails is returned at once, never taken for a removal.
pub fn wait_removed(ctx: &Ctx, server: &str) -> Res<()> {
    wait_until(
        Duration::from_mins(2),
        &format!("tool server {server} removed"),
        || match tool_lookup(ctx, server) {
            Err(e) => Ok(Some(Err(e))),
            Ok(None) => Ok(Some(Ok(()))),
            Ok(Some(s)) if s.ends_with("REMOVED") => Ok(Some(Ok(()))),
            Ok(Some(s)) => Err(format!("state {s}")),
        },
    )?
}

/// Waits until every server in `servers` is ready (Healthy).
pub fn wait_healthy(ctx: &Ctx, servers: &[&str]) -> Res<()> {
    for s in servers {
        let what = format!("tool server {s} ready");
        wait_state(Duration::from_mins(2), &what, "READY", || {
            tool_state(ctx, s)
        })?;
    }
    Ok(())
}
