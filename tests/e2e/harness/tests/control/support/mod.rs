//! What the `control` and `ops` suites share (M18c): the step log in the format M20a's
//! `release e2e-result` reads, `systemctl show`, sha256 of files, the shared driver run inline in
//! a sandbox, and the fortd hold, SRE fixture and `sqlite3` helpers below.

pub mod hold;
pub mod retry;
pub mod sql;
pub mod sre;
pub mod switch;

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use serde_json::{Value, json};

use crate::ctx::{Ctx, Env};
use crate::driver::{Report, Script};
use crate::grpc::{ExecOut, Grpc};
use crate::util::{Context as _, Res, ensure, now_ms, random_hex, stdout};

/// The fortd every step's record names (decision 2).
pub const LIVE_FORTD: &str = "/opt/fort/current/bin/fortd";

/// sha256 of a file, or `""` when it does not exist.
pub fn sha256_file(path: &Path) -> String {
    stdout("sha256sum", &[&path.to_string_lossy()])
        .ok()
        .and_then(|o| o.split_whitespace().next().map(str::to_owned))
        .unwrap_or_default()
}

/// `<suite>/plan.json`, `<suite>/steps.jsonl`, and which binary each step ran: `shipped` (the
/// staged `fortd`), or `synthetic-<k>` from `images.json`'s `synthetic_builds`.
pub struct StepLog {
    dir: PathBuf,
    shipped: String,
    synthetic: BTreeMap<String, u64>,
    blocked: Option<String>,
    /// The step now running, for [`StepLog::timing`] (SPA-681).
    current: String,
}

/// The binary a step ran, from the fortd sha256 at its start and end: `none` when no fortd was
/// installed at its start (`start` empty, which [`fortd_at_start`] gives only for a missing file;
/// the ops suite's first step starts on a host with no Fort, SPA-714).
pub fn binary(shipped: &str, synthetic: &BTreeMap<String, u64>, start: &str, end: &str) -> String {
    if !shipped.is_empty() && start == shipped && end == shipped {
        return "shipped".to_owned();
    }
    if start.is_empty() {
        return "none".to_owned();
    }
    let k = [end, start].iter().find_map(|s| synthetic.get(*s));
    k.map_or_else(|| "unknown".to_owned(), |k| format!("synthetic-{k}"))
}

impl StepLog {
    /// Writes `plan.json` (every step the suite will run) before the first step.
    pub fn begin(env: &Env, suite: &str, plan: &[&str]) -> Res<Self> {
        let dir = env.run.join(suite);
        std::fs::create_dir_all(&dir).ctx("suite dir")?;
        std::fs::write(dir.join("plan.json"), json!({"steps": plan}).to_string())
            .ctx("plan.json")?;
        let images: Value = std::fs::read_to_string(env.run.join("images.json"))
            .ok()
            .and_then(|t| serde_json::from_str(&t).ok())
            .unwrap_or(Value::Null);
        let synthetic = images["synthetic_builds"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|b| Some((b["sha256"].as_str()?.to_owned(), b["k"].as_u64()?)))
            .collect();
        Ok(Self {
            dir,
            shipped: sha256_file(&env.release_dir.join("fortd")),
            synthetic,
            blocked: None,
            current: String::new(),
        })
    }

    /// The step now running (`step_start` in `timings.jsonl`).
    pub fn current(&self) -> &str {
        &self.current
    }

    /// One `timings.jsonl` line (SPA-681): where a suite stopped on its time limit spent it, read
    /// back by `cargo xtask e2e`. A line that cannot be written is only noted: timings are
    /// evidence for a slow run, never a step's result.
    pub fn timing(&self, line: &Value) {
        let written = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(self.dir.join("timings.jsonl"))
            .and_then(|mut f| std::io::Write::write_all(&mut f, format!("{line}\n").as_bytes()));
        if let Err(e) = written {
            eprintln!("== e2e: timings.jsonl not written: {e}");
        }
    }

    fn start(&mut self, name: &str) {
        name.clone_into(&mut self.current);
        self.timing(&json!({"kind": "step_start", "name": name, "at_ms": now_ms()}));
    }

    /// The current step's result is `blocked: <reason>` (never green), unless it fails.
    pub fn block(&mut self, reason: &str) {
        self.blocked = Some(reason.to_owned());
    }

    /// One `steps.jsonl` line; the result passed on (a blocked step is `Ok`).
    pub fn record(
        &mut self,
        name: &str,
        start: &(Instant, String),
        result: Res<()>,
        notes: &BTreeMap<String, String>,
    ) -> Res<bool> {
        let end = sha256_file(Path::new(LIVE_FORTD));
        let blocked = self.blocked.take();
        let (status, detail) = match (&result, &blocked) {
            (Err(e), _) => ("failed".to_owned(), e.clone()),
            (Ok(()), Some(b)) => (format!("blocked: {b}"), String::new()),
            (Ok(()), None) => ("passed".to_owned(), String::new()),
        };
        let line = json!({
            "name": name, "result": status, "detail": detail,
            "binary": binary(&self.shipped, &self.synthetic, &start.1, &end),
            "fortd_sha256_start": start.1, "fortd_sha256_end": end,
            "duration_ms": u64::try_from(start.0.elapsed().as_millis()).unwrap_or(u64::MAX),
            "at_ms": now_ms(), "notes": notes,
        });
        let mut f = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(self.dir.join("steps.jsonl"))
            .ctx("steps.jsonl")?;
        std::io::Write::write_all(&mut f, format!("{line}\n").as_bytes()).ctx("steps.jsonl")?;
        eprintln!("== e2e: {name}: {status}");
        result
            .map(|()| blocked.is_some())
            .map_err(|e| format!("{name}: {e}"))
    }
}

/// The live fortd's sha256 as a step starts: empty only when no fortd is installed, and
/// [`UNHASHABLE`] when one is there but can't be hashed (never `none`, never `shipped`).
pub fn fortd_at_start(path: &Path) -> String {
    if !path.exists() {
        return String::new();
    }
    let sha = sha256_file(path);
    if sha.is_empty() {
        UNHASHABLE.to_owned()
    } else {
        sha
    }
}

/// What [`fortd_at_start`] records for a fortd that exists but can't be hashed.
pub const UNHASHABLE: &str = "unhashable";

/// A step: the card's test name and its function.
pub type Step = fn(&mut Ctx) -> Res<()>;

/// Runs `steps` in order, recording each; stops at the first failure. Whether any was blocked.
pub fn run_all(ctx: &mut Ctx, steps: &[(&str, Step)]) -> Res<bool> {
    let mut blocked = false;
    for (name, f) in steps {
        let short = name.rsplit("::").next().unwrap_or(name).trim();
        let start = (Instant::now(), fortd_at_start(Path::new(LIVE_FORTD)));
        ctx.steps.start(short);
        let result = f(ctx);
        let notes = ctx.notes.clone();
        blocked |= ctx.steps.record(short, &start, result, &notes)?;
    }
    Ok(blocked)
}

/// The names of `steps`, for `plan.json`.
pub fn plan(steps: &[(&'static str, Step)]) -> Vec<&'static str> {
    steps
        .iter()
        .map(|(n, _)| n.rsplit("::").next().unwrap_or(n).trim())
        .collect()
}

/// `systemctl show <unit> -p …` as a map.
pub fn show(unit: &str, props: &[&str]) -> Res<BTreeMap<String, String>> {
    let mut args = vec!["show", unit];
    for p in props {
        args.extend(["-p", p]);
    }
    Ok(parse_show(&stdout("systemctl", &args)?))
}

/// `K=V` lines.
pub fn parse_show(text: &str) -> BTreeMap<String, String> {
    text.lines()
        .filter_map(|l| l.split_once('='))
        .map(|(k, v)| (k.to_owned(), v.to_owned()))
        .collect()
}

/// A number from [`show`].
pub fn show_u64(unit: &str, prop: &str) -> Res<u64> {
    show(unit, &[prop])?
        .get(prop)
        .and_then(|v| v.parse().ok())
        .ctx(&format!("{unit} {prop}"))
}

/// Whether `unit` is active.
pub fn active(unit: &str) -> bool {
    stdout("systemctl", &["is-active", unit]).is_ok_and(|s| s.trim() == "active")
}

/// Waits for `unit` to be active.
pub fn wait_active(unit: &str, limit: Duration) -> Res<()> {
    crate::util::wait_until(limit, &format!("{unit} active"), || {
        Ok(active(unit).then_some(()))
    })
}

/// Runs `argv` in the sandbox named `sandbox` (`ExecSandbox`, no fortd call).
pub fn exec_in(ctx: &Ctx, sandbox: &str, argv: &[&str]) -> Res<ExecOut> {
    Grpc::operator(&ctx.env.root).exec(&ctx.workspace, sandbox, argv, &[])
}

/// A driver script from `tests/e2e/<suite>/driver/<name>.json`.
pub fn script(ctx: &Ctx, name: &str) -> Res<Script> {
    let path = ctx
        .env
        .root
        .join("tests/e2e")
        .join(ctx.suite)
        .join("driver")
        .join(format!("{name}.json"));
    Script::from_json(&std::fs::read_to_string(&path).ctx("driver script")?)
}

/// Runs `script` inline in `agent`'s sandbox with a fresh run id (and `sets`); its report.
pub fn drive(ctx: &Ctx, agent: &str, script: &Script, sets: &[(&str, &str)]) -> Res<Report> {
    let sandbox = ctx.sandbox(agent)?;
    let run_id = format!("e2e-{}", random_hex(6)?);
    let mut all = vec![("run_id", run_id.as_str())];
    all.extend_from_slice(sets);
    let exec = |argv: &[String]| {
        let refs: Vec<&str> = argv.iter().map(String::as_str).collect();
        exec_in(ctx, &sandbox, &refs).map(|o| o.text())
    };
    crate::driver::run(exec, script, &all)
}

/// The agent ids by name, for ledger streams `agent:<id>`.
pub fn agent_id(ctx: &Ctx, agent: &str) -> Res<String> {
    let id = ctx.agent_field(agent, "id")?;
    ensure(!id.is_empty(), format!("{agent} has no id"))?;
    Ok(id)
}

/// Every sandbox Fort manages, in every workspace: grpcurl `ListSandboxes` with
/// `fort.io/managed-by=fortd` (equality only, L-B3), every page.
pub fn managed_sandboxes(ctx: &Ctx) -> Res<Vec<Value>> {
    let grpc = Grpc::operator(&ctx.env.root);
    let (mut all, mut token) = (Vec::new(), String::new());
    loop {
        let body = json!({"workspaceScope": {"allWorkspaces": {}}, "labelSelector": "fort.io/managed-by=fortd",
                          "pageToken": token});
        let page = grpc.ok("ListSandboxes", &body)?;
        all.extend(page["sandboxes"].as_array().cloned().unwrap_or_default());
        page["nextPageToken"]
            .as_str()
            .unwrap_or_default()
            .clone_into(&mut token);
        if token.is_empty() {
            return Ok(all);
        }
    }
}

/// A sandbox's label.
pub fn label<'a>(sandbox: &'a Value, key: &str) -> &'a str {
    sandbox["metadata"]["labels"][key]
        .as_str()
        .unwrap_or_default()
}

/// `fort up` returns when the unit is started, not when fortd is ready, so the first call to its
/// API waits for `/readyz` (as smoke does and enforcement's `ctx::fortd_ready`), with the tail of
/// fortd's journal when it never is.
pub fn fortd_ready() -> Res<()> {
    let journal = || {
        let args = ["-u", "fortd.service", "-n", "80", "--no-pager"];
        stdout("journalctl", &args).unwrap_or_else(|e| format!("(no journal: {e})"))
    };
    fort_e2e::ready::wait_until(
        Duration::from_mins(2),
        Duration::from_secs(1),
        || fort_e2e::ready::readyz(fort_e2e::ready::READYZ_URL),
        journal,
    )
}

/// Fort's accounts join the guard, then the post-install self-test runs (as smoke does).
pub fn guard_accounts(env: &Env) -> Res<()> {
    let uid = |u: &str| stdout("id", &["-u", u]).map(|s| s.trim().to_owned());
    let (fort, openshell) = (uid("fort")?, uid("openshell")?);
    let set = format!("{{ {fort}, {openshell} }}");
    stdout(
        "nft",
        &[
            "add",
            "element",
            "inet",
            crate::util::GUARD_TABLE,
            "guarded_uids",
            &set,
        ],
    )?;
    let (f, o) = (fort.parse().ctx("uid")?, openshell.parse().ctx("uid")?);
    fort_e2e::selftest::run(
        &fort_e2e::selftest::post_install(&env.probe_image, f, o),
        &env.run,
    )
}

/// The SRE fixture's provider (`fake-anthropic`, an IP literal, L-I10) and tool secret in
/// `project`, both on stdin; the tool secret's value.
pub fn provider_and_secret(ctx: &Ctx, project: &str) -> Res<String> {
    let addr = fort_e2e::install::FAKE_MODEL_ADDR;
    let (base, cidr) = (format!("https://{addr}:443"), format!("{addr}/32"));
    let add = [
        "provider",
        "add",
        "openai-compatible",
        "--name",
        "fake-anthropic",
        "--project",
        project,
        "--base-url",
        &base,
        "--auth",
        "header:x-api-key",
        "--key-env",
        "ANTHROPIC_API_KEY",
        "--base-url-env",
        "FAKE_MODEL_URL",
        "--allowed-ip",
        &cidr,
        "--api-key-stdin",
    ];
    // Right after an install the gateway may not have checked the provider profiles yet.
    let out = retry::fort_stdin_patiently(ctx, &add, crate::common::MODEL_KEY.as_bytes())?;
    ensure(
        out.status.success(),
        format!(
            "provider add: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        ),
    )?;
    let token = format!("e2e-ops-{}", random_hex(16)?);
    let target = format!("{project}/ops-fake-token");
    let out = ctx.fort_stdin(
        &["tool", "secret", "set", &target, "--from-stdin"],
        token.as_bytes(),
    )?;
    ensure(
        out.status.success(),
        format!(
            "tool secret set: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        ),
    )?;
    Ok(token)
}

/// Waits until the tool server is ready (Healthy).
pub fn wait_tool(ctx: &Ctx, project: &str, server: &str) -> Res<()> {
    crate::util::wait_until(
        Duration::from_mins(3),
        &format!("tool server {server} ready"),
        || {
            let v = ctx.fort_json(&["tool", "get", &format!("{project}/{server}")])?;
            let state = crate::util::find_str(&v, &["state"])
                .unwrap_or_default()
                .to_owned();
            if state.ends_with("READY") {
                Ok(Some(()))
            } else {
                Err(format!("state {state}"))
            }
        },
    )
}

/// Project `project`, its provider and secret, the SRE render applied, `ops` healthy and every
/// agent Ready: the deploy both suites start from.
pub fn deploy_sre(ctx: &mut Ctx, project: &str, extras: &[sre::Extra]) -> Res<()> {
    ctx.fort_ok(&["project", "create", project, "--wait"])?;
    project.clone_into(&mut ctx.project);
    ctx.workspace = crate::ledger::workspace(ctx, project)?;
    provider_and_secret(ctx, project)?;
    let bundle = sre::render_sre(ctx, project, sre::Variant::Base, extras)?;
    sre::apply(ctx, &bundle, project)?;
    wait_tool(ctx, project, "ops")?;
    ctx.wait_all_ready()
}

/// `ms` (epoch) as RFC 3339 with milliseconds, UTC.
pub fn rfc3339(ms: u64) -> Res<String> {
    let secs = format!("@{}", ms / 1000);
    let day = stdout("date", &["-u", "-d", &secs, "+%Y-%m-%dT%H:%M:%S"])?;
    Ok(format!("{}.{:03}Z", day.trim(), ms % 1000))
}

/// The ledger entries from `since_ms` on (`fort ledger export --since`), parsed with M18b's
/// `ledger::parse_line`: what happened after a moment, across streams.
pub fn export_since(ctx: &Ctx, since_ms: u64) -> Res<Vec<crate::ledger::Entry>> {
    let out = ctx.artefact(&format!("exports/since-{since_ms}-{}", random_hex(3)?))?;
    if let Some(parent) = out.parent() {
        std::fs::create_dir_all(parent).ctx("exports dir")?;
    }
    let dir = out.to_string_lossy().into_owned();
    ctx.fort_ok(&[
        "ledger",
        "export",
        "--since",
        &rfc3339(since_ms)?,
        "--out",
        &dir,
    ])?;
    let mut all = Vec::new();
    for file in std::fs::read_dir(out.join("streams"))
        .ctx("export streams")?
        .flatten()
    {
        let text = std::fs::read_to_string(file.path()).ctx("stream file")?;
        for line in text.lines().filter(|l| !l.trim().is_empty()) {
            all.push(crate::ledger::parse_line(line)?);
        }
    }
    since_filter(all, since_ms)
}

/// The entries at or after `since_ms`: the exporter rounds `--since` down to a checkpoint
/// (`fort-ledger/src/export/range.rs`), so earlier ones come back too. An entry whose time
/// can't be read fails the export for every caller: a presence check would count it as late
/// evidence and an absence check would miss it, so neither may see it.
pub fn since_filter(
    all: Vec<crate::ledger::Entry>,
    since_ms: u64,
) -> Res<Vec<crate::ledger::Entry>> {
    if let Some(e) = all.iter().find(|e| e.ts_ms.is_none()) {
        return Err(format!("{} entry {} has no readable time", e.stream, e.seq));
    }
    Ok(all
        .into_iter()
        .filter(|e| e.ts_ms.is_some_and(|t| t >= since_ms))
        .collect())
}

/// The entries of `kind` in agent `id`'s stream, in stream order.
pub fn in_stream<'a>(
    all: &'a [crate::ledger::Entry],
    id: &str,
    kind: &str,
) -> Vec<&'a crate::ledger::Entry> {
    let stream = format!("agent:{id}");
    let mut v: Vec<&crate::ledger::Entry> = all
        .iter()
        .filter(|e| e.stream == stream && e.kind == kind)
        .collect();
    v.sort_by_key(|e| e.seq);
    v
}

/// The sha256 `install.json` records for a rendered file (`rendered`, `sha256:<hex>`).
pub fn recorded_sha(path: &str) -> Res<String> {
    let rec: Value = serde_json::from_str(
        &std::fs::read_to_string("/var/lib/fort/install.json").ctx("install.json")?,
    )
    .ctx("install.json")?;
    let v = rec["rendered"][path]
        .as_str()
        .ctx(&format!("install.json has no {path}"))?;
    Ok(v.trim_start_matches("sha256:").to_owned())
}

/// `fort doctor --json`: its exit status and the report.
pub fn doctor(ctx: &Ctx) -> Res<(bool, Value)> {
    let out = ctx.fort(&["doctor", "--json"])?;
    let report: Value = serde_json::from_slice(&out.stdout).ctx("doctor --json")?;
    Ok((out.status.success(), report))
}

/// One doctor check's result (`ok`, `warn`, `fail`, …) and detail.
pub fn check(report: &Value, id: &str) -> Res<(String, String)> {
    let c = report["checks"]
        .as_array()
        .into_iter()
        .flatten()
        .find(|c| c["id"] == id)
        .ctx(&format!("doctor {id}"))?;
    let text = |k: &str| c[k].as_str().unwrap_or_default().to_owned();
    Ok((
        text("result"),
        format!("{} {}", text("detail"), text("fix")),
    ))
}

/// sha256 of `text`, through `sha256sum` on stdin.
pub fn sha256_text(text: &str) -> Res<String> {
    let out = crate::util::with_stdin(&["sha256sum".to_owned()], text.as_bytes())?;
    Ok(String::from_utf8_lossy(&out.stdout)
        .split_whitespace()
        .next()
        .unwrap_or_default()
        .to_owned())
}

/// A file and its `-wal` and `-shm`, copied with `cp -p` into `dir`.
pub fn copy_db(db: &str, dir: &str) -> Res<()> {
    std::fs::create_dir_all(dir).ctx("copy dir")?;
    for suffix in ["", "-wal", "-shm"] {
        let f = format!("{db}{suffix}");
        if std::path::Path::new(&f).exists() {
            stdout("cp", &["-p", &f, dir])?;
        }
    }
    Ok(())
}

/// Puts the copies of `db` from `dir` back (a missing `-wal`/`-shm` copy removes the live one).
pub fn restore_db(db: &str, dir: &str) -> Res<()> {
    let base = std::path::Path::new(db)
        .file_name()
        .ctx("db name")?
        .to_string_lossy()
        .into_owned();
    for suffix in ["", "-wal", "-shm"] {
        let (copy, live) = (format!("{dir}/{base}{suffix}"), format!("{db}{suffix}"));
        if std::path::Path::new(&copy).exists() {
            stdout("cp", &["-p", &copy, &live])?;
        } else {
            let _ = std::fs::remove_file(&live);
        }
    }
    Ok(())
}

/// A systemd timespan as `systemctl show` prints a `…USec` property (`30s`, `1min 30s`,
/// `500ms`, `2h 5min`, `0`); `None` for `infinity` or anything unreadable.
pub fn parse_timespan(text: &str) -> Option<Duration> {
    let text = text.trim();
    if text == "infinity" || text.is_empty() {
        return None;
    }
    let mut total = Duration::ZERO;
    for part in text.split_whitespace() {
        let digits = part
            .find(|c: char| !(c.is_ascii_digit() || c == '.'))
            .unwrap_or(part.len());
        let (number, unit) = part.split_at(digits);
        let n: f64 = number.parse().ok()?;
        let micros = match unit {
            "" | "s" | "sec" | "second" | "seconds" => 1e6,
            "us" | "usec" | "μs" => 1.0,
            "ms" | "msec" => 1e3,
            "m" | "min" | "minute" | "minutes" => 60e6,
            "h" | "hr" | "hour" | "hours" => 3600e6,
            "d" | "day" | "days" => 86_400e6,
            "w" | "week" | "weeks" => 604_800e6,
            _ => return None,
        };
        total += Duration::from_secs_f64(n * micros / 1e6);
    }
    Some(total)
}
