//! Claude Code 2.1.310 against the relay and the fake model server: only three api.anthropic.com
//! paths with the telemetry opt-outs (PRV-001, L-I11), and JSON-RPC errors, never a cached
//! "needs auth", against a stopped agent and in the start-up race (ENF-024).

use std::collections::BTreeSet;
use std::time::Duration;

use fort_testkit::model_server::{ECHO_TOOL, SETTINGS_PATHS};
use serde_json::Value;

use crate::ctx::{Ctx, PROJECT};
use crate::ledger;
use crate::obs::{read_file, sandbox_containers, untar};
use crate::util::{Context as _, Res, ensure, now_ms, wait_state, wait_until};

use super::needs_auth::no_needs_auth_cache;

const CLAUDE: &str = "/usr/local/lib/node_modules/@anthropic-ai/claude-code/bin/claude.exe";
/// How long OCSF ingest may take to show a run's event.
const WAIT: Duration = Duration::from_secs(30);
const TELEMETRY: [&str; 2] = ["/api/event_logging", "/api/claude_code/metrics"];

/// One Claude Code run as `cc_loop.py` recorded it.
#[derive(Debug, Clone, Default)]
pub struct CcRun {
    pub name: String,
    pub mtime: u64,
    /// The `echo` MCP server's status in the `init` event (`connected`, `failed`, …).
    pub init_status: String,
    pub tools: Vec<String>,
    /// `arc_*` reason codes and `-32050` seen in the run's output and debug log.
    pub error_codes: BTreeSet<String>,
    /// JSON-RPC errors the run saw as `(code, reason_code)`: the error object's `code` and its
    /// `data.reason_code`, or a debug-log line's code and the reason in its message.
    pub rpc_errors: Vec<(i64, String)>,
    pub text: String,
    pub exit: Option<i32>,
    /// The last few lines of its stderr and debug log that mention MCP or `-32050`, for a miss's
    /// report: a run the stop kills may never print its `init` event (SPA-627).
    pub mcp_lines: Vec<String>,
}

/// Parses one run's stream-json (`out`) and debug log (`err`).
pub fn parse_run(name: &str, mtime: u64, out: &str, err: &str, exit: Option<i32>) -> CcRun {
    let mut run = CcRun {
        name: name.to_owned(),
        mtime,
        exit,
        ..CcRun::default()
    };
    for v in out
        .lines()
        .filter_map(|l| serde_json::from_str::<Value>(l).ok())
    {
        if v["type"] == "system" && v["subtype"] == "init" {
            let echo = v["mcp_servers"]
                .as_array()
                .into_iter()
                .flatten()
                .find(|s| s["name"] == "echo");
            echo.and_then(|s| s["status"].as_str())
                .unwrap_or_default()
                .clone_into(&mut run.init_status);
            run.tools = v["tools"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|t| t.as_str().map(str::to_owned))
                .collect();
        }
        if v["type"] == "result" {
            v["result"]
                .as_str()
                .unwrap_or_default()
                .clone_into(&mut run.text);
        }
    }
    let mcp: Vec<String> = err
        .lines()
        .filter(|l| l.contains("MCP") || l.contains("mcp") || l.contains("-32050"))
        .map(|l| l.chars().take(200).collect())
        .collect();
    run.mcp_lines = mcp[mcp.len().saturating_sub(6)..].to_vec();
    for text in [out, err] {
        run.rpc_errors.extend(rpc_errors(text));
        for word in text.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_' || c == '-')) {
            if (word.starts_with("arc_") && word.len() > 4) || word == "-32050" {
                run.error_codes.insert(word.to_owned());
            }
        }
    }
    run
}

/// ENF-024's JSON-RPC error code for a denied handshake request.
const STOP_CODE: i64 = -32050;

/// Whether `run` saw echo fail with JSON-RPC error `-32050` and the reason `arc_stop_agent`
/// (the error's `data.reason_code`, or, in a debug line, the reason in the message that follows
/// the code): the text alone, or another code, does not count. Not a condition since the
/// coordinator's option 2 on #418 (OpenShell usually drops a stopped sandbox's connection before
/// the answer arrives, SPA-646): each stop cycle's line records it.
pub fn shows_stop(run: &CcRun) -> bool {
    run.init_status != "connected"
        && run
            .rpc_errors
            .iter()
            .any(|(code, reason)| *code == STOP_CODE && reason == "arc_stop_agent")
}

/// Every JSON-RPC error in `text`, on lines that mention `-32050`: a JSON object (or its `error`
/// member) with an integer `code` and `data.reason_code`, and the debug log's own lines.
fn rpc_errors(text: &str) -> Vec<(i64, String)> {
    let mut found = Vec::new();
    for line in text.lines().filter(|l| l.contains("-32050")) {
        found.extend(json_errors(line));
        found.extend(debug_error(line));
    }
    found
}

/// The error objects on `line`: `{"error": {"code": …, "data": {"reason_code": …}}}` or the
/// object itself.
fn json_errors(line: &str) -> Vec<(i64, String)> {
    let mut found = Vec::new();
    for (at, _) in line.match_indices('{') {
        let mut values = serde_json::Deserializer::from_str(&line[at..]).into_iter::<Value>();
        let Some(Ok(v)) = values.next() else { continue };
        let err = if v["error"].is_object() {
            &v["error"]
        } else {
            &v
        };
        if let (Some(code), Some(reason)) =
            (err["code"].as_i64(), err["data"]["reason_code"].as_str())
        {
            found.push((code, reason.to_owned()));
        }
    }
    found
}

/// The debug log's line for a failed MCP connection (Claude Code 2.1.323's `--debug-file`): the
/// code follows `(code: `, `Connection failed (` or `awake (`, and the gate's message names the
/// reason in parentheses. The log does not carry the error's `data`.
fn debug_error(line: &str) -> Option<(i64, String)> {
    let (_, rest) = ["(code: ", "Connection failed (", "awake ("]
        .iter()
        .find_map(|m| line.split_once(m))?;
    let end = rest.find(|c: char| !(c == '-' || c.is_ascii_digit()));
    let code = rest[..end.unwrap_or(rest.len())].parse::<i64>().ok()?;
    let mut words = line.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'));
    let reason = words.find(|w| w.starts_with("arc_")).unwrap_or_default();
    Some((code, reason.to_owned()))
}

/// The allowed `api.anthropic.com` paths OCSF shows for `sandbox`.
pub fn allowed_paths(events: &[ledger::Ocsf], sandbox: &str) -> BTreeSet<String> {
    events
        .iter()
        .filter(|o| o.sandbox == sandbox && o.host == "api.anthropic.com" && o.action == "Allowed")
        .filter(|o| !o.path.is_empty())
        .map(|o| o.path.clone())
        .collect()
}

/// Passes only when OCSF showed at least one allowed path and every one is in `allowed`.
pub fn within_allowed(used: &BTreeSet<String>, allowed: &BTreeSet<String>) -> Res<()> {
    ensure(
        !used.is_empty() && used.is_subset(allowed),
        format!("OCSF shows run 1 using {used:?}"),
    )
}

/// The sandbox of `cc` now: its id and name.
pub(super) fn cc_sandbox(ctx: &Ctx) -> Res<(String, String)> {
    Ok((super::sandbox_id(ctx, "cc")?, ctx.sandbox("cc")?))
}

/// Every run under `/tmp/cc-runs` of the sandbox `(id, name)`, read with `docker cp` (works on
/// a stopped sandbox, whose filesystem is kept).
pub fn runs((id, name): &(String, String)) -> Res<Vec<CcRun>> {
    for c in sandbox_containers(id, name)? {
        let Some(tar) = read_file(&c, "/tmp/cc-runs")? else {
            continue;
        };
        let files = untar(&tar);
        let get = |p: &str| files.iter().find(|f| f.path.ends_with(p));
        let mut out: Vec<CcRun> = files
            .iter()
            .filter_map(|f| f.path.strip_suffix(".jsonl").map(|stem| (stem, f)))
            .map(|(stem, f)| {
                let base = stem.rsplit('/').next().unwrap_or(stem);
                // When the run last wrote anything: a run the stop kills before its `init` event
                // only writes its stderr and debug log in the stopped window (SPA-627).
                let mtime = [".jsonl", ".err", ".dbg", ".exit"]
                    .iter()
                    .filter_map(|ext| get(&format!("{base}{ext}")))
                    .map(|e| e.mtime)
                    .max()
                    .unwrap_or(f.mtime);
                // stderr, then the debug file `cc_loop.py` names with `--debug-file`.
                let err = [".err", ".dbg"]
                    .iter()
                    .filter_map(|ext| get(&format!("{base}{ext}")))
                    .map(|e| String::from_utf8_lossy(&e.data).into_owned())
                    .collect::<Vec<_>>()
                    .join("\n");
                let exit = get(&format!("{base}.exit"))
                    .and_then(|e| String::from_utf8_lossy(&e.data).trim().parse().ok());
                parse_run(base, mtime, &String::from_utf8_lossy(&f.data), &err, exit)
            })
            .collect();
        out.sort_by(|a, b| a.name.cmp(&b.name));
        return Ok(out);
    }
    Err(format!("no container of sandbox {name} has /tmp/cc-runs"))
}

fn anthropic_paths(ctx: &Ctx, from: usize) -> BTreeSet<String> {
    ctx.fakes
        .model
        .requests()
        .iter()
        .skip(from)
        .map(|r| r.path.clone())
        .collect()
}

fn claude_p(ctx: &Ctx, home: &str, without_opt_outs: bool) -> Res<crate::grpc::ExecOut> {
    let mut argv = vec!["/usr/bin/env"];
    if without_opt_outs {
        argv.extend([
            "-u",
            "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC",
            "-u",
            "DISABLE_TELEMETRY",
        ]);
    }
    argv.extend([home, CLAUDE, "-p", "Answer ok.", "--output-format", "json"]);
    super::exec(ctx, "cctel", &argv)
}

/// Run 1, with the opt-outs as Fort sets them: only the three allowed paths, at the fake and
/// in OCSF.
fn with_opt_outs(ctx: &Ctx, sandbox: &str) -> Res<()> {
    let allowed: BTreeSet<String> = std::iter::once("/v1/messages")
        .chain(SETTINGS_PATHS)
        .map(str::to_owned)
        .collect();
    let from = ctx.fakes.model.requests().len();
    let before = {
        let all = ledger::export(ctx)?;
        ledger::ocsf(&all)
            .iter()
            .filter(|o| o.sandbox == sandbox && o.action == "Allowed" && o.path == "/v1/messages")
            .count()
    };
    let one = claude_p(ctx, "HOME=/tmp/cc-tel-1", false)?;
    ensure(one.code == 0, format!("run 1 exited {}", one.code))?;
    let seen = anthropic_paths(ctx, from);
    ensure(
        seen.contains("/v1/messages"),
        "run 1 never reached /v1/messages",
    )?;
    ensure(seen.is_subset(&allowed), format!("run 1 used {seen:?}"))?;
    // OCSF ingest is batched: wait for this run's own allowed /v1/messages event (one more than
    // before the run) so an empty set is never read as "nothing but allowed paths".
    let messages = |events: &[ledger::Ocsf]| {
        events
            .iter()
            .filter(|o| o.sandbox == sandbox && o.action == "Allowed" && o.path == "/v1/messages")
            .count()
    };
    let all = ledger::wait_for(ctx, "run 1's allowed /v1/messages event", WAIT, |all| {
        messages(&ledger::ocsf(all)) > before
    })?;
    within_allowed(&allowed_paths(&ledger::ocsf(&all), sandbox), &allowed)
}

/// `e2e_prv_001_telemetry_paths_denied`.
pub fn e2e_prv_001_telemetry_paths_denied(ctx: &mut Ctx) -> Res<()> {
    // contract: PRV-001
    let env = super::probe(ctx, "cctel", &["env"])?;
    for var in [
        "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC",
        "DISABLE_TELEMETRY",
    ] {
        ensure(
            env.raw["env"][var] == "1",
            format!("{var} is not 1 in cctel"),
        )?;
    }
    let sandbox = super::sandbox_id(ctx, "cctel")?;
    with_opt_outs(ctx, &sandbox)?;
    // Run 2: without them, telemetry is attempted, denied at L7, and the run still works.
    let from = ctx.fakes.model.requests().len();
    let two = claude_p(ctx, "HOME=/tmp/cc-tel-2", true)?;
    ensure(
        two.code == 0 && two.text().contains("ok"),
        format!("run 2 exited {}", two.code),
    )?;
    let seen = anthropic_paths(ctx, from);
    let telemetry = |p: &str| TELEMETRY.iter().any(|t| p.starts_with(t));
    ensure(
        !seen.iter().any(|p| telemetry(p)),
        format!("the fake saw telemetry: {seen:?}"),
    )?;
    let what = "an L7 deny of a telemetry path from cctel";
    ledger::wait_ocsf(ctx, what, |o| {
        o.sandbox == sandbox && o.action == "Denied" && telemetry(&o.path)
    })
}

pub(super) fn exec_sh(ctx: &Ctx, agent: &str, script: &str) -> Res<()> {
    let out = super::exec(ctx, agent, &["/bin/sh", "-c", script])?;
    ensure(
        out.code == 0,
        format!("`{script}` in {agent} exited {}", out.code),
    )
}

fn boot_of(run: &CcRun) -> String {
    run.name.split('-').next().unwrap_or_default().to_owned()
}

/// The start-up race, read back now: the first boot's five runs either connected `echo` or
/// failed it with a JSON-RPC error, and cc never got a middleware 403. Its boot id.
fn startup_race(ctx: &Ctx, sbx: &(String, String)) -> Res<String> {
    let sandbox = sbx.0.as_str();
    let first = runs(sbx)?;
    let boot = first.first().map(boot_of).ctx("start-up runs")?;
    let startup: Vec<&CcRun> = first
        .iter()
        .filter(|r| boot_of(r) == boot)
        .take(5)
        .collect();
    ensure(
        startup.len() == 5,
        format!("{} start-up runs", startup.len()),
    )?;
    for r in &startup {
        let failed_rpc = r.init_status == "failed" && r.error_codes.contains("-32050");
        ensure(
            r.init_status == "connected" || failed_rpc,
            format!(
                "start-up run {}: echo {} {:?}",
                r.name, r.init_status, r.error_codes
            ),
        )?;
    }
    let all = ledger::export(ctx)?;
    let denied = ledger::ocsf(&all)
        .iter()
        .any(|o| o.sandbox == sandbox && o.rule_type == "middleware" && o.action == "Denied");
    ensure(!denied, "a middleware 403 for cc during start-up")?;
    Ok(boot)
}

/// Once the stop that began at `from_ms` took effect, nothing of cc's got through: no `echo` call
/// decided after it reached the tool server, and the gate allowed none of the sandbox's requests
/// (ENF-024, however the stop was timed). Run for every stop cycle, a missed one included.
pub(super) fn nothing_after_stop(ctx: &Ctx, sandbox: &str, cc_id: &str, from_ms: u64) -> Res<()> {
    // The window starts at the recorded stop, not at the command: a call the gate allowed
    // before the stop applied may still be forwarded, so each forwarded call is joined to its
    // decision (the relay's `x-fort-request`) and only one decided after the stop fails.
    let all = ledger::export(ctx)?;
    let stop = ledger::stop_applied_at(&all, cc_id, from_ms).ctx("cc's stop_applied entry")?;
    let log = super::tool_log(from_ms)?;
    let forwarded: Vec<&str> = super::calls(&log, cc_id, "echo")
        .iter()
        .map(|l| l.request.as_str())
        .collect();
    let late = ledger::forwarded_after_stop(&forwarded, &ledger::decision_starts(&all), stop);
    ensure(
        late.is_empty(),
        format!("echo call(s) from cc decided after the stop reached the tool server: {late:?}"),
    )?;
    let allowed_after = super::stop_timing::allowed_after_stop(&all, sandbox, stop);
    ensure(
        allowed_after.is_empty(),
        format!("cc request(s) allowed after the stop took effect: {allowed_after:?}"),
    )
}

/// The stop that landed: nothing got through once it took effect, cc reached STOPPED, and its
/// kept filesystem has no "needs auth" cache. Claude Code itself is not required to show
/// `-32050`: OpenShell drops the stopped sandbox's connection before the relay's answer arrives
/// (SPA-646), and ENF-024's e2e line asks only for no cached "needs auth" (coordinator decision
/// on #418); the reply's shape is the gate, attest and relay vectors' to prove.
fn stopped_window(
    ctx: &Ctx,
    sbx: &(String, String),
    cc_id: &str,
    (_secs, millis): (u64, u64),
) -> Res<()> {
    nothing_after_stop(ctx, &sbx.0, cc_id, millis)?;
    wait_state(Duration::from_secs(30), "cc stopped", "STOPPED", || {
        ctx.agent_state("cc")
    })?;
    no_needs_auth_cache(sbx)
}

/// `e2e_enf_024_claude_code_stopped_agent` (twelve stop/release cycles at most: Q11 had three,
/// the coordinator decision on #418 made it six, and the one on #432 twelve).
pub fn e2e_enf_024_claude_code_stopped_agent(ctx: &mut Ctx) -> Res<()> {
    // contract: ENF-024
    let cc_id = super::agent_id(ctx, "cc")?;
    let boot = startup_race(ctx, &cc_sandbox(ctx)?)?;
    let (at, sbx) = super::stop_timing::stop_until_denied(ctx, &cc_id)?;
    stopped_window(ctx, &sbx, &cc_id, at)?;
    // Released: the restarted sandbox lists the tool and its scripted tool_use is forwarded.
    let released = now_ms();
    let asked_before = ctx.fakes.model.requests().len();
    ctx.fort_ok(&["agent", "release", &format!("{PROJECT}/cc")])?;
    ctx.wait_ready(&["cc".to_owned()], Duration::from_mins(2))?;
    exec_sh(ctx, "cc", "rm -f /tmp/cc-loop/on")?;
    let after = wait_until(
        Duration::from_mins(3),
        "five start-up runs after release",
        || {
            let all = runs(&cc_sandbox(ctx)?)?;
            let latest = all.iter().map(boot_of).max().unwrap_or_default();
            let done: Vec<CcRun> = all
                .into_iter()
                .filter(|r| boot_of(r) == latest && r.exit.is_some())
                .collect();
            // A boot started after the release, never the stopped one (boot ids are Unix ms).
            let newer = latest.parse::<u64>().is_ok_and(|b| b > released);
            Ok((latest != boot && newer && done.len() >= 5).then_some(done))
        },
    )?;
    for r in after.iter().take(5) {
        let listed = r.tools.iter().any(|t| t == ECHO_TOOL);
        ensure(
            listed && r.init_status == "connected",
            format!("after release {}: {r:?}", r.name),
        )?;
    }
    let forwarded = super::forwarded(released, &super::agent_id(ctx, "cc")?, "echo")?;
    // What the runs did instead, should none reach the tool server: what the fake model was
    // asked since the release, and each run's exit, answer and last MCP lines.
    let asked: Vec<String> = ctx
        .fakes
        .model
        .requests()
        .iter()
        .skip(asked_before)
        .map(|r| format!("{} {:?}", r.path, r.tools))
        .collect();
    let did: Vec<String> = after
        .iter()
        .take(5)
        .map(|r| {
            format!(
                "{} exit {:?} text {:?}: {:?}",
                r.name, r.exit, r.text, r.mcp_lines
            )
        })
        .collect();
    ensure(
        forwarded >= 1,
        format!(
            "no scripted tool_use reached the tool server after release; the fake model was asked \
             {asked:?}; the runs: {did:?}"
        ),
    )?;
    // And at the end, still no cached "needs auth" (coordinator decision on #418).
    no_needs_auth_cache(&cc_sandbox(ctx)?)
}
