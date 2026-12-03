//! The suite's steps, one function per card test, each tagged with its contract, and what they
//! share: probes and driver runs inside a sandbox (through `ExecSandbox`), and the test tool
//! server's request log.

pub mod claude;
pub mod firewall;
pub mod fortd_down;
pub mod gate;
pub mod gateway;
pub mod interceptor;
pub mod mcp_vectors;
pub mod needs_auth;
pub mod providers;
pub mod providers_auth;
pub mod stop_aim;
pub mod stop_timing;
pub mod toolhost;

use serde_json::Value;

use crate::ctx::{Ctx, PROJECT};
use crate::driver::{Report, Script};
use crate::grpc::{ExecOut, Grpc};
use crate::util::{Context as _, Res, b64decode, ensure, find_str, random_hex};

/// One `probe.py` result line.
#[derive(Debug, Clone)]
pub struct Probe {
    pub ok: bool,
    pub errno: Option<String>,
    pub status: Option<u16>,
    pub body: String,
    pub raw: Value,
}

impl Probe {
    /// The last JSON line of `probe.py`'s stdout.
    pub fn parse(stdout: &str) -> Res<Self> {
        let line = stdout
            .lines()
            .rev()
            .find(|l| l.starts_with('{'))
            .ctx("probe output")?;
        let raw: Value = serde_json::from_str(line).ctx("probe line")?;
        Ok(Self {
            ok: raw["ok"].as_bool().unwrap_or(false),
            errno: raw["errno"].as_str().map(str::to_owned),
            status: raw["status"].as_u64().and_then(|s| u16::try_from(s).ok()),
            body: raw["body"].as_str().unwrap_or_default().to_owned(),
            raw,
        })
    }
}

/// The `probe.py` arguments of a POST to a provider `prov` does not declare (`gpt`'s host).
pub const UNDECLARED_OPENAI: [&str; 5] = [
    "http",
    "POST",
    "https://api.openai.com/v1/chat/completions",
    "--timeout",
    "10",
];

/// Runs `argv` in `agent`'s live sandbox.
pub fn exec(ctx: &Ctx, agent: &str, argv: &[&str]) -> Res<ExecOut> {
    exec_in(ctx, &ctx.sandbox(agent)?, argv)
}

/// Runs `argv` in the sandbox named `sandbox` (no fortd call: it works while fortd is down).
pub fn exec_in(ctx: &Ctx, sandbox: &str, argv: &[&str]) -> Res<ExecOut> {
    Grpc::operator(&ctx.env.root).exec(&ctx.workspace, sandbox, argv, &[])
}

/// `probe.py <args>` in `agent`'s sandbox.
pub fn probe(ctx: &Ctx, agent: &str, args: &[&str]) -> Res<Probe> {
    let mut line = vec!["/usr/local/bin/python3.12", "-I", "/app/probe.py"];
    line.extend(args);
    Probe::parse(&exec(ctx, agent, &line)?.text())
}

/// Every readable `/proc/*/environ` in `agent`'s sandbox, decoded: `driver.py environ` in the
/// shared driver image (it has no `probe.py`), `probe.py environ` in the others. At least the
/// probe's own process is always readable, so an empty answer is an error, never a pass.
pub fn environ(ctx: &Ctx, agent: &str) -> Res<Vec<Vec<u8>>> {
    let script = if crate::fixtures::runs_driver(&ctx.env.root, agent)? {
        "/app/driver.py"
    } else {
        "/app/probe.py"
    };
    let argv = ["/usr/local/bin/python3.12", "-I", script, "environ"];
    let p = Probe::parse(&exec(ctx, agent, &argv)?.text())?;
    let procs = p.raw["environ"].as_array().cloned().unwrap_or_default();
    ensure(
        p.ok && !procs.is_empty(),
        format!("no /proc/*/environ readable in {agent}"),
    )?;
    procs
        .iter()
        .map(|e| b64decode(e["data"].as_str().unwrap_or_default()))
        .collect()
}

/// A driver script from `tests/e2e/fixtures/enforcement/driver/<name>.json`.
pub fn script(ctx: &Ctx, name: &str) -> Res<Script> {
    let path = crate::fixtures::dir(&ctx.env.root)
        .join("driver")
        .join(format!("{name}.json"));
    Script::from_json(&std::fs::read_to_string(&path).ctx("driver script")?)
}

/// Runs `script` in `agent`'s sandbox with a fresh run id (and `sets`); its report.
pub fn drive(ctx: &Ctx, agent: &str, script: &Script, sets: &[(&str, &str)]) -> Res<Report> {
    drive_in(ctx, &ctx.sandbox(agent)?, script, sets)
}

/// [`drive`] in the sandbox named `sandbox`.
pub fn drive_in(ctx: &Ctx, sandbox: &str, script: &Script, sets: &[(&str, &str)]) -> Res<Report> {
    let run_id = format!("e2e-{}", random_hex(6)?);
    let mut all = vec![("run_id", run_id.as_str())];
    all.extend_from_slice(sets);
    crate::driver::run(
        |argv| {
            let refs: Vec<&str> = argv.iter().map(String::as_str).collect();
            let out = exec_in(ctx, sandbox, &refs)?;
            Ok(out.text())
        },
        script,
        &all,
    )
}

/// The agent's id (the relay's `x-fort-agent`).
pub fn agent_id(ctx: &Ctx, agent: &str) -> Res<String> {
    Ok(find_str(&ctx.agent(agent)?, &["id"])
        .ctx("agent id")?
        .to_owned())
}

/// The live sandbox id of `agent`.
pub fn sandbox_id(ctx: &Ctx, agent: &str) -> Res<String> {
    Ok(find_str(&ctx.agent(agent)?, &["sandbox_id", "sandboxId"])
        .filter(|s| !s.is_empty())
        .ctx("sandbox id")?
        .to_owned())
}

/// One line of the test tool server's log (`server.py`).
#[derive(Debug, Clone)]
pub struct ToolLine {
    pub method: String,
    pub tool: String,
    pub agent: String,
    /// The relay's `x-fort-request`: the gate's decision id.
    pub request: String,
}

/// Every request the `echo` tool server logged at or after `since_ms`, from every one of its
/// containers (`docker logs` works on stopped ones too).
pub fn tool_log(since_ms: u64) -> Res<Vec<ToolLine>> {
    let mut out = Vec::new();
    for c in crate::obs::containers(&echo_prefix())? {
        let logs = crate::util::checked("docker", &["logs", &c])?;
        for line in String::from_utf8_lossy(&logs.stdout).lines() {
            let Ok(v) = serde_json::from_str::<Value>(line) else {
                continue;
            };
            let text = |k: &str| v[k].as_str().unwrap_or_default().to_owned();
            let ts = v["ts"].as_u64().unwrap_or_default();
            if ts >= since_ms {
                out.push(ToolLine {
                    method: text("method"),
                    tool: text("tool"),
                    agent: text("agent"),
                    request: text("request"),
                });
            }
        }
    }
    Ok(out)
}

/// The running `echo` tool container and its `docker inspect`.
pub fn echo_container() -> Res<(String, Value)> {
    crate::obs::running(&echo_prefix())?
        .into_iter()
        .next()
        .ctx("a running echo container")
}

/// The name prefix of the `echo` tool server's containers.
pub fn echo_prefix() -> String {
    format!("arc-tool-{PROJECT}-echo-")
}

/// How many `tools/call`s of `tool` from agent id `agent` reached `echo` since `since_ms`.
pub fn forwarded(since_ms: u64, agent: &str, tool: &str) -> Res<usize> {
    Ok(calls(&tool_log(since_ms)?, agent, tool).len())
}

/// The `tools/call`s of `tool` from agent id `agent` in a tool log.
pub fn calls<'a>(log: &'a [ToolLine], agent: &str, tool: &str) -> Vec<&'a ToolLine> {
    log.iter()
        .filter(|l| l.method == "tools/call" && l.agent == agent && l.tool == tool)
        .collect()
}
