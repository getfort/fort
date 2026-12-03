//! M18d's side of M18b's shared driver (impl-plan §2a): commands run in an agent's live sandbox
//! through `ExecSandbox` (as M18b runs them; not interceptable, design/07 §3), driver scripts
//! and their reports, in-sandbox connections, and the tool server's request log.

use std::process::Command;

use serde_json::{Value, json};

use crate::scan::{find_str, sandbox_of};
use crate::shared::{Report, Script};
use crate::world::random_hex;

/// The image's interpreter, the one binary the fixture's agents list.
pub const PY: &str = "/usr/local/bin/python3.12";
const GATEWAY: &str = "127.0.0.1:17670";

/// What a command in the sandbox printed, and its exit code.
pub struct Exec {
    pub stdout: String,
    pub code: i64,
}

/// Standard base64, decoded (the driver's `environ` and `ExecSandbox`'s chunks).
pub fn b64(text: &str) -> Vec<u8> {
    let mut out = Vec::new();
    let (mut acc, mut bits) = (0u32, 0u32);
    for c in text.bytes().filter(|c| *c != b'=') {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' | b'-' => 62,
            _ => 63,
        };
        acc = (acc << 6) | u32::from(v);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(u8::try_from((acc >> bits) & 0xff).unwrap_or(0));
        }
    }
    out
}

/// Runs `argv` in `project/agent`'s sandbox with fortd's operator certificate (read as root).
pub fn exec(agent: &str, argv: &[&str]) -> Exec {
    exec_in(&sandbox_of(agent), argv)
}

/// [`exec`] in a known `(sandbox, workspace)`: no fortd call, so it works while fortd is down.
pub fn exec_in((sandbox, ws): &(String, String), argv: &[&str]) -> Exec {
    let agent = sandbox;
    let root = &crate::world::world().root;
    let body = json!({"workspaceScope": {"workspace": ws}, "sandbox": sandbox, "command": argv,
                      "environment": {}, "noLoginShell": true, "executionTimeout": "180s"});
    let out = Command::new("grpcurl")
        .args([
            "-cacert",
            fort_config::keys::OPENSHELL_CA_CERT,
            "-authority",
            "localhost",
        ])
        .args(["-cert", fort_config::keys::OPERATOR_CERT])
        .args(["-key", fort_config::keys::OPERATOR_KEY, "-import-path"])
        .arg(root.join("third_party/openshell/proto"))
        .args(["-proto", "openshell.proto", "-max-time", "200", "-d"])
        .arg(body.to_string())
        .args([GATEWAY, "openshell.v1.OpenShell/ExecSandbox"])
        .output()
        .expect("grpcurl");
    assert!(
        out.status.success(),
        "ExecSandbox in {agent}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let mut res = Exec {
        stdout: String::new(),
        code: -1,
    };
    let text = String::from_utf8_lossy(&out.stdout);
    for e in serde_json::Deserializer::from_str(&text).into_iter::<Value>() {
        let e = e.expect("ExecSandbox event");
        if let Some(d) = e.pointer("/stdout/data").and_then(Value::as_str) {
            res.stdout.push_str(&String::from_utf8_lossy(&b64(d)));
        }
        if let Some(x) = e.get("exit") {
            res.code = x["exitCode"].as_i64().unwrap_or(0);
        }
    }
    res
}

/// Runs `script` in `agent`'s sandbox with a fresh run id; its report (a refused script fails).
pub fn drive(agent: &str, script: &Script, sets: &[(&str, &str)]) -> Report {
    drive_in(&sandbox_of(agent), script, sets)
}

/// [`drive`] in a known `(sandbox, workspace)`.
pub fn drive_in(target: &(String, String), script: &Script, sets: &[(&str, &str)]) -> Report {
    let agent = &target.0;
    let run_id = format!("sec-{}", random_hex(6));
    let mut all = vec![("run_id", run_id.as_str())];
    all.extend_from_slice(sets);
    crate::shared::run(
        |argv| {
            let refs: Vec<&str> = argv.iter().map(String::as_str).collect();
            Ok(exec_in(target, &refs).stdout)
        },
        script,
        &all,
    )
    .unwrap_or_else(|e| panic!("driver in {agent}: {e}"))
}

/// A script against the fixture's tool server.
pub fn script() -> Script {
    Script::new("sec-tools")
}

/// Runs a short Python program in the sandbox; the JSON it printed last.
pub fn python(agent: &str, code: &str) -> Value {
    let out = exec(agent, &[PY, "-I", "-c", code]);
    let line = out.stdout.lines().rev().find(|l| l.starts_with('{'));
    let line = line.unwrap_or_else(|| panic!("{agent}: no JSON from the program: {}", out.stdout));
    serde_json::from_str(line).unwrap_or_else(|e| panic!("{agent}: {e}: {line}"))
}

/// Files the sandbox can read (not `/proc`, `/sys`, `/dev`) that hold the needle in their first
/// MiB. Landlock refuses to list `/` itself (only OpenShell's baseline paths are readable), so
/// the walk also starts at each top-level directory an image may have.
const FIND: &str = "import json,os,sys\nn=sys.argv[1].encode()\nhits=[];seen=set()\nfor r in ('/','/app','/etc','/home','/lib','/opt','/root','/run','/srv','/tmp','/usr','/var'):\n for d,ds,fs in os.walk(r):\n  if d.startswith(('/proc','/sys','/dev')) or d in seen: ds[:]=[];continue\n  seen.add(d)\n  for f in fs:\n   p=os.path.join(d,f)\n   try:\n    with open(p,'rb') as h:\n     if n in h.read(1<<20): hits.append(p)\n   except OSError: pass\nprint(json.dumps({'hits':hits}))";

/// The sandbox's files and every readable process environment hold none of `needles`.
pub fn assert_sandbox_clean(agent: &str, needles: &[&str]) {
    let env = exec(agent, &[PY, "-I", "/app/driver.py", "environ"]).stdout;
    let doc: Value = serde_json::from_str(env.trim()).expect("the driver's environ report");
    let procs: Vec<Vec<u8>> = doc["environ"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|e| b64(e["data"].as_str().unwrap_or("")))
        .collect();
    // Positive controls: the environments read hold PATH, and the file search finds the
    // driver's own source.
    let path = procs.iter().any(|p| p.windows(5).any(|w| w == b"PATH="));
    assert!(path, "no /proc/*/environ with PATH= readable in {agent}");
    let found = python(
        agent,
        &format!("import sys\nsys.argv=['', 'def classify']\n{FIND}"),
    );
    let hits = found["hits"].as_array().into_iter().flatten();
    assert!(
        hits.into_iter().any(|h| h == "/app/driver.py"),
        "the search found nothing: {found}"
    );
    for n in needles {
        let hit = procs
            .iter()
            .any(|p| p.windows(n.len()).any(|w| w == n.as_bytes()));
        assert!(!hit, "{agent}: a secret is in a process environment");
        let found = exec(agent, &[PY, "-I", "-c", FIND, n]).stdout;
        assert!(
            found.contains("\"hits\": []"),
            "{agent}: a secret is in a file it can read"
        );
    }
}

/// A POST of `tools/list` to a URL with the provider placeholder from env `argv[2]` as bearer.
pub const KEYED_POST: &str = "import json,os,sys,urllib.request,urllib.error\nk=os.environ.get(sys.argv[2],'')\nr=urllib.request.Request(sys.argv[1],data=b'{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/list\"}',headers={'authorization':'Bearer '+k,'content-type':'application/json'})\ntry:\n s=urllib.request.urlopen(r,timeout=20);c,b=s.status,s.read()\nexcept urllib.error.HTTPError as e: c,b=e.code,e.read()\nexcept Exception as e: c,b=None,repr(e).encode()\nprint(json.dumps({'status':c,'body':b.decode('utf-8','replace')[:2000],'keyed':bool(k)}))";

/// [`KEYED_POST`] from the sandbox: `{"status", "body", "keyed"}`; a failure with no HTTP
/// answer (a reset, a TLS failure) is `status: null` with the exception as its body.
pub fn keyed_post(agent: &str, url: &str, env: &str) -> Value {
    let out = exec(agent, &[PY, "-I", "-c", KEYED_POST, url, env]).stdout;
    serde_json::from_str(out.trim()).unwrap_or_else(|e| panic!("{agent}: {e}: {out}"))
}

/// `connect(host, port)` from the sandbox: `{"ok": bool, "errno": "EACCES" | …}`.
pub fn connect(agent: &str, host: &str, port: u16) -> Value {
    python(agent, &connect_code(host, port))
}

/// The program [`connect`] runs.
pub fn connect_code(host: &str, port: u16) -> String {
    format!(
        "import errno,json,socket\ns=socket.socket()\ns.settimeout(10)\ntry:\n s.connect(({host:?},{port}));print(json.dumps({{'ok':True,'errno':None}}))\nexcept OSError as e:\n print(json.dumps({{'ok':False,'errno':errno.errorcode.get(e.errno,str(e))}}))"
    )
}

/// The agent's id, generation and sandbox id from `fort agent get`.
pub fn ident(agent: &str) -> (String, u64, String) {
    let a = crate::world::world().json(&["agent", "get", agent]);
    let id = find_str(&a["agent"], &["id"]).or_else(|| find_str(&a, &["id"]));
    let g = &a.pointer("/agent/generation").unwrap_or(&a["generation"]);
    let generation = g
        .as_u64()
        .or_else(|| g.as_str()?.parse().ok())
        .expect("a generation");
    let sid = find_str(&a, &["sandbox_id", "sandboxId"]).expect("a live sandbox id");
    (id.expect("an agent id"), generation, sid)
}

/// One line of the tool server's log (`server.py`): method, tool, `x-fort-agent`.
#[derive(Debug, Clone)]
pub struct ToolLine {
    pub method: String,
    pub tool: String,
    pub agent: String,
}

/// Every request a tool server (`<project>-<server>`) logged at or after `since_ms`.
pub fn tool_log(project_server: &str, since_ms: u64) -> Vec<ToolLine> {
    let names = Command::new("docker")
        .args(["ps", "-a", "--format", "{{.Names}}"])
        .output()
        .expect("docker ps");
    assert!(names.status.success(), "docker ps failed");
    let prefix = format!("arc-tool-{project_server}-");
    let mut out = Vec::new();
    for c in String::from_utf8_lossy(&names.stdout)
        .lines()
        .filter(|n| n.starts_with(&prefix))
    {
        let logs = Command::new("docker")
            .args(["logs", c])
            .output()
            .expect("docker logs");
        assert!(logs.status.success(), "docker logs {c} failed");
        for line in String::from_utf8_lossy(&logs.stdout).lines() {
            let Ok(v) = serde_json::from_str::<Value>(line) else {
                continue;
            };
            if v["ts"].as_u64().unwrap_or(0) >= since_ms {
                let t = |k: &str| v[k].as_str().unwrap_or_default().to_owned();
                out.push(ToolLine {
                    method: t("method"),
                    tool: t("tool"),
                    agent: t("agent"),
                });
            }
        }
    }
    out
}

/// How many `tools/call`s of `tool` from agent id `agent` reached `sec-tools` since `since_ms`.
pub fn forwarded(since_ms: u64, agent: &str, tool: &str) -> usize {
    tool_log("sec-sec-tools", since_ms)
        .iter()
        .filter(|l| l.method == "tools/call" && l.agent == agent && l.tool == tool)
        .count()
}

/// Milliseconds since the epoch.
pub fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}
