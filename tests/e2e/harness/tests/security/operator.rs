//! The human seats, through the fake IdP's device flow (impl-plan §2): the approver, bound
//! `approver` in project `sec`, who decides asks with a real step-up; and the operator MCP
//! (`fort mcp`) the operator's LLM would use, which must never complete an approval itself.

use std::io::{BufRead as _, BufReader, Write as _};
use std::process::{Child, Command, Output, Stdio};

use fort_e2e::apply::{device_flow, first_str};
use fort_e2e::cli::Cli;
use fort_e2e::install::login_argv;
use fort_testkit::idp::FakeIdp;
use serde_json::{Value, json};

use crate::world::{PROJECT, world};

/// The approver's OS user and IdP subject.
pub const APPROVER: &str = "approver";
const PIN: &str = "/root/.config/fort/credentials/local.json";

/// Signs the approver in and binds them `approver` in `sec` (called once, by `World`).
pub fn sign_in(cli: &Cli, fort: &str, idp: &FakeIdp) {
    let _ = Command::new("useradd")
        .args(["--create-home", "--shell", "/bin/bash", APPROVER])
        .output();
    let pin: Value =
        serde_json::from_str(&std::fs::read_to_string(PIN).expect("CLI pin")).expect("pin");
    let fp = first_str(&pin, "ca_fingerprint").expect("pinned CA fingerprint");
    let mut login = login_argv(APPROVER, fort);
    login.extend(["--no-browser", "--ca-fingerprint", fp].map(str::to_owned));
    device_flow(cli, &login, &|c| idp.approve(c, APPROVER)).expect("approver login");
    let id = principal(cli, fort, APPROVER);
    let scope = format!("project:{PROJECT}");
    let out = cli
        .fort(
            fort,
            &["role", "bind", "approver", "--user", &id, "--scope", &scope],
        )
        .expect("role bind");
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
}

fn principal(cli: &Cli, fort: &str, user: &str) -> String {
    let who = cli
        .run(&["sudo", "-u", user, fort, "whoami", "--json"].map(str::to_owned))
        .expect("whoami");
    let v: Value = serde_json::from_slice(&who.stdout).expect("whoami json");
    first_str(&v["principal"], "id")
        .expect("a principal")
        .to_owned()
}

/// `fort approval approve <id>` as `user`, with the step-up completed at the IdP as `user`:
/// what it printed, or why it failed.
pub fn approve_as(user: &str, id: &str) -> Result<String, String> {
    let w = world();
    let argv: Vec<String> = ["sudo", "-u", user, &w.fort, "approval", "approve", id]
        .map(str::to_owned)
        .to_vec();
    device_flow(&w.cli, &argv, &|c| w.idp_approve(c, user))
}

/// `sudo -u <user> fort <args>`, guarded.
pub fn as_user(user: &str, args: &[&str]) -> Output {
    let w = world();
    let mut line: Vec<String> = ["sudo", "-u", user, &w.fort].map(str::to_owned).to_vec();
    line.extend(args.iter().map(|a| (*a).to_owned()));
    w.cli.run(&line).expect("run fort")
}

/// The approval's state (`APPROVAL_STATE_PENDING`, …).
pub fn state(id: &str) -> String {
    first_str(&world().json(&["approval", "get", id]), "state")
        .unwrap_or_default()
        .to_owned()
}

/// `fort mcp` as the approver, over stdio, until dropped.
pub struct OperatorMcp {
    child: Child,
    lines: std::io::Lines<BufReader<std::process::ChildStdout>>,
}

impl OperatorMcp {
    /// Starts it and completes the MCP handshake (no elicitation capability: a client that
    /// cannot show a prompt, as an LLM's tool loop).
    pub fn start() -> Self {
        let w = world();
        let line: Vec<String> = ["sudo", "-u", APPROVER, &w.fort, "mcp"]
            .map(str::to_owned)
            .to_vec();
        let command = w.cli.guarded(&line);
        let mut child = Command::new(&command[0])
            .args(&command[1..])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn fort mcp");
        let lines = BufReader::new(child.stdout.take().expect("stdout")).lines();
        let mut mcp = Self { child, lines };
        let init = json!({"protocolVersion": "2025-06-18", "capabilities": {},
                          "clientInfo": {"name": "fort-e2e-llm", "version": "1"}});
        mcp.request(1, "initialize", &init);
        mcp.send(&json!({"jsonrpc": "2.0", "method": "notifications/initialized"}));
        mcp
    }

    fn send(&mut self, msg: &Value) {
        let stdin = self.child.stdin.as_mut().expect("stdin");
        writeln!(stdin, "{msg}").expect("write to fort mcp");
    }

    /// One request; its response (`result` or `error`).
    pub fn request(&mut self, id: u64, method: &str, params: &Value) -> Value {
        self.send(&json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params}));
        for line in self.lines.by_ref().map_while(Result::ok) {
            let Ok(v) = serde_json::from_str::<Value>(&line) else {
                continue;
            };
            if v["id"] == id {
                return v;
            }
        }
        panic!("fort mcp closed before answering {method}")
    }

    /// `tools/call` of `tool`; the result's structured content (or its first text, parsed).
    pub fn call(&mut self, id: u64, tool: &str, args: &Value) -> Value {
        let v = self.request(id, "tools/call", &json!({"name": tool, "arguments": args}));
        let r = &v["result"];
        if r["structuredContent"].is_object() {
            return r["structuredContent"].clone();
        }
        let text = r
            .pointer("/content/0/text")
            .and_then(Value::as_str)
            .unwrap_or("");
        serde_json::from_str(text).unwrap_or(v)
    }
}

impl Drop for OperatorMcp {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}
