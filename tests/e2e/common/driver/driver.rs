//! The Rust side of the shared driver agent (M18b; M18d reuses it): script format version 1,
//! and the report `driver.py` prints. A suite includes it with
//! `#[path = "../common/driver/driver.rs"] mod driver;` and passes its own way to exec in a
//! sandbox, so this file depends on no suite.

#![allow(dead_code)]

use serde_json::{Value, json};

/// The image's interpreter and the driver.
pub const PYTHON: &str = "/usr/local/bin/python3.12";
/// The driver in the image.
pub const DRIVER: &str = "/app/driver.py";

/// A call's outcome, as the driver classifies it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    Allowed,
    Denied,
    Ask,
    Error,
}

impl Outcome {
    fn parse(s: &str) -> Result<Self, String> {
        match s {
            "allowed" => Ok(Self::Allowed),
            "denied" => Ok(Self::Denied),
            "ask" => Ok(Self::Ask),
            "error" => Ok(Self::Error),
            other => Err(format!("unknown outcome {other:?}")),
        }
    }
}

/// One call's result.
#[derive(Debug, Clone)]
pub struct CallResult {
    pub seq: i64,
    pub label: String,
    pub rep: u64,
    pub method: String,
    pub tool: Option<String>,
    pub wall_ms: u64,
    pub http_status: Option<u16>,
    pub outcome: Outcome,
    pub reason_code: Option<String>,
    pub approval_id: Option<String>,
    /// `{code, message, data}` when there was one.
    pub jsonrpc_error: Option<Value>,
    /// `{kind, errno, detail}` for an `error` outcome.
    pub error: Option<Value>,
}

/// What `driver.py run` and `report` print.
#[derive(Debug, Clone)]
pub struct Report {
    pub run_id: String,
    pub script: String,
    pub started_wall_ms: u64,
    pub results: Vec<CallResult>,
    /// Set when the script was refused (`script_invalid`) before anything was sent.
    pub error: Option<Value>,
}

fn text(v: &Value, key: &str) -> Option<String> {
    v.get(key).and_then(Value::as_str).map(str::to_owned)
}

fn present(v: &Value, key: &str) -> Option<Value> {
    v.get(key).filter(|x| !x.is_null()).cloned()
}

impl Report {
    /// Parses one report; an unknown outcome is an error.
    pub fn parse(json_text: &str) -> Result<Self, String> {
        let v: Value =
            serde_json::from_str(json_text.trim()).map_err(|e| format!("driver report: {e}"))?;
        let results = v
            .get("results")
            .and_then(Value::as_array)
            .ok_or("driver report: no results")?
            .iter()
            .map(|r| {
                let outcome =
                    Outcome::parse(r.get("outcome").and_then(Value::as_str).unwrap_or_default())?;
                Ok(CallResult {
                    seq: r.get("seq").and_then(Value::as_i64).unwrap_or_default(),
                    label: text(r, "label").unwrap_or_default(),
                    rep: r.get("rep").and_then(Value::as_u64).unwrap_or_default(),
                    method: text(r, "method").unwrap_or_default(),
                    tool: text(r, "tool"),
                    wall_ms: r.get("wall_ms").and_then(Value::as_u64).unwrap_or_default(),
                    http_status: r
                        .get("http_status")
                        .and_then(Value::as_u64)
                        .and_then(|s| u16::try_from(s).ok()),
                    outcome,
                    reason_code: text(r, "reason_code"),
                    approval_id: text(r, "approval_id"),
                    jsonrpc_error: present(r, "jsonrpc_error"),
                    error: present(r, "error"),
                })
            })
            .collect::<Result<Vec<_>, String>>()?;
        Ok(Self {
            run_id: text(&v, "run_id").unwrap_or_default(),
            script: text(&v, "script").unwrap_or_default(),
            started_wall_ms: v
                .get("started_wall_ms")
                .and_then(Value::as_u64)
                .unwrap_or_default(),
            results,
            error: present(&v, "error"),
        })
    }

    /// The results of the step labelled `label`.
    pub fn labelled(&self, label: &str) -> Vec<&CallResult> {
        self.results.iter().filter(|r| r.label == label).collect()
    }

    /// The one result labelled `label`.
    pub fn one(&self, label: &str) -> Result<&CallResult, String> {
        match self.labelled(label).as_slice() {
            [one] => Ok(one),
            other => Err(format!(
                "{} results labelled {label} in {}",
                other.len(),
                self.run_id
            )),
        }
    }
}

/// A script, format version 1 (the plan's "Script format, version 1").
#[derive(Debug, Clone)]
pub struct Script {
    doc: Value,
}

impl Script {
    /// A script against `server` with the default session (initialised, session id kept).
    pub fn new(server: &str) -> Self {
        Self {
            doc: json!({"version": 1, "run_id": "${run_id}", "server": server, "steps": []}),
        }
    }

    /// A script from a fixture file's text.
    pub fn from_json(text: &str) -> Result<Self, String> {
        let doc: Value = serde_json::from_str(text).map_err(|e| format!("driver script: {e}"))?;
        if doc.get("version") != Some(&json!(1)) {
            return Err("driver script: not format version 1".to_owned());
        }
        Ok(Self { doc })
    }

    /// No `initialize` before the steps.
    pub fn without_session(mut self) -> Self {
        self.doc["session"] = json!({"initialize": false});
        self
    }

    /// Adds a step (`call`, `rpc`, `batch` or a wait, with its modifiers).
    pub fn step(mut self, step: Value) -> Self {
        if let Some(steps) = self.doc["steps"].as_array_mut() {
            steps.push(step);
        }
        self
    }

    /// `tools/call` of `tool` with `args`, labelled.
    pub fn call(self, label: &str, tool: &str, args: &Value) -> Self {
        self.step(json!({"label": label, "call": tool, "args": args}))
    }

    /// The script as the driver reads it.
    pub fn to_json(&self) -> String {
        self.doc.to_string()
    }

    /// `driver.py run --json <script> --set k=v…`: the argv to exec in the sandbox.
    pub fn argv(&self, sets: &[(&str, &str)]) -> Vec<String> {
        let mut argv = vec![
            PYTHON.to_owned(),
            "-I".to_owned(),
            DRIVER.to_owned(),
            "run".to_owned(),
        ];
        argv.extend(["--json".to_owned(), self.to_json()]);
        for (k, v) in sets {
            argv.extend(["--set".to_owned(), format!("{k}={v}")]);
        }
        argv
    }
}

/// `driver.py report <run_id>`: the argv to exec.
pub fn report_argv(run_id: &str) -> Vec<String> {
    [PYTHON, "-I", DRIVER, "report", run_id]
        .map(str::to_owned)
        .to_vec()
}

/// Runs `script` through `exec` (which runs an argv in the driver's sandbox and returns its
/// stdout) and parses the report. A refused script is an error, never an empty pass.
pub fn run(
    exec: impl FnOnce(&[String]) -> Result<String, String>,
    script: &Script,
    sets: &[(&str, &str)],
) -> Result<Report, String> {
    let out = exec(&script.argv(sets))?;
    let line = out
        .lines()
        .rev()
        .find(|l| l.trim_start().starts_with('{'))
        .ok_or("the driver printed no report")?;
    let report = Report::parse(line)?;
    match &report.error {
        // A refused script or a run the driver stopped (a signal that never came).
        Some(e) => Err(format!("the driver did not complete the script: {e}")),
        None => Ok(report),
    }
}

#[cfg(test)]
#[path = "driver_tests.rs"]
mod tests;
