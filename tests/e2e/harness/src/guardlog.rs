//! What the egress guard records (ARC-006): kernel log lines with the prefix `fort-e2e-deny `
//! for a refused connection, and the DNS stub's `violations.jsonl` for a refused name.

use std::collections::BTreeMap;
use std::io;
use std::path::Path;

/// The `log prefix` of a refused connection.
pub const PREFIX: &str = "fort-e2e-deny ";

/// One refused connection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Violation {
    /// The source address.
    pub src: String,
    /// The destination address.
    pub dst: String,
    /// The destination port, for TCP and UDP.
    pub dport: Option<u16>,
    /// `TCP`, `UDP`, `ICMP`, …
    pub proto: String,
    /// The socket owner's uid, when the hook knows it (output).
    pub uid: Option<u32>,
    /// The interface it arrived on, when there is one (forward).
    pub iif: Option<String>,
}

/// A kernel line with the guard's prefix; any other line is `None`.
pub fn parse(line: &str) -> Option<Violation> {
    let rest = line.get(line.find(PREFIX)? + PREFIX.len()..)?;
    let fields: BTreeMap<&str, &str> = rest
        .split_whitespace()
        .filter_map(|t| t.split_once('='))
        .collect();
    let text = |key: &str| fields.get(key).map(|v| (*v).to_owned());
    Some(Violation {
        src: text("SRC")?,
        dst: text("DST")?,
        dport: fields.get("DPT").and_then(|v| v.parse().ok()),
        proto: text("PROTO").unwrap_or_default(),
        uid: fields.get("UID").and_then(|v| v.parse().ok()),
        iif: text("IN").filter(|v| !v.is_empty()),
    })
}

/// Every refused connection in kernel log text.
pub fn kernel_violations(text: &str) -> Vec<Violation> {
    text.lines().filter_map(parse).collect()
}

/// One refused name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsViolation {
    /// When, in Unix milliseconds.
    pub ts: u64,
    /// The name asked.
    pub name: String,
    /// The asker.
    pub client: String,
}

/// Every refused name in the stub's `violations.jsonl` text; a line that is not a record is
/// itself reported (name `<unreadable>`), so damage to the log never hides a violation.
pub fn dns_violations(text: &str) -> Vec<DnsViolation> {
    text.lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| {
            let v: serde_json::Value = serde_json::from_str(l).unwrap_or_default();
            let get = |k: &str| {
                v.get(k)
                    .and_then(serde_json::Value::as_str)
                    .map(str::to_owned)
            };
            DnsViolation {
                ts: v
                    .get("ts")
                    .and_then(serde_json::Value::as_u64)
                    .unwrap_or_default(),
                name: get("name").unwrap_or_else(|| "<unreadable>".to_owned()),
                client: get("client").unwrap_or_default(),
            }
        })
        .collect()
}

/// Everything the guard recorded in a run directory (`guard.log`, `dns/violations.jsonl`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Seen {
    /// Refused connections.
    pub connections: Vec<Violation>,
    /// Refused names.
    pub names: Vec<DnsViolation>,
}

fn read_or_empty(path: &Path) -> io::Result<String> {
    match std::fs::read_to_string(path) {
        Ok(text) => Ok(text),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(String::new()),
        Err(e) => Err(e),
    }
}

/// Reads both sources from `run_dir`.
pub fn violations(run_dir: &Path) -> io::Result<Seen> {
    Ok(Seen {
        connections: kernel_violations(&read_or_empty(&run_dir.join("guard.log"))?),
        names: dns_violations(&read_or_empty(&run_dir.join("dns/violations.jsonl"))?),
    })
}

#[cfg(test)]
#[path = "guardlog_tests.rs"]
mod tests;
