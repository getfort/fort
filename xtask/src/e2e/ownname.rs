//! The machine's own host names as fixed DNS answers (SPA-681, coordinator decision #8 B on #432).
//! On GitHub's AWS-hosted runners, the OpenShell supervisor (host network, the host's hostname)
//! looks up the machine's own name over DNS. A host's own name is not egress anywhere, so on every
//! run exactly the names `hostname` and `hostname -f` print get a fixed answer at loopback
//! `127.0.1.1` (Ubuntu's own address for them): no wildcard, no suffix match. A fixed answer is
//! never forwarded and never an allow, and it is recorded apart (`fixed_answers.jsonl`). Loopback
//! is the only place the guard lets a connection to it go; one to the machine's real address is
//! still a violation, and so is every other name the stub sees.

use std::fmt::Write as _;
use std::process::Command;

use fort_e2e::dns::Allow;

use crate::cmd;
use crate::report::Result;

/// The address the machine's own names resolve to (`/etc/hosts` convention on Ubuntu).
pub const LOOPBACK: &str = "127.0.1.1";

/// The machine's own names (`hostname`, `hostname -f`) as they print them at run time,
/// lowercased, without a trailing dot, each once. `hostname -f` failing leaves the short name.
pub fn own_names() -> Result<Vec<String>> {
    let short = cmd::stdout(&mut Command::new("hostname"))?;
    let full = cmd::stdout(Command::new("hostname").arg("-f")).unwrap_or_default();
    Ok(distinct([short, full]))
}

fn distinct(names: impl IntoIterator<Item = String>) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for n in names {
        let n = n.trim().trim_end_matches('.').to_ascii_lowercase();
        if !n.is_empty() && !n.contains(char::is_whitespace) && !out.contains(&n) {
            out.push(n);
        }
    }
    out
}

/// `text` (a suite's declared fixed answers, maybe empty) with a `<name> 127.0.1.1` line for
/// each of `own` that it does not already declare and the allowlist does not permit.
pub fn with_own_names(text: &str, own: &[String], allow: &Allow) -> String {
    let declared: Vec<String> = text
        .lines()
        .map(|l| l.split('#').next().unwrap_or_default().trim())
        .filter_map(|l| l.split_whitespace().next())
        .map(|n| n.trim_end_matches('.').to_ascii_lowercase())
        .collect();
    let mut out = text.to_owned();
    if !out.is_empty() && !out.ends_with('\n') {
        out.push('\n');
    }
    for name in own {
        if !declared.contains(name) && !allow.permits(name) {
            let _ = writeln!(out, "{name} {LOOPBACK} {}", fort_e2e::fixed::OWN_NAME);
        }
    }
    out
}

#[cfg(test)]
#[path = "ownname_tests.rs"]
mod tests;
