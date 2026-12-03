//! The egress guard (ARC-006): an nftables table `inet fort_e2e` that logs and rejects any new
//! outbound connection from a Fort-side source unless the destination is allowed, and
//! rewrites every guarded DNS query to the harness stub. The ruleset text is pure and
//! snapshot-tested; applying it needs root on a disposable machine (`host::place`).
//!
//! The filter chains run at priority 10, after Fort's own firewall (`fort-firewall.service`,
//! priority below −10): a packet Fort drops never counts as egress.
//!
//! The guarded sources are matched in three ways:
//! - host processes by cgroup v2 (level 2, `/system.slice/<unit>`), through the named set
//!   `guarded_cgroups`, which systemd fills (`NFTSet=` on each unit, on the prefix drop-in for
//!   `docker-<id>.scope` and on every transient CLI service);
//! - the uids `65534`, `fort` and `openshell` (the supervisors in the host network namespace
//!   run as `nobody`, L-A4), through `guarded_uids`;
//! - containers on any bridge, in the forward hook, by input interface kind.

use std::io::Write as _;
use std::net::Ipv4Addr;
use std::path::Path;
use std::process::{Command, Stdio};

use fort_e2e::bounded;

use super::teardown::{self, Runner, Step, run_steps};
use crate::cmd;
use crate::report::{Result, XtaskError};

/// The nftables table.
pub const TABLE: &str = "fort_e2e";
/// The kernel log prefix of a refused connection.
pub const PREFIX: &str = "fort-e2e-deny ";
/// The set systemd fills with the guarded units' cgroup IDs, and the sockets a guarded
/// process must not reach (shared with the harness's guarded CLI calls).
pub use fort_e2e::cli::{CGROUP_SET, HIDDEN_PATHS};
/// Fort's three units: guarded for their whole life, and cut off from the system resolver.
pub const FORT_UNITS: &[&str] = &[
    "fortd.service",
    "openshell-gateway.service",
    "fort-firewall.service",
];
/// The container runtime's two units: guarded for their whole life, but with no
/// `InaccessiblePaths=`. That setting gives a unit its own mount namespace, and dockerd mounts
/// each container's root filesystem inside its own: containerd's runc, in another namespace,
/// then fails with `stat /usr/bin/bash: no such file or directory` (seen on systemd 255 and
/// Docker 28, M18a's first Linux run). Their DNS still goes to port 53, which the guard
/// rewrites to the stub.
pub const RUNTIME_UNITS: &[&str] = &["docker.service", "containerd.service"];
/// Every guarded unit.
pub const UNITS: &[&str] = &[
    "fortd.service",
    "openshell-gateway.service",
    "fort-firewall.service",
    "docker.service",
    "containerd.service",
];

/// What the guard lets through.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Allow {
    /// The registries' addresses, resolved before the guard goes up.
    pub registries: Vec<Ipv4Addr>,
    /// The stub on the host, for guarded host processes.
    pub stub_host: Ipv4Addr,
    /// The stub in the bridges' namespace.
    pub stub_ns: Ipv4Addr,
    /// Internal destinations: docker0's network and the `fort-tools` subnet. Traffic between
    /// Fort's own parts is not egress.
    pub internal: Vec<String>,
}

/// Fort's `fort-tools` network (design/11 §2.3 `tools_subnet`).
pub const TOOLS_SUBNET: &str = "172.30.0.0/24";

/// The table and the two sets systemd fills. systemd inserts into a set only when a unit
/// starts and only if the set exists, so this runs first, with no filtering rules.
pub fn sets_text() -> String {
    format!(
        "table inet {TABLE} {{\n  set guarded_cgroups {{ type cgroupsv2; }}\n  \
         set guarded_uids {{ type uid; elements = {{ 65534 }} }}\n}}\n"
    )
}

fn elements(addrs: &[Ipv4Addr]) -> String {
    let list: Vec<String> = addrs.iter().map(ToString::to_string).collect();
    if list.is_empty() {
        String::new()
    } else {
        format!(" elements = {{ {} }}", list.join(", "))
    }
}

/// The filtering rules, loaded after the self-test's preparation.
pub fn chains_text(allow: &Allow) -> String {
    let Allow {
        registries,
        stub_host,
        stub_ns,
        internal,
    } = allow;
    let internal = if internal.is_empty() {
        String::new()
    } else {
        format!("    ip daddr {{ {} }} accept\n", internal.join(", "))
    };
    format!(
        "table inet {TABLE} {{
  set allowed4 {{ type ipv4_addr;{elements} }}
  set allowed_dyn4 {{ type ipv4_addr; flags interval; }}
  chain guarded {{
    ip daddr 127.0.0.0/8 accept
    ip6 daddr ::1 accept
    ct state established,related accept
{internal}    ip daddr {{ {stub_host}, {stub_ns} }} meta l4proto {{ tcp, udp }} th dport 53 accept
    ip daddr @allowed4 accept
    ip daddr @allowed_dyn4 accept
    log prefix \"{PREFIX}\" flags all
    reject
  }}
  chain bridged {{
    ct state established,related accept
{internal}    ip daddr {stub_ns} meta l4proto {{ tcp, udp }} th dport 53 accept
    ip daddr @allowed4 accept
    ip daddr @allowed_dyn4 accept
    log prefix \"{PREFIX}\" flags all
    reject
  }}
  chain output {{
    type filter hook output priority 10; policy accept;
    socket cgroupv2 level 2 @guarded_cgroups goto guarded
    meta skuid @guarded_uids goto guarded
  }}
  chain forward {{
    type filter hook forward priority 10; policy accept;
    meta iifkind \"bridge\" goto bridged
  }}
  chain dns_out {{
    type nat hook output priority -100; policy accept;
    socket cgroupv2 level 2 @guarded_cgroups meta l4proto {{ tcp, udp }} th dport 53 dnat ip to {stub_host}:53
    meta skuid @guarded_uids meta l4proto {{ tcp, udp }} th dport 53 dnat ip to {stub_host}:53
  }}
  chain dns_bridge {{
    type nat hook prerouting priority -100; policy accept;
    meta iifkind \"bridge\" meta l4proto {{ tcp, udp }} th dport 53 dnat ip to {stub_ns}:53
  }}
  chain dns_masq {{
    type nat hook postrouting priority 100; policy accept;
    ip saddr {stub_ns} masquerade
  }}
}}
",
        elements = elements(registries),
    )
}

/// The whole ruleset, as it stands once active.
pub fn ruleset(allow: &Allow) -> String {
    format!("{}{}", sets_text(), chains_text(allow))
}

/// A runtime drop-in for one of Fort's units: cgroup ID into the guarded set, resolver out of
/// reach.
pub fn unit_dropin() -> String {
    format!("[Service]\nNFTSet={CGROUP_SET}\nInaccessiblePaths={HIDDEN_PATHS}\n")
}

/// The drop-in for `docker.service` and `containerd.service`: the guarded set only (see
/// [`RUNTIME_UNITS`]).
pub fn runtime_dropin() -> String {
    format!("[Service]\nNFTSet={CGROUP_SET}\n")
}

/// The prefix drop-in for every `docker-<id>.scope`, including those created later.
pub fn scope_dropin() -> String {
    format!("[Scope]\nNFTSet={CGROUP_SET}\n")
}

/// Writes the drop-ins under `systemd_dir` (`/run/systemd/system`): runtime files, not
/// rendered config, so Fort's drift check never sees them.
pub fn write_dropins(systemd_dir: &Path) -> Result<()> {
    let put = |dir: String, body: String| -> Result<()> {
        let dir = systemd_dir.join(dir);
        std::fs::create_dir_all(&dir).map_err(crate::report::XtaskError::io(&dir))?;
        let file = dir.join("fort-e2e.conf");
        std::fs::write(&file, body).map_err(crate::report::XtaskError::io(&file))
    };
    for unit in FORT_UNITS {
        put(format!("{unit}.d"), unit_dropin())?;
    }
    for unit in RUNTIME_UNITS {
        put(format!("{unit}.d"), runtime_dropin())?;
    }
    put("docker-.scope.d".to_owned(), scope_dropin())
}

/// Removes what [`write_dropins`] wrote.
pub fn remove_dropins(systemd_dir: &Path) {
    let dirs = UNITS
        .iter()
        .map(|u| format!("{u}.d"))
        .chain(["docker-.scope.d".to_owned()]);
    for dir in dirs {
        let _ = std::fs::remove_file(systemd_dir.join(dir).join("fort-e2e.conf"));
    }
}

fn nft_script(script: &str) -> Result<()> {
    let mut child = Command::new("nft")
        .args(["-f", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| XtaskError::E2e(format!("nft: {e}")))?;
    if let Some(stdin) = child.stdin.as_mut() {
        stdin
            .write_all(script.as_bytes())
            .map_err(|e| XtaskError::E2e(format!("nft: {e}")))?;
    }
    let out = child
        .wait_with_output()
        .map_err(|e| XtaskError::E2e(format!("nft: {e}")))?;
    if out.status.success() {
        Ok(())
    } else {
        Err(XtaskError::E2e(format!(
            "nft rejected the ruleset: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        )))
    }
}

/// Creates the table and its sets, with no filtering rules yet.
pub fn create_sets() -> Result<()> {
    teardown::stalls_to_error(&remove())?;
    nft_script(&sets_text())
}

/// Loads the filtering rules into the existing table (its sets keep their elements).
pub fn activate(allow: &Allow) -> Result<()> {
    nft_script(&chains_text(allow))
}

/// Adds uids to the guarded set, once `fort up` has created the accounts.
pub fn add_uids(uids: &[u32]) -> Result<()> {
    let list: Vec<String> = uids.iter().map(ToString::to_string).collect();
    let mut command = Command::new("nft");
    command.args(["add", "element", "inet", TABLE, "guarded_uids"]);
    command.arg(format!("{{ {} }}", list.join(", ")));
    cmd::stdout(&mut command).map(drop)
}

/// Lets one test allow an address or range (`198.18.0.0/15`, say) until it calls [`disallow`].
pub fn allow(cidr: &str) -> Result<()> {
    dynamic("add", cidr)
}

/// Removes what [`allow`] added.
pub fn disallow(cidr: &str) -> Result<()> {
    dynamic("delete", cidr)
}

fn dynamic(verb: &str, cidr: &str) -> Result<()> {
    let mut command = Command::new("nft");
    command.args([verb, "element", "inet", TABLE, "allowed_dyn4"]);
    command.arg(format!("{{ {cidr} }}"));
    cmd::stdout(&mut command).map(drop)
}

/// The command that deletes the table (30 s); a table that is not there is fine.
pub fn remove_steps() -> Vec<Step> {
    vec![Step::new(&["nft", "delete", "table", "inet", TABLE], 30)]
}

/// [`remove`] through `run`: the stalls, one line each.
#[must_use]
pub fn remove_with(run: &Runner<'_>) -> Vec<String> {
    run_steps(&remove_steps(), run)
}

/// Deletes the table, with a time limit: the stalls, one line each.
#[must_use]
pub fn remove() -> Vec<String> {
    remove_with(&teardown::real())
}

/// A line if the table is still there (so the guard is still up), the check stalled, or the
/// guard's state is unknown; `None` only on positive evidence that the table is gone: `nft`
/// exited with a status and said, for this table, that it does not exist. Any other exit
/// (a permission error, a netlink failure, a signal) or a check that could not run is "guard
/// state unknown", which fails the run and names the manual removal.
#[must_use]
pub fn table_still_present(run: &Runner<'_>) -> Option<String> {
    let check = Step::new(&["nft", "list", "table", "inet", TABLE], 30);
    let hand = format!("nft delete table inet {TABLE}");
    let unknown = |why: String| format!("guard state unknown: {why}; by hand: {hand}");
    match run(&check) {
        Ok(out) if out.status.success() => Some(format!(
            "the guard is still up: table inet {TABLE} exists; by hand: {hand}"
        )),
        Ok(out) => {
            let said = String::from_utf8_lossy(&out.stderr);
            let gone = out.status.code().is_some()
                && said.contains(TABLE)
                && (said.contains("No such file or directory") || said.contains("does not exist"));
            (!gone).then(|| {
                unknown(format!(
                    "`{}` exited {:?}: {}",
                    check.hand,
                    out.status.code(),
                    said.trim()
                ))
            })
        }
        Err(e) if bounded::stalled(&e) => Some(format!("{e}; by hand: {}", check.hand)),
        Err(e) => Some(unknown(format!("`{}` could not run: {e}", check.hand))),
    }
}

#[cfg(test)]
#[path = "guard_tests.rs"]
mod tests;
