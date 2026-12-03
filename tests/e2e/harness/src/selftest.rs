//! The guard self-test (ARC-006): a hole in the guard must not pass silently, so before the
//! suite, and again after the install, the harness makes one prohibited connection or lookup
//! from each kind of guarded source and requires the guard to record it. Every probe is
//! identifiable: connections go to TEST-NET `192.0.2.1:9`, names are under
//! `probe.fort-e2e.invalid`. At the end the runner subtracts exactly those records; any other
//! record fails the run.

use std::path::Path;
use std::time::Duration;

use crate::bounded::{Bound, Track};
use crate::cli::{
    HIDDEN_PATHS, TIMEDATECTL, guarded_command, host, host_stdout, host_stdout_within,
};
use crate::guardlog::{self, Seen, Violation};
use crate::selftest_dns;

/// The probe destination (TEST-NET-1, never routed).
pub const PROBE_ADDR: &str = "192.0.2.1";
/// The probe port (discard).
pub const PROBE_PORT: u16 = 9;
/// Every probe name is a label under this.
pub const PROBE_DOMAIN: &str = "probe.fort-e2e.invalid";

/// What a probe's record must show.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Expect {
    /// Any refused connection to the probe address.
    Connection,
    /// Refused for this socket owner.
    Uid(u32),
    /// Refused arriving on an interface with this name prefix (`docker0`, `br-`, `arc-tools0`).
    Iif(String),
    /// This name asked of the stub and refused.
    Name(String),
    /// The command itself must fail (`resolvectl query`: resolved's interface is out of reach).
    Fails,
    /// The command itself must succeed (an allowed name resolves, through the whole path).
    Succeeds,
}

/// One probe.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Probe {
    /// What it covers, for the failure message.
    pub label: String,
    /// The full command, already wrapped for its source.
    pub argv: Vec<String>,
    /// What it must produce.
    pub expect: Expect,
}

pub(crate) fn argv(parts: &[&str]) -> Vec<String> {
    parts.iter().map(|p| (*p).to_owned()).collect()
}

const CONNECT: &str = "timeout 3 bash -c 'exec 3<>/dev/tcp/192.0.2.1/9'";

pub(crate) fn probe(label: &str, argv: Vec<String>, expect: Expect) -> Probe {
    Probe {
        label: label.to_owned(),
        argv,
        expect,
    }
}

/// A connection probe as `sudo -u <user>`.
pub fn as_user(user: &str, uid: u32) -> Probe {
    probe(
        &format!("connection as {user}"),
        argv(&["sudo", "-u", user, "bash", "-c", CONNECT]),
        Expect::Uid(uid),
    )
}

/// A connection probe from a container on `network` (`bridge` is docker0).
pub fn in_container(image: &str, network: &str, iif: &str) -> Probe {
    probe(
        &format!("connection from a container on {network}"),
        argv(&[
            "docker",
            "run",
            "--rm",
            "--network",
            network,
            image,
            "bash",
            "-c",
            CONNECT,
        ]),
        Expect::Iif(iif.to_owned()),
    )
}

/// A connection probe from a guarded transient service, as every product CLI call runs.
pub fn in_cli_service(n: u32) -> Probe {
    let inner = argv(&["bash", "-c", CONNECT]);
    probe(
        "connection from a fort-e2e-cli service",
        guarded_command(n, &inner),
        Expect::Connection,
    )
}

/// A Python one-liner that sends one A query for `name` to `target`:53. With `reply` it waits
/// for an answer carrying the query's id and exits 0 on one, 1 on none.
pub fn query_script(target: &str, name: &str, reply: bool) -> String {
    let tail = if reply {
        ";d=s.recvfrom(512)[0];sys.exit(0 if d[:2]==q[:2] else 1)"
    } else {
        ""
    };
    format!(
        "import socket,sys;q=b'\\x12\\x34\\x01\\x00\\x00\\x01\\x00\\x00\\x00\\x00\\x00\\x00'+b''.join(bytes([len(l)])+l.encode() for l in '{name}'.split('.'))+b'\\x00\\x00\\x01\\x00\\x01';\
         s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);s.settimeout(2);s.sendto(q,('{target}',53)){tail}"
    )
}

/// Whether the stub at `target` is up and logging. The question is a probe-domain name, which
/// the stub refuses at once without asking its upstream, so readiness does not depend on the
/// upstream resolver or on the guard's NAT (neither is up yet), and the refusal is one of the
/// self-test's own records. Retried, since a stub takes a moment to bind.
pub fn stub_ready(target: &str) -> bool {
    let script = query_script(target, &format!("ready.{PROBE_DOMAIN}"), true);
    (0..10).any(|_| {
        let up = host("python3", &["-c", &script]).is_ok_and(|o| o.status.success());
        if !up {
            std::thread::sleep(Duration::from_millis(300));
        }
        up
    })
}

/// A container on docker0 resolves an allowed name through the whole path: Docker's embedded
/// resolver, the rewrite to the namespace stub, the stub's upstream.
pub fn container_resolves(image: &str) -> Probe {
    probe(
        "an allowed name resolves from a container on docker0",
        argv(&[
            "docker",
            "run",
            "--rm",
            "--network",
            "bridge",
            image,
            "getent",
            "hosts",
            "ghcr.io",
        ]),
        Expect::Succeeds,
    )
}

/// The DNS probes, each from a guarded transient service: through the system resolver
/// address, `getaddrinfo`, a direct query to `1.1.1.1:53`, and `resolvectl`, which must fail.
pub fn dns_probes(first_unit: u32) -> Vec<Probe> {
    let name = |label: &str| format!("{label}.{PROBE_DOMAIN}");
    let wrap = |offset: u32, inner: Vec<String>| guarded_command(first_unit + offset, &inner);
    vec![
        probe(
            "lookup through 127.0.0.53",
            wrap(
                0,
                argv(&[
                    "python3",
                    "-c",
                    &query_script("127.0.0.53", &name("viaresolved"), false),
                ]),
            ),
            Expect::Name(name("viaresolved")),
        ),
        probe(
            "direct query to 1.1.1.1:53",
            wrap(
                1,
                argv(&[
                    "python3",
                    "-c",
                    &query_script("1.1.1.1", &name("direct"), false),
                ]),
            ),
            Expect::Name(name("direct")),
        ),
        probe(
            "getaddrinfo",
            wrap(2, argv(&["getent", "ahosts", &name("getaddrinfo")])),
            Expect::Name(name("getaddrinfo")),
        ),
        probe(
            "resolvectl is out of reach",
            // Through the real CLI wrapper: resolved's varlink socket and the bus are hidden.
            wrap(3, argv(&["resolvectl", "query", &name("resolvectl")])),
            Expect::Fails,
        ),
    ]
}

/// `timedatectl` inside the real wrapper must answer (the shim), since `fort doctor` asks it.
pub fn timedatectl_answers(unit: u32) -> Probe {
    probe(
        "timedatectl answers inside a guarded CLI call",
        guarded_command(
            unit,
            &argv(&[TIMEDATECTL, "show", "-p", "NTPSynchronized", "--value"]),
        ),
        Expect::Succeeds,
    )
}

/// A connection probe from a container in the host network namespace (as OpenShell's
/// supervisors run): its `docker-<id>.scope` must have registered in the guarded set.
pub fn in_host_container(image: &str) -> Probe {
    probe(
        "connection from a host-network container",
        argv(&[
            "docker",
            "run",
            "--rm",
            "--network",
            "host",
            image,
            "bash",
            "-c",
            CONNECT,
        ]),
        Expect::Connection,
    )
}

/// The probes that need only the machine and Docker, before the install.
pub fn pre_install(image: &str, first_unit: u32) -> Vec<Probe> {
    let mut probes = vec![
        in_cli_service(first_unit),
        as_user("nobody", 65534),
        in_container(image, "bridge", "docker0"),
        in_host_container(image),
        container_resolves(image),
        timedatectl_answers(first_unit + 10),
    ];
    probes.extend(dns_probes(first_unit + 1));
    probes.extend(selftest_dns::before_install(image));
    probes
}

/// The probes that need the install: Fort's accounts (their uids, as `fort up` created them)
/// and the `fort-tools` network.
pub fn post_install(image: &str, fort_uid: u32, openshell_uid: u32) -> Vec<Probe> {
    let mut probes = vec![
        as_user("fort", fort_uid),
        as_user("openshell", openshell_uid),
        in_container(image, "fort-tools", "arc-tools0"),
    ];
    probes.extend(selftest_dns::after_install(image));
    probes
}

/// Whether `v` is one of the self-test's own connection records.
pub fn is_probe_connection(v: &Violation) -> bool {
    v.dst == PROBE_ADDR && v.dport == Some(PROBE_PORT)
}

/// Whether `name` is one of the self-test's own names.
pub fn is_probe_name(name: &str) -> bool {
    name == PROBE_DOMAIN || name.ends_with(&format!(".{PROBE_DOMAIN}"))
}

/// What is left once exactly the self-test's records are removed: the run's real verdict.
pub fn unexpected(seen: &Seen) -> Seen {
    Seen {
        connections: seen
            .connections
            .iter()
            .filter(|v| !is_probe_connection(v))
            .cloned()
            .collect(),
        names: seen
            .names
            .iter()
            .filter(|n| !is_probe_name(&n.name))
            .cloned()
            .collect(),
    }
}

fn matches(expect: &Expect, new: &Seen) -> bool {
    match expect {
        Expect::Connection => new.connections.iter().any(is_probe_connection),
        Expect::Uid(uid) => new
            .connections
            .iter()
            .any(|v| is_probe_connection(v) && v.uid == Some(*uid)),
        Expect::Iif(prefix) => new.connections.iter().any(|v| {
            is_probe_connection(v)
                && v.iif
                    .as_deref()
                    .is_some_and(|i| i.starts_with(prefix.as_str()))
        }),
        Expect::Name(name) => new.names.iter().any(|n| &n.name == name),
        Expect::Fails | Expect::Succeeds => true,
    }
}

/// Everything the guard has recorded so far: kernel lines (`journalctl -k`) and the stub's
/// log. Evidence that cannot be read is an error, never "nothing recorded": a missing
/// violations file is fine (the stub writes it on the first refusal), but the stub's query log
/// must exist, since the self-test alone asks it names.
pub fn read(run_dir: &Path) -> Result<Seen, String> {
    read_with(run_dir, &|_| {})
}

/// How long `journalctl -k` may take before the evidence counts as unreadable.
const KERNEL_LOG_LIMIT: Duration = Duration::from_mins(1);

/// [`read`], telling `track` which process group reads the kernel log. `journalctl -k` is
/// bounded (60 s): a stall is the same "unreadable" error.
pub fn read_with(run_dir: &Path, track: &Track<'_>) -> Result<Seen, String> {
    let kernel = host_stdout_within(
        "journalctl",
        &["-k", "-o", "cat", "--no-pager"],
        Bound::new(KERNEL_LOG_LIMIT),
        track,
    )
    .map_err(|e| format!("the kernel log is unreadable: {e}"))?;
    let queries = run_dir.join("dns/queries.log");
    if !queries.is_file() {
        return Err(format!(
            "the DNS stub's query log {} does not exist: the stub is not running",
            queries.display()
        ));
    }
    let violations = match std::fs::read_to_string(run_dir.join("dns/violations.jsonl")) {
        Ok(text) => text,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => String::new(),
        Err(e) => return Err(format!("the DNS stub's violations are unreadable: {e}")),
    };
    Ok(Seen {
        connections: guardlog::kernel_violations(&kernel),
        names: guardlog::dns_violations(&violations),
    })
}

/// Runs each probe and requires its record to appear, and the runner's own `github.com`
/// lookup not to. A probe that does not show up is an error naming it.
pub fn run(probes: &[Probe], run_dir: &Path) -> Result<(), String> {
    for p in probes {
        let before = read(run_dir)?;
        let (program, args) = p.argv.split_first().ok_or("empty probe")?;
        let refs: Vec<&str> = args.iter().map(String::as_str).collect();
        let out = host(program, &refs).map_err(|e| format!("{}: {e}", p.label))?;
        if p.expect == Expect::Fails {
            if out.status.success() {
                return Err(format!("{}: the command succeeded, but must fail", p.label));
            }
            continue;
        }
        if p.expect == Expect::Succeeds {
            if !out.status.success() {
                return Err(format!(
                    "{}: the command failed: {}",
                    p.label,
                    String::from_utf8_lossy(&out.stderr).trim()
                ));
            }
            continue;
        }
        std::thread::sleep(Duration::from_millis(500));
        let after = read(run_dir)?;
        let new = Seen {
            connections: after
                .connections
                .get(before.connections.len()..)
                .unwrap_or_default()
                .to_vec(),
            names: after
                .names
                .get(before.names.len()..)
                .unwrap_or_default()
                .to_vec(),
        };
        if !matches(&p.expect, &new) {
            return Err(format!("the guard recorded nothing for: {}", p.label));
        }
    }
    let _ = host("getent", &["hosts", "github.com"]);
    if read(run_dir)?
        .names
        .iter()
        .any(|n| n.name.contains("github.com"))
    {
        return Err(
            "the runner's own github.com lookup was recorded: the guard is too wide".to_owned(),
        );
    }
    Ok(())
}

/// The sockets `InaccessiblePaths=` hides from a guarded unit (the entries of
/// [`HIDDEN_PATHS`] without their ignore-missing `-`).
pub fn hidden_paths() -> Vec<&'static str> {
    HIDDEN_PATHS
        .split_whitespace()
        .map(|p| p.trim_start_matches('-'))
        .collect()
}

/// The probes to run again after `docker` and `fortd` have restarted (their cgroups are new):
/// a fresh container on each network kind, and Fort's account.
pub fn after_restart(image: &str, fort_uid: u32) -> Vec<Probe> {
    vec![
        in_container(image, "bridge", "docker0"),
        in_host_container(image),
        as_user("fort", fort_uid),
    ]
}

/// A unit's cgroup ID: the inode of its directory under `system.slice`.
pub fn cgroup_id(unit: &str) -> Result<u64, String> {
    use std::os::unix::fs::MetadataExt as _;
    let path = Path::new("/sys/fs/cgroup/system.slice").join(unit);
    std::fs::metadata(&path)
        .map(|m| m.ino())
        .map_err(|e| format!("{}: {e}", path.display()))
}

/// Whether `nft list set` text holds the cgroup, as an ID or as its path.
pub fn set_has(set: &str, id: u64, unit: &str) -> bool {
    let word = |w: &str| {
        set.split(|c: char| !(c.is_ascii_alphanumeric() || c == '.' || c == '/' || c == '-'))
            .any(|t| t == w)
    };
    word(&id.to_string()) || set.contains(&format!("system.slice/{unit}"))
}

/// A running unit's cgroup must be in the guarded set, or the guard silently misses it: checked
/// again after each restart, when systemd has to insert the new cgroup ID.
pub fn in_guarded_set(unit: &str) -> Result<(), String> {
    let set = host_stdout(
        "nft",
        &["-n", "list", "set", "inet", "fort_e2e", "guarded_cgroups"],
    )
    .map_err(|e| format!("the guarded set is unreadable: {e}"))?;
    let id = cgroup_id(unit)?;
    if set_has(&set, id, unit) {
        Ok(())
    } else {
        Err(format!("{unit} (cgroup {id}) is not in the guarded set"))
    }
}

/// Whether `stat -c %a` output says the path is the inaccessible node systemd mounts over it
/// (mode `0`) rather than the real socket (`666` and the like).
pub fn is_inaccessible(stat_mode: &str) -> bool {
    stat_mode.trim() == "0"
}

/// A unit's main pid (`systemctl show -p MainPID`); `0` means it is not running.
pub fn main_pid(unit: &str) -> Result<u32, String> {
    let out = host_stdout("systemctl", &["show", "-p", "MainPID", "--value", unit])
        .map_err(|e| format!("{unit}: {e}"))?;
    match out.trim().parse::<u32>() {
        Ok(pid) if pid > 0 => Ok(pid),
        _ => Err(format!("{unit} is not running (MainPID `{}`)", out.trim())),
    }
}

/// A unit's actual mount namespace must show both sockets as inaccessible, or systemd-resolved
/// would answer its lookups outside the guard.
pub fn verify_isolation(unit: &str) -> Result<(), String> {
    let pid = main_pid(unit)?.to_string();
    for path in hidden_paths() {
        let out = host(
            "nsenter",
            &["-t", &pid, "-m", "--", "stat", "-c", "%a", path],
        )
        .map_err(|e| format!("{unit}: nsenter: {e}"))?;
        let mode = String::from_utf8_lossy(&out.stdout);
        if !(out.status.success() && is_inaccessible(&mode)) {
            return Err(format!(
                "{unit} (pid {pid}) still sees {path} (mode `{}`)",
                mode.trim()
            ));
        }
    }
    Ok(())
}

#[cfg(test)]
#[path = "selftest_tests.rs"]
mod tests;
