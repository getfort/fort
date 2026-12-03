//! `fort up` S01: the prerequisite checks of design/11 §3.1 (OPS-005). Facts are gathered
//! read-only first ([`gather`]); the checks are pure functions of those facts and of the
//! effective install values ([`Effective`]), so the values S01 tests are the ones S02 uses. Any
//! fact that could not be read fails the checks that need it: a read error is never a pass.

mod facts;

use std::net::{IpAddr, Ipv4Addr};

use fort_config::install_record::FirewallMode;

pub use facts::{
    DockerNet, Fact, HostFacts, Ipv4Net, Listener, Route, gather, gather_with, parse_addrs,
    parse_listeners, parse_routes, version,
};
use facts::{UNITS, json_str};

/// One check of design/11 §3.1, by id.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum CheckId {
    /// Ubuntu 24.04.
    Os,
    /// `x86_64` or `aarch64`.
    Arch,
    /// systemd ≥ 255 as PID 1.
    Systemd,
    /// Kernel ≥ 6.2.
    Kernel,
    /// Landlock enabled with ABI ≥ 3 (D7).
    Landlock,
    /// The unified cgroup hierarchy.
    Cgroup2,
    /// Docker Engine ≥ 28.0 on cgroup v2 with `overlay2`.
    Docker,
    /// The default bridge with an IPv4 gateway, up.
    Docker0,
    /// glibc ≥ 2.28.
    Glibc,
    /// ≥ 10 GiB free.
    Disk,
    /// Fort's ports free or held by Fort's units.
    Ports,
    /// A usable tools subnet.
    Subnet,
    /// Clock synchronised (warn only).
    Time,
    /// The `AppArmor` user-namespace restriction (warn only).
    Apparmor,
}

impl CheckId {
    /// Every check, in report order.
    pub const ALL: [CheckId; 14] = [
        Self::Os,
        Self::Arch,
        Self::Systemd,
        Self::Kernel,
        Self::Landlock,
        Self::Cgroup2,
        Self::Docker,
        Self::Docker0,
        Self::Glibc,
        Self::Disk,
        Self::Ports,
        Self::Subnet,
        Self::Time,
        Self::Apparmor,
    ];

    /// The id `--override-check` takes.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Os => "os",
            Self::Arch => "arch",
            Self::Systemd => "systemd",
            Self::Kernel => "kernel",
            Self::Landlock => "landlock",
            Self::Cgroup2 => "cgroup2",
            Self::Docker => "docker",
            Self::Docker0 => "docker0",
            Self::Glibc => "glibc",
            Self::Disk => "disk",
            Self::Ports => "ports",
            Self::Subnet => "subnet",
            Self::Time => "time",
            Self::Apparmor => "apparmor",
        }
    }

    /// The check called `s`.
    pub fn parse(s: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|c| c.as_str() == s)
    }

    /// Whether the check only warns.
    pub fn warn_only(self) -> bool {
        matches!(self, Self::Time | Self::Apparmor)
    }
}

/// A check's outcome.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Outcome {
    /// Passed.
    Pass,
    /// Passed with a warning.
    Warn(String),
    /// Failed, with why.
    Fail(String),
}

/// One check's result.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CheckResult {
    /// The check.
    pub id: CheckId,
    /// Its outcome.
    pub outcome: Outcome,
}

/// Where an effective value came from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Source {
    /// A flag.
    Flag,
    /// `install.json`.
    Recorded,
    /// The existing `fort-tools` network.
    ExistingNetwork,
    /// The default-route interface.
    DefaultRoute,
    /// The first free default.
    Default,
}

impl Source {
    /// How the plan names it.
    pub fn word(self) -> &'static str {
        match self {
            Self::Flag => "flag",
            Self::Recorded => "recorded",
            Self::ExistingNetwork => "existing network",
            Self::DefaultRoute => "default route",
            Self::Default => "default",
        }
    }
}

/// A candidate value, kept apart from its validation failure: an overridden conflict proceeds
/// with `value`; only `value: None` leaves nothing to install with.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Resolved<T> {
    /// The candidate and its source.
    pub value: Option<(T, Source)>,
    /// Why the candidate (or its absence) fails its check.
    pub conflict: Option<String>,
}

/// The values S01 tests and S02 uses, resolved once by `up::params::effective`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Effective {
    /// The API bind address.
    pub api_addr: Resolved<Ipv4Addr>,
    /// The tools subnet.
    pub tools_subnet: Resolved<Ipv4Net>,
    /// Where the console listens, when it is on: its port is checked like Fort's own.
    pub console_listen: Option<std::net::SocketAddr>,
    /// Whether Fort's firewall is installed: it drops outside traffic to Fort's internal ports,
    /// so a console cannot be served from one of them.
    pub firewall: FirewallMode,
}

fn at_least(fact: &Fact<String>, min: (u32, u32), what: &str) -> Outcome {
    match fact.as_deref().map(version) {
        Err(e) => Outcome::Fail(e.clone()),
        Ok(Some(v)) if v >= min => Outcome::Pass,
        Ok(_) => Outcome::Fail(format!("{what} below {}.{}", min.0, min.1)),
    }
}

fn check_os(f: &HostFacts) -> Outcome {
    match &f.os_release {
        Err(e) => Outcome::Fail(e.clone()),
        Ok(t)
            if t.lines().any(|l| l == "ID=ubuntu")
                && t.lines().any(|l| l == "VERSION_ID=\"24.04\"") =>
        {
            Outcome::Pass
        }
        Ok(_) => Outcome::Fail("not Ubuntu 24.04".into()),
    }
}

fn check_docker(f: &HostFacts) -> Outcome {
    let info = match &f.docker_info {
        Ok(i) => i,
        Err(e) => return Outcome::Fail(e.clone()),
    };
    let get = |k| json_str(info, k).unwrap_or_default();
    if version(&get("ServerVersion")).is_none_or(|v| v < (28, 0)) {
        return Outcome::Fail("Docker Engine below 28.0".into());
    }
    if get("CgroupVersion") != "2" {
        return Outcome::Fail("Docker does not use cgroup v2".into());
    }
    if !matches!(get("Driver").as_str(), "overlay2" | "overlayfs") {
        return Outcome::Fail("Docker's storage driver is not overlay2 or overlayfs".into());
    }
    Outcome::Pass
}

/// The ports Fort's nftables table drops outside traffic to (`render_files.rs`, design/11 §3.9).
const FIREWALLED_PORTS: [u16; 7] = [7444, 7417, 7449, 7450, 17670, 17671, 17672];

fn check_ports(f: &HostFacts, eff: &Effective) -> Outcome {
    if let Some(c) = &eff.api_addr.conflict {
        return Outcome::Fail(c.clone());
    }
    let (Ok(listeners), Ok(owned)) = (&f.listeners, &f.owned) else {
        let e = f.listeners.as_ref().err().or(f.owned.as_ref().err());
        return Outcome::Fail(e.cloned().unwrap_or_default());
    };
    let api = eff.api_addr.value.map(|(a, _)| a);
    let docker0 = f.docker0_ip.as_ref().ok().copied();
    let lo = Some(Ipv4Addr::LOCALHOST);
    let (fortd, gateway) = (UNITS[0], UNITS[1]);
    let binds = [
        (7443, api, fortd),
        (7444, lo, fortd),
        (7417, lo, fortd),
        (7449, lo, fortd),
        (7450, docker0, fortd),
        (17670, lo, gateway),
        (17671, lo, gateway),
        (17672, lo, gateway),
    ];
    if let Some(why) = eff.console_listen.and_then(|c| {
        console_clash(
            c,
            &binds,
            listeners,
            owned,
            (fortd, eff.firewall),
            &f.local_addrs,
        )
    }) {
        return Outcome::Fail(why);
    }
    for (port, bind, unit) in binds {
        let Some(bind) = bind else {
            return Outcome::Fail(format!("port {port}: its bind address is unknown"));
        };
        let held = listeners
            .iter()
            .filter(|l| l.port == port && conflicts(l.addr, bind));
        for l in held {
            if l.pids.is_empty() || !l.pids.iter().all(|p| owned.contains(&(*p, unit))) {
                return Outcome::Fail(format!("{bind}:{port} is held by a process outside {unit}"));
            }
        }
    }
    Outcome::Pass
}

/// Why the console cannot listen on `addr`, or `None`: it overlaps one of Fort's fixed binds
/// (the API's own address is `fort-config`'s to compare, since it is not known here), or a
/// process other than `fortd` already holds it.
fn console_clash(
    addr: std::net::SocketAddr,
    binds: &[(u16, Option<Ipv4Addr>, &str)],
    listeners: &[Listener],
    owned: &std::collections::BTreeSet<(u32, &'static str)>,
    (fortd, firewall): (&'static str, FirewallMode),
    local: &Fact<Vec<(String, Ipv4Addr)>>,
) -> Option<String> {
    // An IPv4-mapped address is the IPv4 one it maps (as `fort-config`'s own clash check reads it).
    let ip = addr.ip().to_canonical();
    let overlaps = |bind: Ipv4Addr| match ip {
        IpAddr::V4(a) => a == bind || a.is_unspecified() || bind.is_unspecified(),
        IpAddr::V6(a) => a.is_unspecified(),
    };
    for (port, bind, unit) in binds {
        let fixed = bind.is_some_and(overlaps);
        if *port != 7443 && *port == addr.port() && fixed {
            return Some(format!("console {addr} overlaps {unit}'s port {port}"));
        }
    }
    // Fort's table drops non-loopback traffic to these ports whatever the destination address
    // (design/11 §3.9), so a console there starts, passes the local probe and is unreachable.
    if firewall == FirewallMode::Nftables
        && !ip.is_loopback()
        && FIREWALLED_PORTS.contains(&addr.port())
    {
        return Some(format!(
            "console {addr}: port {} is reserved by Fort's firewall (outside traffic to it is dropped); choose another port or install with --firewall none",
            addr.port()
        ));
    }
    // `fortd` cannot bind an address the host does not have (EADDRNOTAVAIL), as for the API's; all of
    // 127.0.0.0/8 is the host's own though `ip addr` lists only 127.0.0.1. An
    // IPv6 address other than the loopback and the wildcard is not checked: only IPv4 is listed.
    if let IpAddr::V4(a) = ip
        && !a.is_unspecified()
        && !a.is_loopback()
    {
        match local {
            Err(e) => return Some(format!("console {addr}: cannot read local addresses: {e}")),
            Ok(addrs) if !addrs.iter().any(|(_, l)| *l == a) => {
                return Some(format!("console {addr}: {a} is not a local address"));
            }
            Ok(_) => {}
        }
    }
    let held = |l: &Listener| {
        l.port == addr.port()
            && match ip {
                IpAddr::V4(a) => conflicts(l.addr, a),
                // Only an IPv6 socket holds an IPv6 address: an IPv4 wildcard on the same port
                // is another socket and can coexist.
                IpAddr::V6(a) => {
                    matches!(l.addr, IpAddr::V6(held) if held == a || held.is_unspecified())
                }
            }
    };
    for l in listeners.iter().filter(|l| held(l)) {
        if l.pids.is_empty() || !l.pids.iter().all(|p| owned.contains(&(*p, fortd))) {
            return Some(format!(
                "console {addr} is held by a process outside {fortd}"
            ));
        }
    }
    None
}

fn check(id: CheckId, f: &HostFacts, eff: &Effective) -> Outcome {
    let fail = |e: &String| Outcome::Fail(e.clone());
    let need = |ok: bool, why: &str| {
        if ok {
            Outcome::Pass
        } else {
            Outcome::Fail(why.into())
        }
    };
    match id {
        CheckId::Os => check_os(f),
        CheckId::Arch => f.uname_m.as_ref().map_or_else(fail, |m| {
            need(
                matches!(m.as_str(), "x86_64" | "aarch64"),
                "not x86_64 or aarch64",
            )
        }),
        CheckId::Systemd if !f.run_systemd => Outcome::Fail("PID 1 is not systemd".into()),
        CheckId::Systemd => at_least(&f.systemd_version, (255, 0), "systemd"),
        CheckId::Kernel => at_least(&f.osrelease, (6, 2), "kernel"),
        CheckId::Landlock => match &f.lsm {
            Err(e) => fail(e),
            Ok(l) if !l.trim().split(',').any(|m| m == "landlock") => {
                Outcome::Fail("landlock is not an active LSM".into())
            }
            Ok(_) => at_least(&f.osrelease, (6, 2), "kernel (Landlock ABI 3)"),
        },
        CheckId::Cgroup2 => need(f.cgroup2, "no unified cgroup hierarchy"),
        CheckId::Docker => check_docker(f),
        CheckId::Docker0 => match (&f.docker0_ip, &f.docker0_up) {
            (Err(e), _) | (_, Err(e)) => fail(e),
            (Ok(_), Ok(up)) => need(*up, "docker0 is down"),
        },
        CheckId::Glibc => at_least(&f.glibc, (2, 28), "glibc"),
        CheckId::Disk => f.disk.as_ref().map_or_else(fail, |free| {
            need(
                free.len() == 2 && free.iter().all(|b| *b >= 10 << 30),
                "less than 10 GiB free",
            )
        }),
        CheckId::Ports => check_ports(f, eff),
        CheckId::Subnet => match (&eff.tools_subnet.value, &eff.tools_subnet.conflict) {
            (_, Some(c)) => Outcome::Fail(c.clone()),
            (None, None) => Outcome::Fail("no tools subnet".into()),
            (Some(_), None) => Outcome::Pass,
        },
        CheckId::Time => match &f.timedatectl {
            Ok(t) if t.trim() == "yes" => Outcome::Pass,
            _ => Outcome::Warn("the clock is not synchronised; step-ups may fail".into()),
        },
        CheckId::Apparmor => match f.apparmor.as_deref().map(str::trim) {
            Ok("0") => Outcome::Pass,
            _ => {
                Outcome::Warn("userns restricted or unknown; `fort doctor --deep` tests it".into())
            }
        },
    }
}

/// Every check, in [`CheckId::ALL`] order. Pure.
pub fn check_all(facts: &HostFacts, eff: &Effective) -> Vec<CheckResult> {
    CheckId::ALL
        .into_iter()
        .map(|id| CheckResult {
            id,
            outcome: check(id, facts, eff),
        })
        .collect()
}

/// Why the checks block `up`.
#[derive(thiserror::Error, Debug, Clone, PartialEq, Eq)]
pub enum PrereqError {
    /// `--override-check` names no check (exit 2).
    #[error("unknown check id `{0}`")]
    UnknownOverride(String),
    /// Failing checks not overridden (exit 3).
    #[error("prerequisite checks failed")]
    Blocked(Vec<CheckId>),
}

/// The overrides given (sorted, deduplicated), or why `up` must stop.
pub fn gate(results: &[CheckResult], overrides: &[String]) -> Result<Vec<CheckId>, PrereqError> {
    let mut used = overrides
        .iter()
        .map(|o| CheckId::parse(o).ok_or_else(|| PrereqError::UnknownOverride(o.clone())))
        .collect::<Result<Vec<_>, _>>()?;
    used.sort();
    used.dedup();
    let blocked: Vec<CheckId> = results
        .iter()
        .filter(|r| matches!(r.outcome, Outcome::Fail(_)) && !r.id.warn_only())
        .map(|r| r.id)
        .filter(|id| !used.contains(id))
        .collect();
    if blocked.is_empty() {
        Ok(used)
    } else {
        Err(PrereqError::Blocked(blocked))
    }
}

/// An IPv4 address that is not a valid bind address for the API (ARC-007).
pub fn bad_bind_addr(a: Ipv4Addr) -> bool {
    a.is_unspecified() || a.is_broadcast() || a.is_multicast()
}

/// Whether a listener on `addr` takes connections for `bind`.
pub fn conflicts(addr: IpAddr, bind: Ipv4Addr) -> bool {
    match addr {
        IpAddr::V4(a) => a == bind || a.is_unspecified(),
        IpAddr::V6(a) => a.is_unspecified() || a.to_ipv4_mapped() == Some(bind),
    }
}
