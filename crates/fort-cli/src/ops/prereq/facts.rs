//! The facts S01 and S02 read from the host, gathered read-only, and the pure text parsers
//! behind them (`/proc/net/route`, `ss`, `ip`, versions). A fact that cannot be read is kept as
//! the reason, so the checks that need it fail.

use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr};

use serde_json::Value;

use super::super::sys::{Cmd, Sys, SysError, bin, listeners_with, must, routes, unit_owns_pid};

/// A fact, or why it could not be read.
pub type Fact<T> = Result<T, String>;

/// One Docker network.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DockerNet {
    /// Its name.
    pub name: String,
    /// Its IPv4 subnets.
    pub subnets: Vec<Ipv4Net>,
    /// Whether it carries `fort.io/managed-by=fortd`.
    pub managed_by_fort: bool,
}

/// Everything S01 and S02 read from the host, each fact or why it is missing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HostFacts {
    /// `/etc/os-release`.
    pub os_release: Fact<String>,
    /// `uname -m`.
    pub uname_m: Fact<String>,
    /// `/proc/sys/kernel/osrelease`.
    pub osrelease: Fact<String>,
    /// `/sys/kernel/security/lsm`.
    pub lsm: Fact<String>,
    /// The first line of `systemctl --version`.
    pub systemd_version: Fact<String>,
    /// Whether `/run/systemd/system` exists.
    pub run_systemd: bool,
    /// Whether `/sys/fs/cgroup/cgroup.controllers` exists.
    pub cgroup2: bool,
    /// `docker info --format '{{json .}}'`.
    pub docker_info: Fact<String>,
    /// The `bridge` network's IPv4 gateway.
    pub docker0_ip: Fact<Ipv4Addr>,
    /// Whether `docker0` is administratively up.
    pub docker0_up: Fact<bool>,
    /// Every Docker network.
    pub networks: Fact<Vec<DockerNet>>,
    /// The main routing table.
    pub routes: Fact<Vec<Route>>,
    /// Every local IPv4 address, by interface.
    pub local_addrs: Fact<Vec<(String, Ipv4Addr)>>,
    /// The primary IPv4 of the lowest-metric default route's interface.
    pub default_iface_addr: Option<Ipv4Addr>,
    /// Listeners on Fort's ports.
    pub listeners: Fact<Vec<Listener>>,
    /// `(pid, unit)` for each listener pid owned by `fortd` or `openshell-gateway`.
    pub owned: Fact<BTreeSet<(u32, &'static str)>>,
    /// `getconf GNU_LIBC_VERSION`.
    pub glibc: Fact<String>,
    /// Free bytes on `/var/lib` and on Docker's root directory.
    pub disk: Fact<Vec<u64>>,
    /// `timedatectl show -p NTPSynchronized --value`.
    pub timedatectl: Fact<String>,
    /// `kernel.apparmor_restrict_unprivileged_userns`.
    pub apparmor: Fact<String>,
}

fn fact<T>(r: Result<T, SysError>) -> Fact<T> {
    r.map_err(|e| e.to_string())
}

fn file(sys: &dyn Sys, abs: &str) -> Fact<String> {
    fact(sys.read_host(abs))?.ok_or_else(|| format!("{abs} is missing"))
}

fn out(sys: &dyn Sys, cmd: &Cmd) -> Fact<String> {
    fact(must(sys, cmd)).map(|o| o.stdout)
}

/// Reads every fact, changing nothing.
pub fn gather(sys: &dyn Sys) -> HostFacts {
    gather_with(sys, None)
}

/// [`gather`], with the listeners on the console's port collected too.
pub fn gather_with(sys: &dyn Sys, console_port: Option<u16>) -> HostFacts {
    let docker_info = out(sys, &Cmd::docker(&["info", "--format", "{{json .}}"]));
    let routes = fact(routes(sys));
    let local_addrs = out(sys, &Cmd::read(bin::IP, &["-4", "-o", "addr", "show"]))
        .and_then(|t| parse_addrs(&t).ok_or_else(|| "ip printed unreadable output".into()));
    let extra: Vec<u16> = console_port.into_iter().collect();
    let listeners = fact(listeners_with(sys, &extra));
    let docker_root = docker_info
        .as_ref()
        .ok()
        .and_then(|i| json_str(i, "DockerRootDir"));
    HostFacts {
        os_release: file(sys, "/etc/os-release"),
        uname_m: out(sys, &Cmd::read(bin::UNAME, &["-m"])).map(|s| s.trim().to_owned()),
        osrelease: file(sys, "/proc/sys/kernel/osrelease"),
        lsm: file(sys, "/sys/kernel/security/lsm"),
        systemd_version: out(sys, &Cmd::read(bin::SYSTEMCTL, &["--version"])),
        run_systemd: sys.host_exists("/run/systemd/system"),
        cgroup2: sys.host_exists("/sys/fs/cgroup/cgroup.controllers"),
        docker0_ip: bridge_gateway(sys),
        docker0_up: file(sys, "/sys/class/net/docker0/flags").and_then(|f| {
            let flags = u32::from_str_radix(f.trim().trim_start_matches("0x"), 16);
            flags
                .map(|f| f & 1 == 1)
                .map_err(|_| "unreadable docker0 flags".into())
        }),
        networks: networks(sys),
        default_iface_addr: default_addr(&routes, &local_addrs),
        owned: owned(sys, &listeners),
        routes,
        local_addrs,
        listeners,
        glibc: out(sys, &Cmd::read(bin::GETCONF, &["GNU_LIBC_VERSION"])),
        disk: disk(sys, docker_root.as_deref()),
        timedatectl: out(
            sys,
            &Cmd::read(
                bin::TIMEDATECTL,
                &["show", "-p", "NTPSynchronized", "--value"],
            ),
        ),
        apparmor: file(
            sys,
            "/proc/sys/kernel/apparmor_restrict_unprivileged_userns",
        ),
        docker_info,
    }
}

pub(super) fn json_str(json: &str, key: &str) -> Option<String> {
    let v: Value = serde_json::from_str(json).ok()?;
    v.get(key)?.as_str().map(str::to_owned)
}

fn bridge_gateway(sys: &dyn Sys) -> Fact<Ipv4Addr> {
    let cmd = Cmd::docker(&[
        "network",
        "inspect",
        "bridge",
        "--format",
        "{{json .IPAM.Config}}",
    ]);
    let text = out(sys, &cmd)?;
    let v: Value = serde_json::from_str(text.trim()).map_err(|_| "unreadable bridge network")?;
    v.as_array()
        .into_iter()
        .flatten()
        .find_map(|c| c.get("Gateway")?.as_str()?.parse().ok())
        .ok_or_else(|| "the bridge network has no IPv4 gateway".into())
}

fn networks(sys: &dyn Sys) -> Fact<Vec<DockerNet>> {
    let names = out(
        sys,
        &Cmd::docker(&["network", "ls", "--format", "{{.Name}}"]),
    )?;
    let names: Vec<&str> = names.lines().filter(|l| !l.is_empty()).collect();
    let mut args = vec!["network", "inspect", "--format", "{{json .}}"];
    args.extend(&names);
    let text = out(sys, &Cmd::docker(&args))?;
    text.lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| {
            let v: Value = serde_json::from_str(l).map_err(|_| "unreadable docker network")?;
            let subnets = v.pointer("/IPAM/Config").and_then(Value::as_array);
            Ok(DockerNet {
                name: v
                    .get("Name")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_owned(),
                subnets: subnets
                    .into_iter()
                    .flatten()
                    .filter_map(|c| Ipv4Net::parse(c.get("Subnet")?.as_str()?))
                    .collect(),
                managed_by_fort: v
                    .pointer("/Labels/fort.io~1managed-by")
                    .and_then(Value::as_str)
                    == Some("fortd"),
            })
        })
        .collect()
}

/// `ip -4 -o addr show` lines: `2: eth0    inet 10.0.1.20/24 …`.
pub fn parse_addrs(text: &str) -> Option<Vec<(String, Ipv4Addr)>> {
    text.lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| {
            let f: Vec<&str> = l.split_whitespace().collect();
            let at = f.iter().position(|w| *w == "inet")?;
            let addr = f.get(at + 1)?.split('/').next()?.parse().ok()?;
            Some(((*f.get(1)?).to_owned(), addr))
        })
        .collect()
}

fn default_addr(
    routes: &Fact<Vec<Route>>,
    addrs: &Fact<Vec<(String, Ipv4Addr)>>,
) -> Option<Ipv4Addr> {
    let (Ok(routes), Ok(addrs)) = (routes, addrs) else {
        return None;
    };
    let iface = routes
        .iter()
        .filter(|r| r.is_default())
        .min_by_key(|r| r.metric)?;
    addrs
        .iter()
        .find(|(i, _)| *i == iface.iface)
        .map(|(_, a)| *a)
}

pub(super) const UNITS: [&str; 2] = ["fortd.service", "openshell-gateway.service"];

fn owned(sys: &dyn Sys, listeners: &Fact<Vec<Listener>>) -> Fact<BTreeSet<(u32, &'static str)>> {
    let mut set = BTreeSet::new();
    let pids: BTreeSet<u32> = listeners
        .iter()
        .flatten()
        .flat_map(|l| l.pids.clone())
        .collect();
    for pid in pids {
        for unit in UNITS {
            if fact(unit_owns_pid(sys, unit, pid))? {
                set.insert((pid, unit));
            }
        }
    }
    Ok(set)
}

fn disk(sys: &dyn Sys, docker_root: Option<&str>) -> Fact<Vec<u64>> {
    let root = docker_root.ok_or("Docker's root directory is unknown")?;
    let text = out(
        sys,
        &Cmd::read(bin::DF, &["-B1", "--output=avail", "/var/lib", root]),
    )?;
    text.lines()
        .skip(1)
        .map(|l| l.trim().parse().map_err(|_| "unreadable df output".into()))
        .collect()
}

/// `major.minor` of the first version-looking word in `s`.
pub fn version(s: &str) -> Option<(u32, u32)> {
    s.split(|c: char| !c.is_ascii_digit() && c != '.')
        .find_map(|w| {
            let mut parts = w.split('.');
            Some((
                parts.next()?.parse().ok()?,
                parts.next().unwrap_or("0").parse().ok()?,
            ))
        })
}

/// An IPv4 network in CIDR form, without host bits.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Ipv4Net {
    /// The network address.
    pub addr: Ipv4Addr,
    /// The prefix length, 0..=32.
    pub prefix: u8,
}

impl Ipv4Net {
    fn mask(prefix: u8) -> u32 {
        u32::MAX.checked_shl(32 - u32::from(prefix)).unwrap_or(0)
    }

    /// A network; `None` with host bits set or a prefix over 32.
    pub fn new(addr: Ipv4Addr, prefix: u8) -> Option<Self> {
        (prefix <= 32 && u32::from(addr) & !Self::mask(prefix) == 0)
            .then_some(Self { addr, prefix })
    }

    /// Parses `a.b.c.d/n`.
    pub fn parse(s: &str) -> Option<Self> {
        let (a, p) = s.split_once('/')?;
        Self::new(a.parse().ok()?, p.parse().ok()?)
    }

    /// Whether the two networks share any address.
    pub fn overlaps(&self, other: &Self) -> bool {
        let m = Self::mask(self.prefix.min(other.prefix));
        u32::from(self.addr) & m == u32::from(other.addr) & m
    }
}

impl std::fmt::Display for Ipv4Net {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}/{}", self.addr, self.prefix)
    }
}

/// One up route of the main table.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Route {
    /// The destination.
    pub dest: Ipv4Net,
    /// The interface.
    pub iface: String,
    /// The metric (the lowest-metric default route picks the default address).
    pub metric: u32,
}

impl Route {
    /// The default route, 0.0.0.0/0.
    pub fn is_default(&self) -> bool {
        self.dest.prefix == 0
    }
}

/// `/proc/net/route`: little-endian hex fields; only `RTF_UP` routes. `None` on any malformed
/// line, including a non-contiguous mask.
pub fn parse_routes(text: &str) -> Option<Vec<Route>> {
    let hex = |s: &str| u32::from_str_radix(s, 16).ok().map(u32::to_le_bytes);
    let mut out = Vec::new();
    for line in text.lines().skip(1).filter(|l| !l.trim().is_empty()) {
        let f: Vec<&str> = line.split_whitespace().collect();
        let (iface, dest, flags, metric, mask) =
            (f.first()?, f.get(1)?, f.get(3)?, f.get(6)?, f.get(7)?);
        if u32::from_str_radix(flags, 16).ok()? & 1 == 0 {
            continue;
        }
        let mask = u32::from_be_bytes(hex(mask)?);
        let prefix = u8::try_from(mask.leading_ones()).ok()?;
        if mask != Ipv4Net::mask(prefix) {
            return None;
        }
        out.push(Route {
            dest: Ipv4Net::new(Ipv4Addr::from(hex(dest)?), prefix)?,
            iface: (*iface).to_owned(),
            metric: metric.parse().ok()?,
        });
    }
    Some(out)
}

/// One listening TCP socket.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Listener {
    /// The local address (`*` is `0.0.0.0`).
    pub addr: IpAddr,
    /// The local port.
    pub port: u16,
    /// The pids holding it; empty when `ss` does not say, which never passes as Fort's.
    pub pids: Vec<u32>,
}

/// `ss -Hltnp` lines; `None` on a line it cannot read.
pub fn parse_listeners(text: &str) -> Option<Vec<Listener>> {
    let mut out = Vec::new();
    for line in text.lines().filter(|l| !l.trim().is_empty()) {
        let local = line.split_whitespace().nth(3)?;
        let (host, port) = local.rsplit_once(':')?;
        let host = host.trim_start_matches('[').trim_end_matches(']');
        let host = host.split('%').next()?;
        let addr = if host == "*" {
            IpAddr::V4(Ipv4Addr::UNSPECIFIED)
        } else {
            host.parse().ok()?
        };
        let pids = line
            .split("pid=")
            .skip(1)
            .map(|p| p.split(|c: char| !c.is_ascii_digit()).next()?.parse().ok())
            .collect::<Option<Vec<u32>>>()?;
        out.push(Listener {
            addr,
            port: port.parse().ok()?,
            pids,
        });
    }
    Some(out)
}
