//! The one builder of [`ForbiddenDestinations`] (design/10 §3.10, R88, R96, R99).
//!
//! The set holds the governed tool servers' backends of the active bundle and the implicit
//! destinations: the tools subnet, the docker0 address and every non-loopback listener address
//! of fortd and the gateway (R75). Where an input cannot be read the set forbids every IPv4 and
//! IPv6 address instead (fail closed, ENF-011).

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, Mutex, PoisonError, RwLock};

use fort_config::DaemonConfig;
use fort_config::toolhost::RelayBind;
use fort_core::policy_ir::{BackendTarget, IpNet, PolicyIr};
use fort_core::toolhost::{BackendHost, ForbiddenDestinations, ToolServerName};
use nix::net::if_::InterfaceFlags;

/// Host interface enumeration; fortd injects [`SystemInterfaces`], tests use a fake.
pub trait HostInterfaces: Send + Sync {
    /// Every address of an interface that is up, without loopback, deduplicated and sorted.
    fn non_loopback_addrs(&self) -> Vec<IpAddr>;
}

/// The real [`HostInterfaces`] (R99, R104): `nix::ifaddrs::getifaddrs`, interfaces whose flags
/// contain `IFF_UP`, non-loopback addresses only, deduplicated and sorted.
#[derive(Clone, Copy, Debug, Default)]
pub struct SystemInterfaces;

impl SystemInterfaces {
    /// The system's interfaces.
    pub fn new() -> Self {
        Self
    }
}

impl HostInterfaces for SystemInterfaces {
    /// An enumeration error gives no addresses; [`build_forbidden`] then forbids every address
    /// for a listener that needs them.
    fn non_loopback_addrs(&self) -> Vec<IpAddr> {
        let Ok(ifaces) = nix::ifaddrs::getifaddrs() else {
            return Vec::new();
        };
        let mut addrs: Vec<IpAddr> = ifaces
            .filter(|i| {
                i.flags.contains(InterfaceFlags::IFF_UP)
                    && !i.flags.contains(InterfaceFlags::IFF_LOOPBACK)
            })
            .filter_map(|i| {
                let a = i.address?;
                a.as_sockaddr_in()
                    .map(|v4| IpAddr::V4(v4.ip()))
                    .or_else(|| a.as_sockaddr_in6().map(|v6| IpAddr::V6(v6.ip())))
            })
            .filter(|ip| !ip.is_loopback())
            .collect();
        addrs.sort();
        addrs.dedup();
        addrs
    }
}

/// One built forbidden set.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ForbiddenBuild {
    /// The set the compiler, the adapter and the API check.
    pub set: Arc<ForbiddenDestinations>,
    /// The listener part of `set.implicit` (R75): the probe's `api_addrs`.
    pub listener_addrs: Vec<IpAddr>,
}

/// Pure. `implicit` = the tools subnet, the docker0 address and every non-loopback listener
/// address of fortd and the gateway (an unspecified bind expands to
/// `ifaces.non_loopback_addrs()`); `tool_backends` = the governed tool servers' backends of
/// `active` (`None` gives an empty list).
///
/// Fail closed: a tools subnet, docker0 address or relay bind that does not parse, a gateway
/// endpoint whose host is a name other than `localhost`, or an unspecified bind with no
/// interface address to expand to adds `0.0.0.0/0` and `::/0`.
pub fn build_forbidden(
    cfg: &DaemonConfig,
    active: Option<&PolicyIr>,
    ifaces: &dyn HostInterfaces,
) -> ForbiddenBuild {
    let mut implicit = Vec::new();
    let mut unreadable = false;
    match cfg.toolhost.subnet.parse::<IpNet>() {
        Ok(net) => implicit.push(all_ports(net)),
        Err(_) => unreadable = true,
    }
    let (listener_addrs, unexpanded) = listener_addrs(cfg, ifaces);
    let docker0 = cfg.openshell.docker0_ip.parse::<Ipv4Addr>().map(IpAddr::V4);
    unreadable |= docker0.is_err() || unexpanded;
    for ip in docker0.iter().chain(&listener_addrs) {
        let nets = host_nets(*ip);
        unreadable |= nets.is_empty();
        implicit.extend(nets.into_iter().map(all_ports));
    }
    if unreadable {
        implicit.extend(everything().map(all_ports));
    }
    ForbiddenBuild {
        set: Arc::new(ForbiddenDestinations {
            tool_backends: active.map(tool_backends).unwrap_or_default(),
            implicit,
        }),
        listener_addrs,
    }
}

/// Every TCP listener of fortd (the console's only when enabled) and the gateway that `cfg`
/// names (ARC-007), IPv4-mapped forms as IPv4, without loopback, an unspecified bind expanded
/// to the interface addresses; sorted and deduplicated. The flag is true when a listener could
/// not be read: a relay bind that does not parse, an unspecified bind with no interface
/// address, or a gateway endpoint host that is neither an IP literal nor `localhost`. The
/// gateway's health and metrics listeners are fixed loopback addresses, so they never
/// contribute.
fn listener_addrs(cfg: &DaemonConfig, ifaces: &dyn HostInterfaces) -> (Vec<IpAddr>, bool) {
    let mut binds: Vec<IpAddr> = [
        cfg.api.listen,
        cfg.gate.listen,
        cfg.ledger.otlp.listen,
        cfg.metrics.listen,
    ]
    .iter()
    .map(SocketAddr::ip)
    .collect();
    let mut unreadable = false;
    match cfg.relay.parsed_bind() {
        Some(RelayBind::Addr(a)) => binds.push(IpAddr::V4(*a.ip())),
        // `docker0:<port>`: the docker0 address, which the caller always adds.
        Some(RelayBind::Interface { .. }) => {}
        None => unreadable = true,
    }
    binds.extend(cfg.a2a.gateway_service_addr.map(|a| a.ip()));
    // The console listener (design/17 §2.3): only while it is served.
    if cfg.console.enabled {
        binds.push(cfg.console.listen.ip());
    }
    match endpoint_host(&cfg.openshell.endpoint) {
        Some("localhost") => {}
        Some(host) => match host.parse() {
            Ok(ip) => binds.push(ip),
            Err(_) => unreadable = true,
        },
        None => unreadable = true,
    }
    let mut out = Vec::new();
    for ip in binds.into_iter().map(|ip| ip.to_canonical()) {
        if ip.is_unspecified() {
            let before = out.len();
            out.extend(ifaces.non_loopback_addrs().iter().map(IpAddr::to_canonical));
            out.retain(|ip| !ip.is_loopback());
            unreadable |= out.len() <= before;
        } else if !ip.is_loopback() {
            out.push(ip);
        }
    }
    out.sort();
    out.dedup();
    (out, unreadable)
}

/// The host of a `scheme://host:port/…` URL, without the brackets of an IPv6 literal.
fn endpoint_host(url: &str) -> Option<&str> {
    let authority = url.split_once("://")?.1.split('/').next()?;
    match authority.strip_prefix('[') {
        Some(rest) => Some(rest.split_once(']')?.0),
        None => Some(authority.rsplit_once(':').map_or(authority, |(h, _)| h)),
    }
}

/// `ip/32` or `ip/128`. An IPv6 address that only spells an IPv4 one (which `IpNet` refuses as
/// a `/128`) gives that IPv4 address as a `/32` (design/10 §3.10); core matching compares IPv6
/// spellings of it (6to4, NAT64, …) with that entry. Empty only if no net could be built (the
/// caller then fails closed).
fn host_nets(ip: IpAddr) -> Vec<IpNet> {
    let IpAddr::V6(v6) = ip else {
        return IpNet::new(ip, 32).into_iter().collect();
    };
    IpNet::new(ip, 128)
        .or_else(|_| IpNet::new(IpAddr::V4(embedded_ipv4(v6)), 32))
        .into_iter()
        .collect()
}

/// The IPv4 address carried by an IPv4-embedding IPv6 address: 6to4 (`2002::/16`) in bits
/// 16–47, the NAT64 local-use `/48` in the RFC 6052 layout (bits 48–63 and 72–87), and the
/// low 32 bits for the `/96` forms (compatible, mapped, translated, NAT64).
fn embedded_ipv4(v6: Ipv6Addr) -> Ipv4Addr {
    let bits = v6.to_bits();
    let low = |shift: u32, width: u32| (bits >> shift) & ((1_u128 << width) - 1);
    let v4 = if bits >> 112 == 0x2002 {
        low(80, 32)
    } else if bits >> 80 == 0x0064_ff9b_0001 {
        (low(64, 16) << 16) | low(40, 16)
    } else {
        low(0, 32)
    };
    Ipv4Addr::from_bits(u32::try_from(v4).unwrap_or(0))
}

/// `0.0.0.0/0` and `::/0`.
fn everything() -> impl Iterator<Item = IpNet> {
    [
        IpNet::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
        IpNet::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0),
    ]
    .into_iter()
    .flatten()
}

fn all_ports(net: IpNet) -> BackendHost {
    BackendHost::Cidr { net, ports: None }
}

/// The declared backends of every tool server of every project of `ir`, in IR order.
fn tool_backends(ir: &PolicyIr) -> Vec<(ToolServerName, BackendHost)> {
    ir.projects
        .values()
        .flat_map(|p| p.tool_servers.values())
        .flat_map(|ts| {
            ts.backends.iter().map(|b| {
                let ports = b.ports.clone();
                let host = match &b.target {
                    BackendTarget::Host(host) => BackendHost::Host {
                        host: host.clone(),
                        ports,
                    },
                    BackendTarget::Cidr(net) => BackendHost::Cidr { net: *net, ports },
                };
                (ts.name.clone(), host)
            })
        })
        .collect()
}

/// The current forbidden set, rebuilt at start-up and on apply, refreshed by the probe.
pub struct ForbiddenCache {
    cfg: Arc<DaemonConfig>,
    ifaces: Arc<dyn HostInterfaces>,
    /// Held by both writers from reading the stored build to storing the new one (R96).
    writer: Mutex<()>,
    current: RwLock<ForbiddenBuild>,
}

impl ForbiddenCache {
    /// A cache holding the build for no active bundle.
    pub fn new(cfg: Arc<DaemonConfig>, ifaces: Arc<dyn HostInterfaces>) -> Self {
        let first = build_forbidden(&cfg, None, ifaces.as_ref());
        Self {
            cfg,
            ifaces,
            writer: Mutex::new(()),
            current: RwLock::new(first),
        }
    }

    /// What the adapter and the API read now (`DeployInputs::forbidden` returns `current().set`).
    pub fn current(&self) -> ForbiddenBuild {
        self.current
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// The compile input of an apply: only `implicit` matters there, because the compiler
    /// takes the governed backends from the bundle it compiles.
    pub fn for_compile(&self) -> ForbiddenDestinations {
        let built = build_forbidden(&self.cfg, None, self.ifaces.as_ref());
        Arc::unwrap_or_clone(built.set)
    }

    /// Re-enumerates interfaces, rebuilds from `active`, stores and returns. Only start-up and
    /// `ApplyBundle` call it.
    pub fn rebuild(&self, active: Option<&PolicyIr>) -> ForbiddenBuild {
        let _w = self.writer.lock().unwrap_or_else(PoisonError::into_inner);
        let built = build_forbidden(&self.cfg, active, self.ifaces.as_ref());
        self.store(built)
    }

    /// Re-enumerates interfaces only: keeps the stored `tool_backends`, recomputes `implicit`
    /// and `listener_addrs`, stores and returns. The probe's entry point (R96).
    pub fn refresh_interfaces(&self) -> ForbiddenBuild {
        let _w = self.writer.lock().unwrap_or_else(PoisonError::into_inner);
        let kept = self.current().set.tool_backends.clone();
        let fresh = build_forbidden(&self.cfg, None, self.ifaces.as_ref());
        let set = ForbiddenDestinations {
            tool_backends: kept,
            implicit: fresh.set.implicit.clone(),
        };
        self.store(ForbiddenBuild {
            set: Arc::new(set),
            listener_addrs: fresh.listener_addrs,
        })
    }

    fn store(&self, built: ForbiddenBuild) -> ForbiddenBuild {
        let mut slot = self.current.write().unwrap_or_else(PoisonError::into_inner);
        *slot = built.clone();
        built
    }
}

impl std::fmt::Debug for ForbiddenCache {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ForbiddenCache")
            .field("current", &self.current())
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
#[path = "forbidden_tests.rs"]
mod tests;
