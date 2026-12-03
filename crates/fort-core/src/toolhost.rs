//! Tool-host data: tool-server ids, states and statuses, tool-secret metadata and the forbidden
//! destination set (design/10 §2.2, §2.3, §3.10; R78, R88).
//!
//! Data only. `fort-toolhost` re-exports these types and owns the behaviour (containers, the
//! secret store, the relay, and `forbidden::build_forbidden`, the only producer of a
//! [`ForbiddenDestinations`]). The matching helpers here are pure and fail closed: when a host
//! pattern could overlap a forbidden one, it is treated as matching, and an IPv6 address or net
//! that can reach IPv4 hosts (6to4, NAT64 and the other IPv4-embedding forms) is also compared
//! with the IPv4 entries.

use std::collections::BTreeSet;
use std::fmt;
use std::net::{IpAddr, SocketAddr};
use std::str::FromStr;

use serde::{Deserialize, Serialize};
use ulid::Ulid;

use crate::actor::ActorRef;
use crate::error::InvalidValue;
use crate::ids::{ProjectId, digest_newtype, ulid_id};
use crate::policy_ir::names::embedded_ipv4;
use crate::policy_ir::{HostPattern, IpNet, ServerName};
use crate::time::TimestampMs;

pub use crate::policy_ir::SecretName;

/// A tool server's name: one name type for the IR, toolhost and the store.
pub type ToolServerName = ServerName;

ulid_id!(
    /// A tool server (design/15 `tool_servers.id`); names the `tools:<id>` ledger stream.
    ToolServerId
);

digest_newtype!(
    /// SHA-256 over a tool server's canonical spec and the versions of the secrets it uses; a
    /// change triggers a rolling replace (design/10 §2.2).
    SpecHash
);

/// A destination a tool server's container may reach, or that agents may never reach.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum BackendHost {
    /// A host name, wildcard host or IP literal.
    Host {
        /// The host.
        host: HostPattern,
        /// `None` = all ports.
        ports: Option<BTreeSet<u16>>,
    },
    /// A network.
    Cidr {
        /// The network.
        net: IpNet,
        /// `None` = all ports.
        ports: Option<BTreeSet<u16>>,
    },
}

/// Why a tool server failed, without free text from Docker (`snake_case` in the ledger's
/// `tool_server_failed.kind` and in `ToolServerStatus.last_error`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ToolHostErrorKind {
    /// Docker is not reachable.
    DockerUnavailable,
    /// A Docker call timed out.
    DockerTimeout,
    /// The image pull failed.
    PullFailed,
    /// The pulled image's digest differs from the pinned one (TLH-004).
    DigestMismatch,
    /// Registry credentials are missing or invalid.
    RegistryAuth,
    /// The image runs as root (TLH-011).
    RootImage,
    /// A referenced secret does not exist.
    SecretMissing,
    /// The secret store failed.
    SecretStore,
    /// The container never passed its health check.
    HealthTimeout,
    /// The `fort-tools` network is missing or misconfigured.
    Network,
    /// A resource request is above the configured maximum.
    ResourceLimit,
    /// The state store failed.
    Store,
    /// The container keeps crashing.
    CrashLoop,
    /// A rolling update failed.
    UpdateFailed,
}

/// The lifecycle state of a tool server (design/10 §3.4).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ToolServerState {
    /// Pulling the image.
    Pulling,
    /// Container created, not yet healthy.
    Starting,
    /// Serving.
    Healthy,
    /// Health checks failing.
    Unhealthy,
    /// Restarting too often.
    CrashLoop,
    /// A rolling update failed; the previous revision keeps serving if it can.
    UpdateFailed,
    /// Being stopped.
    Stopping,
    /// Stopped.
    Stopped,
    /// Failed; see `last_error`.
    Failed,
}

/// What `ToolHost::ensure` and `status` report.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ToolServerStatus {
    /// The tool server.
    pub id: ToolServerId,
    /// Its state.
    pub state: ToolServerState,
    /// The Docker container, if one exists.
    pub container_id: Option<String>,
    /// Container IP on `fort-tools` and port, when known.
    pub endpoint: Option<SocketAddr>,
    /// The spec the container runs.
    pub spec_hash: SpecHash,
    /// Restarts so far.
    pub restarts: u32,
    /// The last failure, as a kind only.
    pub last_error: Option<ToolHostErrorKind>,
}

/// What a tool secret holds.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SecretKind {
    /// An opaque value injected as an environment variable.
    Opaque,
    /// Registry credentials: JSON `{"server","username","password"}`.
    Registry,
}

/// A tool secret's metadata; never its value (design/10 §2.3).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SecretMeta {
    /// The project.
    pub project: ProjectId,
    /// The secret's name.
    pub name: SecretName,
    /// What it holds.
    pub kind: SecretKind,
    /// Current version, from 1.
    pub version: u32,
    /// Who created it.
    pub created_by: ActorRef,
    /// Who last set it.
    pub updated_by: ActorRef,
    /// When it was created.
    pub created_at: TimestampMs,
    /// When it was last set.
    pub updated_at: TimestampMs,
}

/// One endpoint host, IP literal or `allowed_ips` entry to check against the forbidden set.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum HostOrNet {
    /// A host name or wildcard host.
    Host(HostPattern),
    /// An IP literal.
    Ip(IpAddr),
    /// A network.
    Net(IpNet),
}

/// Destinations agents may never reach (design/10 §3.10). Built only by
/// `fort-toolhost::forbidden`; named by the compiler, the adapter and the API.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ForbiddenDestinations {
    /// Declared backends of every governed tool server, all projects.
    pub tool_backends: Vec<(ToolServerName, BackendHost)>,
    /// Always forbidden: the tools subnet, docker0, and every non-loopback listener address of
    /// fortd and the gateway (R61, R75).
    pub implicit: Vec<BackendHost>,
}

impl ForbiddenDestinations {
    /// The governed tool server whose backend `target` may reach, if any. Ports are ignored, so
    /// the answer errs towards a match.
    pub fn tool_backends_match(&self, target: &HostOrNet) -> Option<&ToolServerName> {
        self.tool_backends
            .iter()
            .find(|(_, b)| backend_matches(b, target))
            .map(|(name, _)| name)
    }

    /// True if `target` may reach a governed backend, an implicit destination or the E0607 set
    /// ([`RESERVED_EGRESS`], which also refuses hosts that read as IPv4 addresses): PRV-010's
    /// whole set (R81, R88).
    pub fn matches_any(&self, target: &HostOrNet) -> bool {
        self.tool_backends_match(target).is_some()
            || self.implicit.iter().any(|b| backend_matches(b, target))
            || RESERVED_EGRESS.matches(target)
    }
}

/// The E0607 set: egress destinations every agent is refused (design/01 §2.4).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReservedEgress {
    /// Exact hosts or `*.suffix` wildcards.
    pub hosts: &'static [&'static str],
    /// Networks, as canonical CIDR text.
    pub nets: &'static [&'static str],
}

/// The E0607 set, declared once (R88); any unspecified address is reserved too.
pub const RESERVED_EGRESS: ReservedEgress = ReservedEgress {
    hosts: &[
        "localhost",
        "*.localhost",
        "host.openshell.internal",
        "*.openshell.internal",
        "metadata.google.internal",
        "169.254.169.254",
    ],
    nets: &[
        "127.0.0.0/8",
        "::1/128",
        "169.254.0.0/16",
        "fe80::/10",
        "0.0.0.0/8",
    ],
};

impl ReservedEgress {
    /// True if `target` may reach a reserved host, network or the unspecified address, or is a
    /// host name whose last label starts with a digit (`0x7f000001`): resolvers read such a name
    /// as an IPv4 address (`inet_aton`), and no top-level domain starts with a digit.
    pub fn matches(&self, target: &HostOrNet) -> bool {
        let unspecified = [IpAddr::from([0u8; 4]), IpAddr::from([0u16; 8])].map(Span::addr);
        spans_overlap(&unspecified, target)
            || disguised_ip(target)
            || self.hosts.iter().any(|h| match HostPattern::from_str(h) {
                Ok(host) => host_matches(&host, target),
                Err(_) => true,
            })
            || self.nets.iter().any(|n| match IpNet::from_str(n) {
                Ok(net) => net_matches(&net, target),
                Err(_) => true,
            })
    }
}

fn backend_matches(b: &BackendHost, target: &HostOrNet) -> bool {
    match b {
        BackendHost::Host { host, .. } => host_matches(host, target),
        BackendHost::Cidr { net, .. } => net_matches(net, target),
    }
}

/// `forbidden` is a host pattern (maybe an IP literal).
fn host_matches(forbidden: &HostPattern, target: &HostOrNet) -> bool {
    if let Ok(ip) = forbidden.as_str().parse::<IpAddr>() {
        return spans_overlap(&ip_spans(ip), target);
    }
    match target {
        HostOrNet::Host(h) => patterns_overlap(forbidden.as_str(), h.as_str()),
        HostOrNet::Ip(_) | HostOrNet::Net(_) => false,
    }
}

fn net_matches(forbidden: &IpNet, target: &HostOrNet) -> bool {
    spans_overlap(&net_spans(forbidden), target)
}

/// A host name that is not an IP literal but whose last label starts with a digit.
fn disguised_ip(target: &HostOrNet) -> bool {
    match target {
        HostOrNet::Host(h) => {
            h.as_str().parse::<IpAddr>().is_err()
                && h.as_str()
                    .rsplit('.')
                    .next()
                    .is_some_and(|l| l.starts_with(|c: char| c.is_ascii_digit()))
        }
        HostOrNet::Ip(_) | HostOrNet::Net(_) => false,
    }
}

/// A block of the IPv6 address space: the top `prefix` bits of `bits`. IPv4 is placed at its
/// mapped form (`::ffff:a.b.c.d`), so `::/0` holds every IPv4 address and `::ffff:127.0.0.1` is
/// loopback.
#[derive(Clone, Copy)]
struct Span {
    bits: u128,
    prefix: u32,
}

impl Span {
    fn addr(ip: IpAddr) -> Self {
        Self {
            bits: v6_bits(ip),
            prefix: 128,
        }
    }

    /// Two blocks overlap when one holds the other.
    fn overlaps(self, other: Self) -> bool {
        let host_bits = 128 - self.prefix.min(other.prefix).min(128);
        self.bits.checked_shr(host_bits).unwrap_or(0)
            == other.bits.checked_shr(host_bits).unwrap_or(0)
    }
}

/// True if any block of `forbidden` overlaps any block `target` may reach.
fn spans_overlap(forbidden: &[Span], target: &HostOrNet) -> bool {
    let target = match target {
        HostOrNet::Ip(ip) => ip_spans(*ip),
        HostOrNet::Host(h) => h.as_str().parse().map(ip_spans).unwrap_or_default(),
        HostOrNet::Net(n) => net_spans(n),
    };
    forbidden
        .iter()
        .any(|f| target.iter().any(|t| f.overlaps(*t)))
}

/// The address and, for an IPv6 address that spells an IPv4 one (6to4, NAT64, …), that IPv4
/// address too.
fn ip_spans(ip: IpAddr) -> Vec<Span> {
    let embedded = match ip {
        IpAddr::V6(v6) => embedded_ipv4(v6).map(|v4| Span::addr(IpAddr::V4(v4))),
        IpAddr::V4(_) => None,
    };
    std::iter::once(Span::addr(ip)).chain(embedded).collect()
}

/// The net and, for an IPv6 net that overlaps an IPv4-embedding range, every IPv4 address:
/// `IpNet` refuses an IPv6 net inside such a range, so an overlapping one holds the whole range.
fn net_spans(net: &IpNet) -> Vec<Span> {
    let prefix = match net.addr() {
        IpAddr::V4(_) => u32::from(net.prefix()) + 96,
        IpAddr::V6(_) => u32::from(net.prefix()),
    };
    let own = Span {
        bits: v6_bits(net.addr()),
        prefix,
    };
    let all_ipv4 = (net.addr().is_ipv6() && net.overlaps_ipv4()).then_some(Span {
        bits: 0xffff_u128 << 32,
        prefix: 96,
    });
    std::iter::once(own).chain(all_ipv4).collect()
}

fn v6_bits(ip: IpAddr) -> u128 {
    match ip {
        IpAddr::V4(v4) => (0xffff_u128 << 32) | u128::from(v4.to_bits()),
        IpAddr::V6(v6) => v6.to_bits(),
    }
}

/// Could two host patterns name the same host? Labels are compared from the right; a label with
/// a wildcard matches anything from there on, so the answer errs towards an overlap.
fn patterns_overlap(a: &str, b: &str) -> bool {
    let mut left = a.rsplit('.');
    let mut right = b.rsplit('.');
    loop {
        match (left.next(), right.next()) {
            (None, None) => return true,
            (Some(x), Some(y)) if x.contains('*') || y.contains('*') => return true,
            (Some(x), Some(y)) if x.eq_ignore_ascii_case(y) => {}
            _ => return false,
        }
    }
}

impl fmt::Display for HostOrNet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Host(h) => f.write_str(h.as_str()),
            Self::Ip(ip) => write!(f, "{ip}"),
            Self::Net(n) => write!(f, "{n}"),
        }
    }
}

#[cfg(test)]
#[path = "toolhost_tests.rs"]
mod tests;
