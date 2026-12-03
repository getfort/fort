//! Host and egress checks: POL-013, POL-014, E0607 (design/01 §3.4), and the overlap rules every
//! destination check uses. Overlap is conservative: a false positive rejects a bundle, so any
//! doubt counts as an overlap.

use std::collections::BTreeSet;
use std::net::IpAddr;
use std::str::FromStr;

use fort_core::policy_ir::{BackendTarget, HostPattern, IpNet, ProjectName, RepoPath};
use fort_core::toolhost::{BackendHost, HostOrNet, RESERVED_EGRESS};

use crate::compile::CompileEnv;
use crate::diag::{DiagCode, DiagOrigin, Diagnostic, Severity};
use crate::schema::SchemaBundle;
use crate::schema::egress::Egress;
use crate::yaml::Span;

/// A destination: a host name or pattern, an address or a network.
#[derive(Clone, Debug)]
pub(crate) struct Target {
    orig: HostOrNet,
    shape: Shape,
}

#[derive(Clone, Debug)]
enum Shape {
    Name(String),
    Net(Net),
}

/// A range of the IPv6 space, IPv4 as its mapped form (`::ffff:a.b.c.d`).
#[derive(Clone, Copy, Debug)]
struct Net {
    bits: u128,
    len: u32,
    /// Written as IPv4.
    v4: bool,
    /// An IPv6 range holding addresses that reach IPv4 (NAT64, 6to4, compatible, `::/0`).
    holds_v4: bool,
}

const MAPPED: u128 = 0xffff << 32;

fn net_of(addr: IpAddr, prefix: u8) -> Net {
    match addr {
        IpAddr::V4(a) => Net {
            bits: MAPPED | u128::from(a.to_bits()),
            len: 96 + u32::from(prefix.min(32)),
            v4: true,
            holds_v4: true,
        },
        IpAddr::V6(a) => match a.to_ipv4_mapped() {
            Some(v4) if prefix >= 96 => net_of(IpAddr::V4(v4), prefix - 96),
            // A literal that only spells an IPv4 address (`64:ff9b::7f00:1`) is not a valid
            // `IpNet`: it reaches IPv4.
            _ => Net {
                bits: a.to_bits(),
                len: u32::from(prefix.min(128)),
                v4: false,
                holds_v4: IpNet::new(addr, prefix).map_or(true, |n| n.overlaps_ipv4()),
            },
        },
    }
}

fn single(ip: IpAddr) -> Net {
    net_of(ip, if ip.is_ipv4() { 32 } else { 128 })
}

impl Net {
    /// Prefix intersection; an IPv4 net and an IPv6 net that holds IPv4 space always overlap.
    fn overlaps(self, o: Self) -> bool {
        let shift = 128 - self.len.min(o.len);
        let top = |b: u128| b.checked_shr(shift).unwrap_or(0);
        top(self.bits) == top(o.bits)
            || (self.v4 && !o.v4 && o.holds_v4)
            || (o.v4 && !self.v4 && self.holds_v4)
    }
}

impl Target {
    /// A host pattern; an IP literal is a /32 or /128 net.
    pub(crate) fn host(h: &HostPattern) -> Self {
        let shape = match h.as_str().parse::<IpAddr>() {
            Ok(ip) => Shape::Net(single(ip)),
            Err(_) => Shape::Name(h.as_str().to_ascii_lowercase()),
        };
        Self {
            orig: HostOrNet::Host(h.clone()),
            shape,
        }
    }

    /// A network.
    pub(crate) fn net(n: &IpNet) -> Self {
        Self {
            orig: HostOrNet::Net(*n),
            shape: Shape::Net(net_of(n.addr(), n.prefix())),
        }
    }

    /// A provider endpoint or forbidden entry.
    pub(crate) fn of(t: &HostOrNet) -> Self {
        match t {
            HostOrNet::Host(h) => Self::host(h),
            HostOrNet::Net(n) => Self::net(n),
            HostOrNet::Ip(ip) => Self {
                orig: t.clone(),
                shape: Shape::Net(single(*ip)),
            },
        }
    }

    /// A tool server's backend address.
    pub(crate) fn backend(t: &BackendTarget) -> Self {
        match t {
            BackendTarget::Host(h) => Self::host(h),
            BackendTarget::Cidr(n) => Self::net(n),
        }
    }

    /// A forbidden backend and its ports.
    pub(crate) fn backend_host(b: &BackendHost) -> (Self, Option<&BTreeSet<u16>>) {
        match b {
            BackendHost::Host { host, ports } => (Self::host(host), ports.as_ref()),
            BackendHost::Cidr { net, ports } => (Self::net(net), ports.as_ref()),
        }
    }

    /// True when `self` is a network or an address.
    pub(crate) const fn is_net(&self) -> bool {
        matches!(self.shape, Shape::Net(_))
    }

    /// The host name when it has no wildcard (what the DNS check resolves).
    pub(crate) fn exact_name(&self) -> Option<&str> {
        match &self.shape {
            Shape::Name(n) if !n.contains('*') => Some(n),
            _ => None,
        }
    }

    /// Whether the two may reach a common destination. A name never overlaps a network: the
    /// name's addresses are the DNS check's (W0603).
    pub(crate) fn overlaps(&self, o: &Self) -> bool {
        match (&self.shape, &o.shape) {
            (Shape::Name(a), Shape::Name(b)) => host_overlap(a, b),
            (Shape::Net(a), Shape::Net(b)) => a.overlaps(*b),
            _ => false,
        }
    }
}

/// The label algorithm of design/01 §3.4, over lowercase patterns.
pub(crate) fn host_overlap(a: &str, b: &str) -> bool {
    let (mut x, mut y): (Vec<&str>, Vec<&str>) = (a.split('.').collect(), b.split('.').collect());
    let (am, bm) = (x.first() == Some(&"**"), y.first() == Some(&"**"));
    if am {
        x.remove(0);
    }
    if bm {
        y.remove(0);
    }
    if x.iter()
        .rev()
        .zip(y.iter().rev())
        .any(|(p, q)| !compat(p, q))
    {
        return false;
    }
    match (am, bm) {
        (false, false) => x.len() == y.len(),
        (true, false) => y.len() > x.len(),
        (false, true) => x.len() > y.len(),
        (true, true) => true,
    }
}

fn compat(x: &str, y: &str) -> bool {
    match (x.contains('*'), y.contains('*')) {
        (false, false) => x == y,
        (true, false) => glob(x, y),
        (false, true) => glob(y, x),
        (true, true) => true,
    }
}

/// `*` matches any sequence within a label.
fn glob(pattern: &str, s: &str) -> bool {
    let s: Vec<u8> = s.bytes().collect();
    // reach[j]: the pattern so far matches s[..j].
    let mut reach: Vec<bool> = std::iter::once(true)
        .chain(s.iter().map(|_| false))
        .collect();
    for c in pattern.bytes() {
        reach = if c == b'*' {
            let mut any = false;
            reach
                .iter()
                .map(|&r| {
                    any |= r;
                    any
                })
                .collect()
        } else {
            std::iter::once(false)
                .chain(reach.iter().zip(&s).map(|(&r, &b)| r && b == c))
                .collect()
        };
    }
    reach.last().copied().unwrap_or(false)
}

/// Ports overlap when either side has no list or the lists share a port.
pub(crate) fn ports_overlap(a: Option<&BTreeSet<u16>>, b: Option<&BTreeSet<u16>>) -> bool {
    match (a, b) {
        (Some(a), Some(b)) => !a.is_disjoint(b),
        _ => true,
    }
}

/// The E0607 set: fort-core's [`RESERVED_EGRESS`] test, or an overlap with any of its nets and
/// hosts (which also catches IPv6 nets holding reserved IPv4 space).
pub(crate) fn reserved(t: &Target) -> bool {
    RESERVED_EGRESS.matches(&t.orig)
        || RESERVED_EGRESS
            .nets
            .iter()
            .any(|n| IpNet::from_str(n).map_or(true, |n| t.overlaps(&Target::net(&n))))
        || RESERVED_EGRESS
            .hosts
            .iter()
            .any(|h| HostPattern::from_str(h).map_or(true, |h| t.overlaps(&Target::host(&h))))
}

/// Overlaps an implicit forbidden destination (tools subnet, docker0, listeners; ports ignored).
pub(crate) fn implicit(t: &Target, forbidden: &[BackendHost]) -> bool {
    forbidden
        .iter()
        .any(|b| t.overlaps(&Target::backend_host(b).0))
}

/// One egress destination of an agent: its host, or one `allowed_ips` entry.
pub(crate) struct EgressTarget<'a> {
    pub(crate) project: &'a ProjectName,
    pub(crate) file: &'a RepoPath,
    pub(crate) egress: &'a Egress,
    pub(crate) target: Target,
    pub(crate) span: Span,
}

/// Every egress host and `allowed_ips` entry of every agent.
pub(crate) fn egress_targets(b: &SchemaBundle) -> Vec<EgressTarget<'_>> {
    let mut out = Vec::new();
    for (project, docs) in &b.projects {
        for agent in docs.agents.values() {
            for egress in &agent.doc.egress {
                let one = |target, span| EgressTarget {
                    project,
                    file: &agent.file,
                    egress,
                    target,
                    span,
                };
                out.push(one(Target::host(&egress.host.value), egress.host.span));
                for ip in &egress.allowed_ips {
                    out.push(one(Target::net(&ip.value), ip.span));
                }
            }
        }
    }
    out
}

/// A diagnostic at `span` of `file`.
pub(crate) fn report(
    code: DiagCode,
    (file, span): (&RepoPath, Span),
    message: String,
    contract: Option<&'static str>,
    origin: DiagOrigin,
) -> Diagnostic {
    let mut d = span.error(code, file, message);
    d.contract = contract;
    d.origin = origin;
    if code.as_str().starts_with('W') {
        d.severity = Severity::Warning;
    }
    d
}

/// E0607 for each egress host and `allowed_ips` entry that may reach a reserved destination,
/// and E0603 (POL-013) for each egress host overlapping a provider host.
pub(crate) fn check(b: &SchemaBundle, env: &CompileEnv) -> Vec<Diagnostic> {
    let mut out = Vec::new();
    for t in egress_targets(b) {
        let name = t.egress.name.value.as_str();
        if reserved(&t.target) {
            let message = format!(
                "egress `{name}` may reach a reserved destination (loopback, link-local, metadata or an OpenShell name)"
            );
            out.push(report(
                DiagCode::E0607,
                (t.file, t.span),
                message,
                Some("POL-014"),
                DiagOrigin::Local,
            ));
        }
        if t.span == t.egress.host.span {
            out.extend(provider_overlap(&t, env));
        }
    }
    out
}

/// E0603: the egress host overlaps a shipped provider host or, server-side, an endpoint of a
/// provider registered in the project, declared or not.
fn provider_overlap(t: &EgressTarget<'_>, env: &CompileEnv) -> Option<Diagnostic> {
    let name = t.egress.name.value.as_str();
    let at = (t.file, t.span);
    if let Some((kind, host)) = env
        .provider_hosts
        .iter()
        .find(|(_, h)| t.target.overlaps(&Target::host(h)))
    {
        let message = format!(
            "egress `{name}` overlaps provider host `{host}` ({kind:?}); reach models through `providers`"
        );
        return Some(report(
            DiagCode::E0603,
            at,
            message,
            Some("POL-013"),
            DiagOrigin::Local,
        ));
    }
    let registered = env.server.as_ref()?.registered_providers.get(t.project)?;
    let (provider, _) = registered
        .iter()
        .find(|(_, ends)| ends.iter().any(|e| t.target.overlaps(&Target::of(e))))?;
    let message = format!(
        "egress `{name}` overlaps an endpoint of provider `{provider}`; reach it through `providers`"
    );
    Some(report(
        DiagCode::E0603,
        at,
        message,
        Some("POL-013"),
        DiagOrigin::Server,
    ))
}

#[cfg(test)]
#[path = "hosts_tests.rs"]
mod tests;
