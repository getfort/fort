//! Provider hosts (design/08 §2.6, §3.6): validation of operator-supplied endpoints (PRV-005),
//! the endpoints each profile renders, and extraction of every destination for PRV-010.

use std::net::IpAddr;
use std::str::FromStr;

use fort_core::policy_ir::{HostPattern, IpNet};
use fort_core::provider::{AZURE_SUFFIXES, CompatAuth, ProfileError, ProviderParams};
use fort_core::toolhost::HostOrNet;

/// One rendered endpoint.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Endpoint {
    pub host: String,
    pub port: u16,
    /// `None` for the fixed-host kinds, which have no path.
    pub path: Option<String>,
    pub allowed_ips: Vec<IpNet>,
}

/// The hosts of the kinds with a fixed host: an openai-compatible endpoint may not use them.
const FIXED_HOSTS: [(&str, &str); 2] = [
    ("api.openai.com", "use kind openai"),
    ("api.anthropic.com", "use kind anthropic"),
];

fn bad(why: &str) -> ProfileError {
    ProfileError::InvalidParams(why.to_owned())
}

/// `scheme://host[:port][/path]` of an already validated `EndpointUrl`.
pub(crate) struct Url<'a> {
    pub https: bool,
    pub host: &'a str,
    pub port: Option<u16>,
    pub path: &'a str,
}

pub(crate) fn parse_url(s: &str) -> Option<Url<'_>> {
    let (https, rest) = match s.strip_prefix("https://") {
        Some(r) => (true, r),
        None => (false, s.strip_prefix("http://")?),
    };
    let (authority, path) = rest.find('/').map_or((rest, ""), |i| rest.split_at(i));
    let (host, port) = match authority.strip_prefix('[') {
        Some(v6) => {
            let (host, after) = v6.split_once(']')?;
            (host, after.strip_prefix(':'))
        }
        None => match authority.rsplit_once(':') {
            Some((h, p)) => (h, Some(p)),
            None => (authority, None),
        },
    };
    let port = match port {
        Some(p) => Some(p.parse().ok()?),
        None => None,
    };
    Some(Url {
        https,
        host,
        port,
        path,
    })
}

/// Loopback, unspecified, link-local and metadata ranges: never a provider destination.
fn forbidden_nets() -> Vec<(IpAddr, u8)> {
    let v = |s: &str, p| (IpAddr::from_str(s).unwrap_or(IpAddr::from([0, 0, 0, 0])), p);
    vec![
        v("127.0.0.0", 8),
        v("0.0.0.0", 8),
        v("169.254.0.0", 16),
        v("::1", 128),
        v("::", 128),
        v("fe80::", 10),
        v("fd00:ec2::254", 128),
    ]
}

/// The bits of `ip` as a 128-bit value, IPv4 mapped into `::ffff:0:0/96`.
fn bits(ip: IpAddr) -> (u128, u8) {
    match ip {
        IpAddr::V4(a) => (a.to_ipv6_mapped().to_bits(), 96),
        IpAddr::V6(a) => match a.to_ipv4_mapped() {
            Some(v4) => (v4.to_ipv6_mapped().to_bits(), 96),
            None => (a.to_bits(), 0),
        },
    }
}

/// Whether `a/pa` and `b/pb` share an address (both in the mapped 128-bit space).
fn overlap((a, pa): (IpAddr, u8), (b, pb): (IpAddr, u8)) -> bool {
    let ((x, ox), (y, oy)) = (bits(a), bits(b));
    let (la, lb) = (u32::from(pa) + u32::from(ox), u32::from(pb) + u32::from(oy));
    let len = la.min(lb).min(128);
    let mask = if len == 0 {
        0
    } else {
        u128::MAX << (128 - len)
    };
    x & mask == y & mask
}

fn net(n: &IpNet) -> (IpAddr, u8) {
    (n.addr(), n.prefix())
}

fn forbidden(n: (IpAddr, u8)) -> bool {
    forbidden_nets().into_iter().any(|f| overlap(f, n))
}

/// RFC 1918 or ULA, wholly.
fn private(n: (IpAddr, u8)) -> bool {
    let v = |s: &str, p| (IpAddr::from_str(s).unwrap_or(IpAddr::from([0, 0, 0, 0])), p);
    let ranges = [
        v("10.0.0.0", 8),
        v("172.16.0.0", 12),
        v("192.168.0.0", 16),
        v("fc00::", 7),
    ];
    ranges.into_iter().any(|r| {
        let full = |(a, p): (IpAddr, u8)| u32::from(p) + u32::from(bits(a).1);
        full(r) <= full(n) && overlap(r, n)
    })
}

/// The address rules of an openai-compatible endpoint (PRV-005): its `allowed_ips` and, when
/// the host is an IP literal, the host itself.
fn addresses(host_str: &str, allowed_ips: &[IpNet]) -> Result<(), ProfileError> {
    // An IPv6 net that embeds IPv4 (NAT64, 6to4, mapped, …) could reach a forbidden IPv4
    // destination through translation: IPv4 destinations are written as IPv4.
    let embeds_v4 = |n: &IpNet| n.addr().is_ipv6() && n.overlaps_ipv4();
    if allowed_ips.iter().any(embeds_v4) {
        return Err(bad(
            "an IPv6 allowed_ips entry must not embed IPv4 addresses",
        ));
    }
    if allowed_ips.iter().any(|n| forbidden(net(n))) {
        return Err(bad(
            "allowed_ips must not cover loopback, link-local or metadata addresses",
        ));
    }
    if let Ok(ip) = IpAddr::from_str(host_str) {
        let host = (ip, if ip.is_ipv4() { 32 } else { 128 });
        if IpNet::new(host.0, host.1).is_ok_and(|n| embeds_v4(&n)) {
            return Err(bad(
                "an IPv6 base_url address must not embed an IPv4 address",
            ));
        }
        if forbidden(host) {
            return Err(bad(
                "base_url host must not be loopback, link-local or metadata",
            ));
        }
        if private(host)
            && !allowed_ips
                .iter()
                .any(|n| overlap(net(n), host) && private(net(n)))
        {
            return Err(bad(
                "a private base_url address must lie inside an allowed_ips entry",
            ));
        }
    }
    Ok(())
}

/// openai-compatible (PRV-005): one endpoint from `base_url`, or an error naming the rule.
pub(crate) fn compat(
    p: &ProviderParams,
    allow_insecure_http: bool,
) -> Result<Vec<Endpoint>, ProfileError> {
    let ProviderParams::OpenaiCompatible {
        base_url,
        allowed_ips,
        ..
    } = p
    else {
        return Err(bad("parameters are not openai-compatible"));
    };
    let u = parse_url(base_url.as_str()).ok_or_else(|| bad("base_url does not parse"))?;
    if u.host.contains('*') {
        return Err(bad("base_url host must not be a wildcard"));
    }
    if u.host == "localhost" || u.host.ends_with(".localhost") {
        return Err(bad("base_url host must not be loopback"));
    }
    if let Some((_, why)) = FIXED_HOSTS.iter().find(|(h, _)| *h == u.host) {
        return Err(bad(why));
    }
    addresses(u.host, allowed_ips)?;
    if !u.https {
        let all_private = !allowed_ips.is_empty() && allowed_ips.iter().all(|n| private(net(n)));
        if !allow_insecure_http || !all_private {
            return Err(bad(
                "http needs providers.allow_insecure_http and private allowed_ips only",
            ));
        }
    }
    let prefix = u.path.trim_end_matches('/');
    Ok(vec![Endpoint {
        host: u.host.to_owned(),
        port: u.port.unwrap_or(if u.https { 443 } else { 80 }),
        path: Some(format!("{prefix}/**")),
        allowed_ips: allowed_ips.clone(),
    }])
}

/// `^[a-z0-9][a-z0-9-]{1,62}[a-z0-9]$`.
fn azure_resource(r: &str) -> bool {
    let ok = |c: u8| c.is_ascii_lowercase() || c.is_ascii_digit();
    (3..=64).contains(&r.len())
        && r.bytes().all(|c| ok(c) || c == b'-')
        && r.bytes().next().is_some_and(ok)
        && r.bytes().last().is_some_and(ok)
}

/// azure-openai (PRV-005): `/openai/**`, and `/models/**` on `services.ai.azure.com`.
pub(crate) fn azure(p: &ProviderParams) -> Result<Vec<Endpoint>, ProfileError> {
    let ProviderParams::AzureOpenai { endpoint, .. } = p else {
        return Err(bad("parameters are not azure-openai"));
    };
    let u = parse_url(endpoint.as_str()).ok_or_else(|| bad("endpoint does not parse"))?;
    if !u.https || u.port.is_some() || !matches!(u.path, "" | "/") {
        return Err(bad(
            "endpoint must be https://<resource>.<suffix> with no port or path",
        ));
    }
    let suffix = AZURE_SUFFIXES.iter().find(|s| {
        u.host
            .strip_suffix(*s)
            .and_then(|r| r.strip_suffix('.'))
            .is_some_and(azure_resource)
    });
    let suffix = suffix.ok_or_else(|| bad("endpoint must be <resource>.<allowed Azure suffix>"))?;
    let at = |path: &str| Endpoint {
        host: u.host.to_owned(),
        port: 443,
        path: Some(path.to_owned()),
        allowed_ips: Vec::new(),
    };
    let mut out = vec![at("/openai/**")];
    if *suffix == "services.ai.azure.com" {
        out.push(at("/models/**"));
    }
    Ok(out)
}

/// bedrock: per region, the runtime host (and its FIPS twin).
pub(crate) fn bedrock(p: &ProviderParams) -> Result<Vec<Endpoint>, ProfileError> {
    let ProviderParams::Bedrock { regions, fips, .. } = p else {
        return Err(bad("parameters are not bedrock"));
    };
    if !(1..=8).contains(&regions.len()) {
        return Err(bad("bedrock needs 1-8 regions"));
    }
    let mut out = Vec::new();
    for r in regions {
        let host = |prefix: &str| Endpoint {
            host: format!("{prefix}.{}.amazonaws.com", r.as_str()),
            port: 443,
            path: Some("/model/**".to_owned()),
            allowed_ips: Vec::new(),
        };
        out.push(host("bedrock-runtime"));
        if *fips {
            out.push(host("bedrock-runtime-fips"));
        }
    }
    Ok(out)
}

/// The Vertex host of location `l` (design/08 §2.6).
pub(crate) fn vertex_host(l: &str) -> String {
    match l {
        "global" => "aiplatform.googleapis.com".to_owned(),
        "us" => "aiplatform.us.rep.googleapis.com".to_owned(),
        "eu" => "aiplatform.eu.rep.googleapis.com".to_owned(),
        _ => format!("{l}-aiplatform.googleapis.com"),
    }
}

fn vertex_location(l: &str) -> bool {
    let mut parts = l.split('-');
    let first = parts.next().unwrap_or_default();
    !first.is_empty()
        && first.bytes().all(|c| c.is_ascii_lowercase())
        && l.len() <= 32
        && parts.all(|p| {
            !p.is_empty()
                && p.bytes()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
        })
}

fn vertex_project(p: &str) -> bool {
    let b = p.as_bytes();
    (6..=30).contains(&b.len())
        && b.first().is_some_and(u8::is_ascii_lowercase)
        && b.last()
            .is_some_and(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
        && b.iter()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'-')
}

/// vertex: per location, the project- and location-scoped `/v1` and `/v1beta1` paths.
pub(crate) fn vertex(p: &ProviderParams) -> Result<Vec<Endpoint>, ProfileError> {
    let ProviderParams::Vertex {
        project_id,
        regions,
        ..
    } = p
    else {
        return Err(bad("parameters are not vertex"));
    };
    if !vertex_project(project_id) {
        return Err(bad("vertex project id is not a Google Cloud project id"));
    }
    if !(1..=8).contains(&regions.len()) || !regions.iter().all(|l| vertex_location(l)) {
        return Err(bad("vertex needs 1-8 valid locations"));
    }
    let mut out = Vec::new();
    for l in regions {
        for v in ["v1", "v1beta1"] {
            out.push(Endpoint {
                host: vertex_host(l),
                port: 443,
                path: Some(format!("/{v}/projects/{project_id}/locations/{l}/**")),
                allowed_ips: Vec::new(),
            });
        }
    }
    Ok(out)
}

/// Every destination `p` names (PRV-010): extraction only, never validation, so an invalid
/// record still yields all of its hosts, IP literals and `allowed_ips`. Sorted, deduplicated.
pub(crate) fn destinations(p: &ProviderParams) -> Vec<HostOrNet> {
    let mut out = Vec::new();
    let mut host = |h: &str| match IpAddr::from_str(h) {
        Ok(ip) => out.push(HostOrNet::Ip(ip)),
        Err(_) => {
            if let Ok(h) = HostPattern::new(h) {
                out.push(HostOrNet::Host(h));
            }
        }
    };
    match p {
        ProviderParams::Anthropic { .. } => host("api.anthropic.com"),
        ProviderParams::Openai {} => host("api.openai.com"),
        ProviderParams::OpenaiCompatible { base_url, .. } => {
            host(parse_url(base_url.as_str()).map_or("", |u| u.host));
        }
        ProviderParams::AzureOpenai { endpoint, .. } => {
            host(parse_url(endpoint.as_str()).map_or("", |u| u.host));
        }
        ProviderParams::Bedrock { regions, .. } => {
            for r in regions {
                host(&format!("bedrock-runtime.{}.amazonaws.com", r.as_str()));
                host(&format!(
                    "bedrock-runtime-fips.{}.amazonaws.com",
                    r.as_str()
                ));
            }
        }
        ProviderParams::Vertex { regions, .. } => {
            for l in regions {
                host(&vertex_host(l));
            }
        }
    }
    if let ProviderParams::OpenaiCompatible { allowed_ips, .. } = p {
        out.extend(allowed_ips.iter().copied().map(HostOrNet::Net));
    }
    out.sort_by_key(|d| format!("{d:?}"));
    out.dedup();
    out
}

/// The credential auth line pair of an openai-compatible key.
pub(crate) fn compat_auth(auth: &CompatAuth) -> Option<(&'static str, String)> {
    match auth {
        CompatAuth::Bearer {} => Some(("bearer", "authorization".to_owned())),
        CompatAuth::Header { name } => Some(("header", name.as_str().to_owned())),
        CompatAuth::None {} => None,
    }
}
