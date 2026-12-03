//! `arc_egress_<name>` rules (design/06 §3.12.3): one endpoint per egress rule, `enforce`,
//! never `tls: skip`, never uninspected credentials (POL-019).

use std::collections::BTreeMap;

use fort_core::policy_ir::{
    AccessPreset, BinaryPattern, EgressIntent, EgressKind, HttpMethodOrAny, IpNet, RestAccess,
};

use crate::pb::openshell::sandbox::v1::{
    L7Allow, L7Rule, NetworkAccessPreset, NetworkBinary, NetworkEndpoint, NetworkEnforcementMode,
    NetworkPolicyRule, NetworkTlsMode,
};

pub(crate) fn binaries(b: &[BinaryPattern]) -> Vec<NetworkBinary> {
    b.iter()
        .map(|p| NetworkBinary {
            path: p.as_str().to_owned(),
        })
        .collect()
}

pub(crate) fn nets(n: &[IpNet]) -> Vec<String> {
    n.iter()
        .map(|n| format!("{}/{}", n.addr(), n.prefix()))
        .collect()
}

fn method(m: HttpMethodOrAny) -> &'static str {
    match m {
        HttpMethodOrAny::Get => "GET",
        HttpMethodOrAny::Head => "HEAD",
        HttpMethodOrAny::Options => "OPTIONS",
        HttpMethodOrAny::Post => "POST",
        HttpMethodOrAny::Put => "PUT",
        HttpMethodOrAny::Patch => "PATCH",
        HttpMethodOrAny::Delete => "DELETE",
        HttpMethodOrAny::Any => "*",
    }
}

fn preset(p: AccessPreset) -> NetworkAccessPreset {
    match p {
        AccessPreset::ReadOnly => NetworkAccessPreset::ReadOnly,
        AccessPreset::ReadWrite => NetworkAccessPreset::ReadWrite,
        AccessPreset::Full => NetworkAccessPreset::Full,
    }
}

fn endpoint(e: &EgressIntent) -> NetworkEndpoint {
    let mut ep = NetworkEndpoint {
        host: e.host.as_str().to_owned(),
        ports: e.ports.iter().copied().map(u32::from).collect(),
        tls: NetworkTlsMode::Unspecified as i32,
        enforcement: NetworkEnforcementMode::Enforce as i32,
        allowed_ips: nets(&e.allowed_ips),
        ..NetworkEndpoint::default()
    };
    match &e.kind {
        EgressKind::Tcp => {}
        EgressKind::Rest(access) => {
            "rest".clone_into(&mut ep.protocol);
            match access {
                RestAccess::Preset(p) => ep.access = preset(*p) as i32,
                RestAccess::Rules(rs) => {
                    ep.rules = rs
                        .iter()
                        .map(|r| L7Rule {
                            allow: Some(L7Allow {
                                method: method(r.method).to_owned(),
                                path: r.path.as_str().to_owned(),
                                ..L7Allow::default()
                            }),
                        })
                        .collect();
                }
            }
        }
    }
    ep
}

/// One rule per egress rule, keyed `arc_egress_<name>`.
pub(crate) fn egress(rules: &[EgressIntent]) -> BTreeMap<String, NetworkPolicyRule> {
    rules
        .iter()
        .map(|e| {
            let key = format!("arc_egress_{}", e.name.as_str());
            let rule = NetworkPolicyRule {
                name: key.clone(),
                endpoints: vec![endpoint(e)],
                binaries: binaries(&e.binaries),
            };
            (key, rule)
        })
        .collect()
}
