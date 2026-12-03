//! An agent's egress entry (design/01 §2.4.3). Reserved and overlapping destinations (E0601,
//! E0603, E0606, E0607) are checked by M02c; the binaries subset (E0208) by the agent.

use std::collections::BTreeSet;

use fort_core::policy_ir::{
    AccessPreset, BinaryPattern, EgressKind, EgressName, HostPattern, HttpMethodOrAny, IpNet,
    PathGlob, RestAccess, RestRule,
};

use super::common::{Ctx, Fields, all, optional};
use super::reserved::Place;
use super::values::{binaries, cidr, host, ports};
use crate::diag::DiagCode;
use crate::yaml::{Span, Spanned, Value};

/// One egress entry.
#[derive(Clone, Debug, PartialEq)]
pub(crate) struct Egress {
    /// Unique within the agent.
    pub(crate) name: Spanned<EgressName>,
    /// The destination.
    pub(crate) host: Spanned<HostPattern>,
    /// 1–16 ports.
    pub(crate) ports: BTreeSet<u16>,
    /// REST (preset or rules) or opaque TCP.
    pub(crate) kind: EgressKind,
    /// Private ranges reachable through a wildcard host.
    pub(crate) allowed_ips: Vec<Spanned<IpNet>>,
    /// A subset of the agent's binaries; empty = all of them.
    pub(crate) binaries: Vec<Spanned<BinaryPattern>>,
    /// The whole entry.
    pub(crate) span: Span,
}

const KNOWN: &[&str] = &[
    "name",
    "host",
    "ports",
    "protocol",
    "access",
    "rules",
    "allowed_ips",
    "binaries",
];

#[derive(Clone, Copy, PartialEq, Eq)]
enum Protocol {
    Rest,
    Tcp,
    /// `mcp`, `json-rpc`, `graphql`, `websocket`: never egress (E0604, POL-014).
    Refused,
}

/// Shapes one `egress[]` entry.
pub(crate) fn egress(cx: &mut Ctx<'_>, v: &Spanned<Value>) -> Option<Egress> {
    let f = cx.fields(v, "egress", Place::Mapping, KNOWN)?;
    let name = f
        .req(cx, "name")
        .and_then(|n| cx.newtype(n, "name", EgressName::new));
    let host = f.req(cx, "host").and_then(|h| host(cx, h, "host"));
    let ports = f.req(cx, "ports").and_then(|p| ports(cx, p));
    let kind = egress_kind(cx, &f);
    let allowed_ips = match f.get("allowed_ips") {
        Some(a) => {
            let items = cx.seq(a, "allowed_ips", 0, 16);
            all(items, |c| cidr(cx, c, "allowed_ips"))
        }
        None => Some(Vec::new()),
    };
    // Omitted = all of the agent's binaries; an explicit `[]` reads as "none" to a reviewer,
    // so it is refused rather than widened.
    let binaries = optional(f.get("binaries"), |b| binaries(cx, b, 1, false));
    Some(Egress {
        name: name?,
        host: host?,
        ports: ports?,
        kind: kind?,
        allowed_ips: allowed_ips?,
        binaries: binaries.ok()?.unwrap_or_default(),
        span: v.span,
    })
}

/// `protocol` (default `rest`) with exactly one of `access` and `rules` for REST, neither for
/// TCP.
fn egress_kind(cx: &mut Ctx<'_>, f: &Fields<'_>) -> Option<EgressKind> {
    let protocols = [
        ("rest", Protocol::Rest),
        ("tcp", Protocol::Tcp),
        ("mcp", Protocol::Refused),
        ("json-rpc", Protocol::Refused),
        ("graphql", Protocol::Refused),
        ("websocket", Protocol::Refused),
    ];
    let protocol = match f.get("protocol") {
        Some(p) => match cx.one_of(p, "protocol", &protocols) {
            Some(Protocol::Refused) => {
                let message = "egress `protocol` must be rest or tcp: MCP and other RPC traffic goes through the relay";
                cx.error_for(p.span, DiagCode::E0604, "POL-014", message);
                None
            }
            other => other,
        },
        None => Some(Protocol::Rest),
    };
    let (access, rules) = (f.get("access"), f.get("rules"));
    match protocol {
        Some(Protocol::Tcp) => match access.or(rules) {
            Some(extra) => {
                cx.error(
                    extra.span,
                    DiagCode::E0204,
                    "a tcp egress entry takes no `access` or `rules`",
                );
                None
            }
            None => Some(EgressKind::Tcp),
        },
        Some(_) => match (access, rules) {
            (Some(a), None) => preset(cx, a).map(|p| EgressKind::Rest(RestAccess::Preset(p))),
            (None, Some(r)) => rest_rules(cx, r).map(|r| EgressKind::Rest(RestAccess::Rules(r))),
            (Some(_), Some(r)) => {
                cx.error(
                    r.span,
                    DiagCode::E0204,
                    "a rest egress entry takes exactly one of `access` and `rules`",
                );
                None
            }
            (None, None) => {
                cx.error(
                    f.span,
                    DiagCode::E0202,
                    "a rest egress entry needs `access` or `rules`",
                );
                None
            }
        },
        None => None,
    }
}

fn preset(cx: &mut Ctx<'_>, v: &Spanned<Value>) -> Option<AccessPreset> {
    let options = [
        ("read-only", AccessPreset::ReadOnly),
        ("read-write", AccessPreset::ReadWrite),
        ("full", AccessPreset::Full),
    ];
    cx.one_of(v, "access", &options)
}

/// `rules`: 1–64 `{method, path}`.
fn rest_rules(cx: &mut Ctx<'_>, v: &Spanned<Value>) -> Option<Vec<RestRule>> {
    let items = cx.seq(v, "rules", 1, 64);
    all(items, |r| {
        let f = cx.fields(r, "rules", Place::Mapping, &["method", "path"])?;
        let methods = [
            ("GET", HttpMethodOrAny::Get),
            ("HEAD", HttpMethodOrAny::Head),
            ("OPTIONS", HttpMethodOrAny::Options),
            ("POST", HttpMethodOrAny::Post),
            ("PUT", HttpMethodOrAny::Put),
            ("PATCH", HttpMethodOrAny::Patch),
            ("DELETE", HttpMethodOrAny::Delete),
            ("*", HttpMethodOrAny::Any),
        ];
        let method = f
            .req(cx, "method")
            .and_then(|m| cx.one_of(m, "method", &methods));
        let path = f
            .req(cx, "path")
            .and_then(|p| cx.newtype(p, "path", PathGlob::new));
        Some(RestRule {
            method: method?,
            path: path?.value,
        })
    })
}
