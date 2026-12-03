//! Governed-backend overlap, POL-007 (design/01 §3.4): E0601 bundle-wide; server-side E0606
//! for egress and declared provider endpoints that may reach a forbidden destination, and the
//! W0603 DNS check.

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;

use fort_core::policy_ir::{ProjectName, ServerName};
use fort_core::toolhost::HostOrNet;

use super::hosts::{
    EgressTarget, Target, egress_targets, implicit, ports_overlap, report, reserved,
};
use crate::compile::{CompileEnv, DnsCheck, ServerCompileEnv};
use crate::diag::{DiagCode, DiagOrigin, Diagnostic};
use crate::schema::SchemaBundle;

/// Lookups run this many at a time (design/01 §3.4).
const DNS_BATCH: usize = 20;

/// One governed backend of one tool server.
pub(crate) struct Backend<'a> {
    pub(crate) project: &'a ProjectName,
    pub(crate) server: &'a ServerName,
    pub(crate) target: Target,
    ports: Option<&'a BTreeSet<u16>>,
}

/// Every backend of every tool server the bundle declares, all projects.
pub(crate) fn backends(b: &SchemaBundle) -> Vec<Backend<'_>> {
    let servers = b
        .projects
        .iter()
        .flat_map(|(p, docs)| docs.tool_servers.iter().map(move |(s, d)| (p, s, &d.doc)));
    servers
        .flat_map(|(project, server, doc)| {
            doc.backends.iter().map(move |bk| Backend {
                project,
                server,
                target: Target::backend(&bk.target.value),
                ports: bk.ports.as_ref(),
            })
        })
        .collect()
}

/// E0601 for every egress target that overlaps a backend of any tool server of any project,
/// on overlapping ports; server-side also E0606 and W0603.
pub(crate) fn check(b: &SchemaBundle, env: &CompileEnv) -> Vec<Diagnostic> {
    let backends = backends(b);
    let targets = egress_targets(b);
    let mut out = Vec::new();
    for t in &targets {
        let hit = backends.iter().find(|bk| {
            t.target.overlaps(&bk.target) && ports_overlap(Some(&t.egress.ports), bk.ports)
        });
        if let Some(bk) = hit {
            let message = format!(
                "egress `{}` overlaps a governed backend of tool server `{}/{}`; reach it through the tool server",
                t.egress.name.value, bk.project, bk.server
            );
            out.push(report(
                DiagCode::E0601,
                (t.file, t.span),
                message,
                Some("POL-007"),
                DiagOrigin::Local,
            ));
        }
    }
    if let Some(server) = &env.server {
        for t in targets
            .iter()
            .filter(|t| implicit(&t.target, &server.forbidden.implicit))
        {
            let message = format!(
                "egress `{}` may reach the tools subnet, docker0 or a Fort listener",
                t.egress.name.value
            );
            out.push(report(
                DiagCode::E0606,
                (t.file, t.span),
                message,
                Some("POL-007"),
                DiagOrigin::Server,
            ));
        }
        out.extend(provider_endpoints(b, server));
        if let Some(dns) = &server.dns {
            out.extend(dns_check(&targets, &backends, dns.as_ref()));
        }
    }
    out
}

/// E0606: an endpoint of a provider the agent declares may reach the whole forbidden set, the
/// reserved destinations included (PRV-010, R81).
fn provider_endpoints(b: &SchemaBundle, server: &ServerCompileEnv) -> Vec<Diagnostic> {
    let forbidden = |e: &HostOrNet| {
        let t = Target::of(e);
        reserved(&t) || implicit(&t, &server.forbidden.implicit)
    };
    let mut out = Vec::new();
    for (project, docs) in &b.projects {
        let registered = server.registered_providers.get(project);
        for agent in docs.agents.values() {
            for p in &agent.doc.providers {
                let endpoints = registered.and_then(|r| r.get(&p.value));
                if endpoints.is_some_and(|e| e.iter().any(forbidden)) {
                    let message = format!(
                        "an endpoint of provider `{}` may reach the tools subnet, docker0, a Fort listener or a reserved destination",
                        p.value
                    );
                    let at = (&agent.file, p.span);
                    out.push(report(
                        DiagCode::E0606,
                        at,
                        message,
                        Some("PRV-010"),
                        DiagOrigin::Server,
                    ));
                }
            }
        }
    }
    out
}

/// W0603: each exact egress hostname is resolved, 20 at a time; an address inside a backend
/// CIDR is a warning. A failed lookup reports nothing (DNS must not block applies).
fn dns_check(
    targets: &[EgressTarget<'_>],
    backends: &[Backend<'_>],
    dns: &dyn DnsCheck,
) -> Vec<Diagnostic> {
    let names: BTreeSet<&str> = targets
        .iter()
        .filter_map(|t| t.target.exact_name())
        .collect();
    let names: Vec<&str> = names.into_iter().collect();
    let mut resolved: BTreeMap<&str, Vec<IpAddr>> = BTreeMap::new();
    for batch in names.chunks(DNS_BATCH) {
        std::thread::scope(|s| {
            let handles: Vec<_> = batch
                .iter()
                .map(|&n| (n, s.spawn(move || dns.resolve(n))))
                .collect();
            for (n, h) in handles {
                if let Ok(Ok(addrs)) = h.join() {
                    resolved.insert(n, addrs);
                }
            }
        });
    }
    let cidrs: Vec<&Backend<'_>> = backends.iter().filter(|bk| bk.target.is_net()).collect();
    let mut out = Vec::new();
    for t in targets {
        let Some(addrs) = t.target.exact_name().and_then(|n| resolved.get(n)) else {
            continue;
        };
        let inside = addrs.iter().find_map(|ip| {
            let ip_target = Target::of(&HostOrNet::Ip(*ip));
            cidrs
                .iter()
                .find(|bk| ip_target.overlaps(&bk.target))
                .map(|bk| (ip, bk))
        });
        if let Some((ip, bk)) = inside {
            let message = format!(
                "egress `{}` resolves to {ip}, inside a backend of tool server `{}/{}`",
                t.egress.name.value, bk.project, bk.server
            );
            out.push(report(
                DiagCode::W0603,
                (t.file, t.span),
                message,
                Some("POL-007"),
                DiagOrigin::Server,
            ));
        }
    }
    out
}
