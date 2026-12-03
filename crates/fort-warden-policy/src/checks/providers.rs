//! Server-side provider checks (design/01 §3.4): E0602 (POL-007), E0608 (PRV-006), and E0605
//! for agent env names a declared provider sets (PRV-006, and the Anthropic opt-out names of
//! PRV-001). E0404 is `refs.rs`; provider E0606 is `backends.rs`.

use std::collections::{BTreeMap, BTreeSet};

use fort_core::policy_ir::{EnvName, ProviderName};
use fort_core::toolhost::HostOrNet;

use super::backends::{Backend, backends};
use super::hosts::{Target, report};
use crate::compile::CompileEnv;
use crate::diag::{DiagCode, DiagOrigin, Diagnostic};
use crate::schema::agent::AgentDoc;
use crate::schema::{Doc, SchemaBundle};
use crate::yaml::Spanned;

/// The env names Fort sets for an agent with an anthropic provider (design/08 §3.7).
const ANTHROPIC_OPT_OUTS: [&str; 2] = [
    "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC",
    "DISABLE_TELEMETRY",
];
/// The only host of the anthropic kind; PRV-005 refuses it for every other kind.
const ANTHROPIC_HOST: &str = "api.anthropic.com";

type Registered = BTreeMap<ProviderName, Vec<HostOrNet>>;
type RegisteredEnv = BTreeMap<ProviderName, BTreeSet<EnvName>>;

/// Every server-side provider check, per agent of every project.
pub(crate) fn check(b: &SchemaBundle, env: &CompileEnv) -> Vec<Diagnostic> {
    let Some(server) = &env.server else {
        return Vec::new();
    };
    let backends = backends(b);
    let mut out = Vec::new();
    for (project, docs) in &b.projects {
        let registered = server.registered_providers.get(project);
        let provider_env = server.registered_provider_env.get(project);
        for agent in docs.agents.values() {
            out.extend(backend_overlap(agent, registered, &backends));
            out.extend(env_collision(agent, registered, provider_env));
            out.extend(agent_env(
                agent,
                registered,
                provider_env,
                &env.provider_env_names,
            ));
        }
    }
    out
}

fn endpoints<'a>(registered: Option<&'a Registered>, p: &ProviderName) -> &'a [HostOrNet] {
    registered.and_then(|r| r.get(p)).map_or(&[], Vec::as_slice)
}

/// E0602: a registered endpoint of a declared provider overlaps a tool-server backend declared
/// in this bundle, in any project. `HostOrNet` has no ports, so any port counts.
fn backend_overlap(
    agent: &Doc<AgentDoc>,
    registered: Option<&Registered>,
    backends: &[Backend<'_>],
) -> Vec<Diagnostic> {
    let mut out = Vec::new();
    for p in &agent.doc.providers {
        let hit = endpoints(registered, &p.value).iter().find_map(|e| {
            let t = Target::of(e);
            backends.iter().find(|bk| t.overlaps(&bk.target))
        });
        if let Some(bk) = hit {
            let message = format!(
                "an endpoint of provider `{}` overlaps a governed backend of tool server `{}/{}`",
                p.value, bk.project, bk.server
            );
            let at = (&agent.file, p.span);
            out.push(report(
                DiagCode::E0602,
                at,
                message,
                Some("POL-007"),
                DiagOrigin::Server,
            ));
        }
    }
    out
}

/// E0608: two declared providers whose env names intersect, at the second; a declared,
/// registered provider whose env names are not known is refused too, never passed (fail
/// closed). An unregistered provider is E0404.
fn env_collision(
    agent: &Doc<AgentDoc>,
    registered: Option<&Registered>,
    provider_env: Option<&RegisteredEnv>,
) -> Vec<Diagnostic> {
    let mut seen: BTreeMap<&EnvName, &ProviderName> = BTreeMap::new();
    let mut declared: Vec<_> = agent.doc.providers.iter().collect();
    declared.sort_by(|a, b| a.value.cmp(&b.value));
    let mut out = Vec::new();
    let mut error = |p: &Spanned<ProviderName>, message: String| {
        let at = (&agent.file, p.span);
        out.push(report(
            DiagCode::E0608,
            at,
            message,
            Some("PRV-006"),
            DiagOrigin::Server,
        ));
    };
    for p in declared {
        if !registered.is_some_and(|r| r.contains_key(&p.value)) {
            continue;
        }
        let Some(names) = provider_env.and_then(|e| e.get(&p.value)) else {
            let message = format!(
                "the env names of provider `{}` are not known, so a collision cannot be ruled out",
                p.value
            );
            error(p, message);
            continue;
        };
        let mut clash = None;
        for n in names {
            if let Some(first) = seen.get(n).filter(|f| ***f != p.value) {
                clash.get_or_insert((n, *first));
            } else {
                seen.insert(n, &p.value);
            }
        }
        if let Some((n, first)) = clash {
            let message = format!(
                "providers `{first}` and `{}` both use env name `{n}`; agents get one value per name",
                p.value
            );
            error(p, message);
        }
    }
    out
}

/// E0605 at an agent env key that a declared provider sets: one of its registered env names
/// (PRV-006), or an Anthropic opt-out name (PRV-001). Shipped credential names are `env.rs`'s.
fn agent_env(
    agent: &Doc<AgentDoc>,
    registered: Option<&Registered>,
    provider_env: Option<&RegisteredEnv>,
    shipped: &BTreeSet<EnvName>,
) -> Vec<Diagnostic> {
    let is_anthropic =
        |e: &HostOrNet| matches!(e, HostOrNet::Host(h) if h.as_str() == ANTHROPIC_HOST);
    let has_anthropic = agent
        .doc
        .providers
        .iter()
        .any(|p| endpoints(registered, &p.value).iter().any(is_anthropic));
    let owner = |k: &EnvName| {
        agent.doc.providers.iter().find(|p| {
            provider_env
                .and_then(|e| e.get(&p.value))
                .is_some_and(|names| names.contains(k))
        })
    };
    let mut out = Vec::new();
    for (k, _) in &agent.doc.env {
        let message = if has_anthropic && ANTHROPIC_OPT_OUTS.contains(&k.value.as_str()) {
            (
                format!(
                    "env name `{}` is set by Fort for an agent with an anthropic provider",
                    k.value
                ),
                "PRV-001",
            )
        } else if let Some(p) = owner(&k.value).filter(|_| !shipped.contains(&k.value)) {
            (
                format!("env name `{}` is set by provider `{}`", k.value, p.value),
                "PRV-006",
            )
        } else {
            continue;
        };
        out.push(report(
            DiagCode::E0605,
            (&agent.file, k.span),
            message.0,
            Some(message.1),
            DiagOrigin::Server,
        ));
    }
    out
}
