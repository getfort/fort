//! `projects/<p>/agents/<a>.yaml` (design/01 §2.4.3). POL-003: `image` by digest, a non-empty
//! `command` (R13: OpenShell replaces an omitted one with a login shell) and non-empty
//! `binaries`, of which each egress entry's `binaries` are a subset (E0208). Env names and
//! values are checked against the reserved set by M02c (E0605, W0101).

use std::collections::BTreeMap;

use fort_core::policy_ir::{
    AgentName, AgentResources, BinaryPattern, ImageRef, LabelKey, ProviderName, RestartPolicy,
};

use super::common::{Ctx, Fields, all, shown};
use super::egress::{Egress, egress};
use super::reserved::Place;
use super::rule::unique_ids;
use super::tool_access::{ToolAccess, tool_access};
use super::values::{
    EnvMap, argv, binaries, cpus, description, env_map, image, kind, labels, name,
};
use crate::diag::DiagCode;
use crate::yaml::{Spanned, Value};

/// An agent.
#[derive(Clone, Debug, PartialEq)]
pub(crate) struct AgentDoc {
    /// Equal to the file stem.
    pub(crate) name: Spanned<AgentName>,
    /// At most 1024 characters.
    pub(crate) description: String,
    /// Metadata only.
    pub(crate) labels: BTreeMap<LabelKey, String>,
    /// Digest-pinned (POL-003).
    pub(crate) image: Spanned<ImageRef>,
    /// 1–256 strings (POL-003, R13).
    pub(crate) command: Vec<String>,
    /// 0–256 strings; argv = command ++ args.
    pub(crate) args: Vec<String>,
    /// Non-secret values only.
    pub(crate) env: EnvMap,
    /// 1–32 executables allowed network access (POL-003).
    pub(crate) binaries: Vec<Spanned<BinaryPattern>>,
    /// Defaults 1.0 CPU, 1024 MiB.
    pub(crate) resources: AgentResources,
    /// Default `on_failure`.
    pub(crate) restart: RestartPolicy,
    /// 0–6 unique provider names.
    pub(crate) providers: Vec<Spanned<ProviderName>>,
    /// 0–64 entries with unique names.
    pub(crate) egress: Vec<Egress>,
    /// 0–32 entries, at most one per server.
    pub(crate) tool_access: Vec<ToolAccess>,
}

const KNOWN: &[&str] = &[
    "kind",
    "name",
    "description",
    "labels",
    "image",
    "command",
    "args",
    "env",
    "binaries",
    "resources",
    "restart",
    "providers",
    "egress",
    "tool_access",
];

/// Shapes an agent document whose file stem is `stem`.
pub(crate) fn agent(cx: &mut Ctx<'_>, v: &Spanned<Value>, stem: &str) -> Option<AgentDoc> {
    let f = cx.fields(v, "", Place::Mapping, KNOWN)?;
    kind(cx, &f);
    let name = name(cx, &f, stem, AgentName::new);
    let description = description(cx, &f, 1024);
    let labels = labels(cx, &f);
    let image = image(cx, &f);
    let command = f.req(cx, "command").and_then(|c| argv(cx, c, "command", 1));
    let args = f
        .get("args")
        .map_or(Some(Vec::new()), |a| argv(cx, a, "args", 0));
    let env = env_map(cx, &f);
    let binaries = f.req(cx, "binaries").and_then(|b| binaries(cx, b, 1, true));
    let resources = resources(cx, &f);
    let restart = f
        .get("restart")
        .map_or(Some(RestartPolicy::OnFailure), |r| {
            let options = [
                ("never", RestartPolicy::Never),
                ("on_failure", RestartPolicy::OnFailure),
                ("always", RestartPolicy::Always),
            ];
            cx.one_of(r, "restart", &options)
        });
    let providers = list(cx, &f, "providers", 6, |cx, p| {
        cx.newtype(p, "providers", ProviderName::new)
    });
    let egress = list(cx, &f, "egress", 64, egress);
    let tool_access = list(cx, &f, "tool_access", 32, tool_access);
    if let Some(p) = &providers {
        cx.unique("provider", p.iter().map(|p| (p.value.as_str(), p.span)));
    }
    if let Some(e) = &egress {
        cx.unique(
            "egress name",
            e.iter().map(|e| (e.name.value.as_str(), e.name.span)),
        );
    }
    if let (Some(e), Some(b)) = (&egress, &binaries) {
        egress_binaries_subset(cx, e, b);
    }
    if let Some(t) = &tool_access {
        let servers = t.iter().map(|t| (t.server.value.as_str(), t.server.span));
        cx.unique("tool_access server", servers);
        unique_ids(cx, t.iter().flat_map(|t| &t.rules));
    }
    Some(AgentDoc {
        name: name?,
        description: description?,
        labels: labels?,
        image: image?,
        command: command?,
        args: args?,
        env: env?,
        binaries: binaries?,
        resources: resources?,
        restart: restart?,
        providers: providers?,
        egress: egress?,
        tool_access: tool_access?,
    })
}

/// E0208: an egress entry's `binaries` must each be one of the agent's `binaries`. Patterns are
/// compared as written: a different spelling of the same file (`[c]url` for `curl`) is refused
/// rather than matched, which can only narrow what the agent reaches.
fn egress_binaries_subset(
    cx: &mut Ctx<'_>,
    egress: &[Egress],
    binaries: &[Spanned<BinaryPattern>],
) {
    for b in egress.iter().flat_map(|e| &e.binaries) {
        if !binaries.iter().any(|a| a.value == b.value) {
            let message = format!(
                "egress binary `{}` is not one of the agent's `binaries` (write it exactly as listed there)",
                shown(b.value.as_str())
            );
            cx.error(b.span, DiagCode::E0208, message);
        }
    }
}

/// An optional list of at most `max` items, empty by default.
fn list<T>(
    cx: &mut Ctx<'_>,
    f: &Fields<'_>,
    key: &str,
    max: usize,
    mut item: impl FnMut(&mut Ctx<'_>, &Spanned<Value>) -> Option<T>,
) -> Option<Vec<T>> {
    let Some(v) = f.get(key) else {
        return Some(Vec::new());
    };
    let items = cx.seq(v, key, 0, max);
    all(items, |i| item(cx, i))
}

/// `resources`: `cpus` 0.1–64.0 (default 1.0), `memory_mb` 64–262144 (default 1024). `gpu`
/// and `pids` are reserved (POL-020).
fn resources(cx: &mut Ctx<'_>, f: &Fields<'_>) -> Option<AgentResources> {
    let mut out = AgentResources {
        cpus_milli: 1000,
        memory_mb: 1024,
    };
    let Some(v) = f.get("resources") else {
        return Some(out);
    };
    let r = cx.fields(v, "resources", Place::Mapping, &["cpus", "memory_mb"])?;
    let cpus = r.get("cpus").map(|c| cpus(cx, c, (100, 64_000)));
    let memory = r
        .get("memory_mb")
        .map(|m| cx.int_in(m, "memory_mb", 64, 262_144));
    if let Some(c) = cpus {
        out.cpus_milli = c?;
    }
    if let Some(m) = memory {
        out.memory_mb = u32::try_from(m?).ok()?;
    }
    Some(out)
}
