//! The complete structural comparison of the active IR and the candidate (M08h). Unlike
//! `fort_warden_policy::diff`, which caps non-widening changes at 1,000 for display, nothing is
//! dropped here: the desired rows, the `bundle_applied` diff and the tool-server refresh all
//! come from [`compare`].
//!
//! Every comparison ignores source positions, as `ir_hash` and
//! `fort_authz::apply_diff::server_changed` do: a comment-only or position-only edit changes
//! nothing, so it moves no `policy_apply_id` (R73) and writes no `agent_desired` row.

use std::collections::{BTreeMap, BTreeSet};

use fort_core::BundleHash;
use fort_core::ledger::payload::AgentSection;
use fort_core::policy_ir::{
    AgentIr, AgentKey, AgentName, IrHash, PolicyIr, ProjectIr, ProjectName, RuleIr, ServerName,
    ToolServerIr,
};
use fort_core::runtime::{IntentHashes, LandlockCompatibility};
use fort_warden_policy::ir::hash::intent_hashes;

use crate::error::ApiError;

/// How one object differs between the active bundle and the candidate.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Delta {
    /// Only in the candidate.
    Added,
    /// Only in the active bundle.
    Removed,
    /// In both, and different once source positions are ignored.
    Changed,
    /// In both, and the same once source positions are ignored.
    Unchanged,
}

/// What a changed agent needs from the runtime (design/06 §2.6).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum AgentEffect {
    /// Nothing: unchanged, rules-only, metadata-only, or added or removed (the [`Delta`] says
    /// those).
    None,
    /// `UpdateConfig`: only the network section changed.
    Update,
    /// A new sandbox: the static section changed.
    Recreate,
}

/// One project of either side.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ProjectDelta {
    /// The project.
    pub name: ProjectName,
    /// `Changed` when anything in it (metadata, agents, tool servers) changed.
    pub delta: Delta,
}

/// One agent of either side; unchanged agents are kept, so the desired rows list every agent.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct AgentDelta {
    /// `<project>/<agent>`.
    pub key: AgentKey,
    /// How it differs.
    pub delta: Delta,
    /// The changed sections, sorted; empty unless `delta` is `Changed`. A `Changed` agent with
    /// no section changed only in metadata (description, labels).
    pub sections: Vec<AgentSection>,
    /// What the runtime must do for a `Changed` agent.
    pub effect: AgentEffect,
    /// The candidate's agent; the active bundle's for `Removed`.
    pub ir: AgentIr,
    /// The intent hashes of `ir`, with the daemon's Landlock setting.
    pub hashes: IntentHashes,
}

/// One tool server of either side, unchanged ones included.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ServerDelta {
    /// Its project.
    pub project: ProjectName,
    /// Its name.
    pub name: ServerName,
    /// How it differs.
    pub delta: Delta,
    /// The candidate's server; the active bundle's for `Removed`.
    pub ir: ToolServerIr,
}

impl ServerDelta {
    /// `<project>/<server>`.
    pub(crate) fn key(&self) -> String {
        format!("{}/{}", self.project, self.name)
    }
}

/// Everything an apply changes, uncapped. Each list is sorted by name (project, then object).
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub(crate) struct ApplyChanges {
    /// Every project of both sides.
    pub projects: Vec<ProjectDelta>,
    /// Every agent of both sides.
    pub agents: Vec<AgentDelta>,
    /// Every tool server of both sides.
    pub tool_servers: Vec<ServerDelta>,
}

impl ApplyChanges {
    /// True when nothing was added, removed or changed. The apply decides "no change" by the
    /// bundle hash; the tests use this to check a comparison.
    #[cfg(test)]
    pub(crate) fn is_empty(&self) -> bool {
        self.projects.iter().all(|p| p.delta == Delta::Unchanged)
            && self.agents.iter().all(|a| a.delta == Delta::Unchanged)
            && self
                .tool_servers
                .iter()
                .all(|s| s.delta == Delta::Unchanged)
    }

    /// The names of the projects with this delta, sorted.
    pub(crate) fn projects_with(&self, delta: Delta) -> impl Iterator<Item = &ProjectName> {
        self.projects
            .iter()
            .filter(move |p| p.delta == delta)
            .map(|p| &p.name)
    }
}

/// The `from` side of a first apply: the candidate's versions and compiler, no projects, and an
/// all-zero `BundleHash` and `IrHash`, which are never shown.
pub(crate) fn empty_ir(candidate: &PolicyIr) -> PolicyIr {
    PolicyIr {
        ir_version: candidate.ir_version,
        source_schema_version: candidate.source_schema_version,
        compiler_version: candidate.compiler_version.clone(),
        bundle_hash: BundleHash::from_bytes([0; 32]),
        ir_hash: IrHash::from_bytes([0; 32]),
        projects: BTreeMap::new(),
    }
}

/// Each changed agent's runtime effect for the displayed diff ([`crate::convert::diff`]).
pub(crate) fn agent_effects(changes: &ApplyChanges) -> crate::convert::diff::AgentEffects {
    use fort_proto::v1::RuntimeEffect as R;
    changes
        .agents
        .iter()
        .filter(|a| a.delta == Delta::Changed)
        .map(|a| {
            let effect = match a.effect {
                AgentEffect::Recreate => R::Recreate,
                AgentEffect::Update => R::UpdateInPlace,
                AgentEffect::None => R::None,
            };
            let key = (a.key.project.to_string(), a.key.agent.to_string());
            (key, effect)
        })
        .collect()
}

/// Compares `active` (`None` on a first apply) with `candidate`, with no cap. A hash that
/// cannot be computed is `INTERNAL`, so the apply fails closed.
pub(crate) fn compare(
    active: Option<&PolicyIr>,
    candidate: &PolicyIr,
    landlock: LandlockCompatibility,
) -> Result<ApplyChanges, ApiError> {
    let none = BTreeMap::new();
    let old_projects = active.map_or(&none, |ir| &ir.projects);
    let names: BTreeSet<&ProjectName> = old_projects
        .keys()
        .chain(candidate.projects.keys())
        .collect();
    let mut out = ApplyChanges::default();
    for name in names {
        let (old, new) = (old_projects.get(name), candidate.projects.get(name));
        let delta = match (old, new) {
            (None, _) => Delta::Added,
            (Some(_), None) => Delta::Removed,
            (Some(a), Some(b)) if same_project(a, b) => Delta::Unchanged,
            (Some(_), Some(_)) => Delta::Changed,
        };
        out.projects.push(ProjectDelta {
            name: name.clone(),
            delta,
        });
        agents(old, new, landlock, &mut out.agents)?;
        servers(name, old, new, &mut out.tool_servers);
    }
    Ok(out)
}

fn agents(
    old: Option<&ProjectIr>,
    new: Option<&ProjectIr>,
    landlock: LandlockCompatibility,
    out: &mut Vec<AgentDelta>,
) -> Result<(), ApiError> {
    let none = BTreeMap::new();
    let (old, new) = (
        old.map_or(&none, |p| &p.agents),
        new.map_or(&none, |p| &p.agents),
    );
    let names: BTreeSet<&AgentName> = old.keys().chain(new.keys()).collect();
    for name in names {
        let entry = match (old.get(name), new.get(name)) {
            (Some(a), Some(b)) => changed_agent(a, b, landlock)?,
            (None, Some(b)) => one_sided(b, Delta::Added, landlock)?,
            (Some(a), None) => one_sided(a, Delta::Removed, landlock)?,
            (None, None) => continue,
        };
        out.push(entry);
    }
    Ok(())
}

fn one_sided(
    ir: &AgentIr,
    delta: Delta,
    landlock: LandlockCompatibility,
) -> Result<AgentDelta, ApiError> {
    Ok(AgentDelta {
        key: ir.key.clone(),
        delta,
        sections: Vec::new(),
        effect: AgentEffect::None,
        hashes: hashes(ir, landlock)?,
        ir: ir.clone(),
    })
}

/// An agent on both sides: its sections from the intent hashes and the effective rules.
fn changed_agent(
    a: &AgentIr,
    b: &AgentIr,
    landlock: LandlockCompatibility,
) -> Result<AgentDelta, ApiError> {
    let (old_hashes, new_hashes) = (hashes(a, landlock)?, hashes(b, landlock)?);
    let adopted = adopt_agent(a, b);
    // Pushed in the sections' sorted (text) order.
    let mut sections = Vec::new();
    if old_hashes.network_hash != new_hashes.network_hash {
        sections.push(AgentSection::Network);
    }
    if a.tool_access != adopted.tool_access {
        sections.push(AgentSection::Rules);
    }
    if old_hashes.static_hash != new_hashes.static_hash {
        sections.push(AgentSection::Static);
    }
    let effect = if sections.contains(&AgentSection::Static) {
        AgentEffect::Recreate
    } else if sections.contains(&AgentSection::Network) {
        AgentEffect::Update
    } else {
        AgentEffect::None
    };
    let delta = if *a == adopted {
        Delta::Unchanged
    } else {
        Delta::Changed
    };
    Ok(AgentDelta {
        key: b.key.clone(),
        delta,
        sections,
        effect,
        hashes: new_hashes,
        ir: b.clone(),
    })
}

/// The agent's intent hashes (its `runtime` is what `runtime_intents` returns for it).
fn hashes(ir: &AgentIr, landlock: LandlockCompatibility) -> Result<IntentHashes, ApiError> {
    intent_hashes(&ir.runtime, landlock).map_err(|_| ApiError::Internal)
}

fn servers(
    project: &ProjectName,
    old: Option<&ProjectIr>,
    new: Option<&ProjectIr>,
    out: &mut Vec<ServerDelta>,
) {
    let none = BTreeMap::new();
    let (old, new) = (
        old.map_or(&none, |p| &p.tool_servers),
        new.map_or(&none, |p| &p.tool_servers),
    );
    let names: BTreeSet<&ServerName> = old.keys().chain(new.keys()).collect();
    for name in names {
        let (delta, ir) = match (old.get(name), new.get(name)) {
            (Some(a), Some(b)) if same_server(a, b) => (Delta::Unchanged, b),
            (Some(_), Some(b)) => (Delta::Changed, b),
            (None, Some(b)) => (Delta::Added, b),
            (Some(a), None) => (Delta::Removed, a),
            (None, None) => continue,
        };
        out.push(ServerDelta {
            project: project.clone(),
            name: name.clone(),
            delta,
            ir: ir.clone(),
        });
    }
}

/// `b` with every source position taken from `a` where both have the element, so `==` then
/// compares meaning only. Lists of different lengths differ anyway.
fn adopt_agent(a: &AgentIr, b: &AgentIr) -> AgentIr {
    let mut b = b.clone();
    b.source.clone_from(&a.source);
    for (server, access) in &mut b.tool_access {
        if let Some(old) = a.tool_access.get(server) {
            adopt_rules(&old.rules, &mut access.rules);
        }
    }
    b
}

fn adopt_rules(a: &[RuleIr], b: &mut [RuleIr]) {
    for (old, new) in a.iter().zip(b.iter_mut()) {
        new.source.clone_from(&old.source);
        for (op, np) in old.predicates.iter().zip(new.predicates.iter_mut()) {
            np.source.clone_from(&op.source);
        }
    }
}

fn same_server(a: &ToolServerIr, b: &ToolServerIr) -> bool {
    let mut b = b.clone();
    b.source.clone_from(&a.source);
    *a == b
}

fn same_project(a: &ProjectIr, b: &ProjectIr) -> bool {
    let mut b = b.clone();
    b.source.clone_from(&a.source);
    for (name, agent) in &mut b.agents {
        if let Some(old) = a.agents.get(name) {
            *agent = adopt_agent(old, agent);
        }
    }
    for (name, server) in &mut b.tool_servers {
        if let Some(old) = a.tool_servers.get(name) {
            server.source.clone_from(&old.source);
        }
    }
    *a == b
}
