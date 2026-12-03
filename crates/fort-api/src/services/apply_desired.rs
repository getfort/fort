//! The rows `commit_apply` writes for one apply (M08h), built from the complete comparison
//! ([`ApplyChanges`]), and the `bundle_applied` ledger diff.
//!
//! `agents` lists every agent of the candidate, unchanged ones included (sweep 3 item 1):
//! `commit_apply` returns `AgentIds` only for the agents it is given, and the gate refuses a
//! load that misses any agent of the IR. Removed agents, servers and projects are listed as
//! `Absent` so their rows change; rows not listed are left as they are.

use fort_core::ledger::payload::{AgentChange, BundleDiff};
use fort_core::policy_ir::PolicyIr;
use fort_core::toolhost::SpecHash;
use fort_store::types::{
    BundleLabel, Desired, DesiredAgent, DesiredProject, DesiredToolServer, LabelTarget,
};

use super::apply_changes::{AgentDelta, ApplyChanges, Delta, ServerDelta};
use crate::error::ApiError;

/// `agents.spec_version` of the `spec_json` written here (the `AgentIr`, JCS).
pub(crate) const AGENT_SPEC_VERSION: u32 = 1;

/// `tool_servers.spec_version` of a placeholder spec (decision F1): the executor never ensures
/// a server at this version, so a new server waits for `apply_tools::refresh`.
pub(crate) const PLACEHOLDER_SPEC_VERSION: u32 = 0;

/// The stored spec of one tool server row.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ToolSpec {
    /// `spec_json`: `ToolServerSpec` without secret values, JSON.
    pub json: String,
    /// `spec_version`; [`PLACEHOLDER_SPEC_VERSION`] for a placeholder.
    pub version: u32,
    /// `spec_hash`: the hash toolhost compares (design/10).
    pub hash: SpecHash,
}

impl ToolSpec {
    /// The placeholder of a server whose ids do not exist before the commit (decision F1):
    /// `spec_json = "{}"` at version 0, with `empty_hash`, the hash of the empty spec.
    pub(crate) fn placeholder(empty_hash: SpecHash) -> Self {
        Self {
            json: "{}".to_owned(),
            version: PLACEHOLDER_SPEC_VERSION,
            hash: empty_hash,
        }
    }
}

/// Gives the spec to write for one tool server of the comparison, removed ones included: the
/// full spec when its row and project already exist, else [`ToolSpec::placeholder`] (decision
/// F1). The orchestrator builds it from `apply_tools`; an error fails the apply.
pub(crate) type ToolSpecs<'a> = dyn Fn(&ServerDelta) -> Result<ToolSpec, ApiError> + 'a;

/// `CommitApply`'s rows.
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub(crate) struct DesiredRows {
    /// Every project of the candidate, and the removed ones as `Absent`.
    pub projects: Vec<DesiredProject>,
    /// Every agent of the candidate, and the removed ones (`change = Removed`).
    pub agents: Vec<DesiredAgent>,
    /// Every tool server of the candidate, and the removed ones as `Absent`.
    pub tool_servers: Vec<DesiredToolServer>,
    /// Every label the candidate declares.
    pub labels: Vec<BundleLabel>,
}

/// Builds the rows of `candidate` from `changes` (computed against the same candidate).
pub(crate) fn desired(
    candidate: &PolicyIr,
    changes: &ApplyChanges,
    tool_specs: &ToolSpecs<'_>,
) -> Result<DesiredRows, ApiError> {
    let projects = changes
        .projects
        .iter()
        .map(|p| DesiredProject {
            name: p.name.clone(),
            desired: presence(p.delta),
        })
        .collect();
    let agents = changes
        .agents
        .iter()
        .map(agent_row)
        .collect::<Result<_, _>>()?;
    let tool_servers = changes
        .tool_servers
        .iter()
        .map(|s| {
            let spec = tool_specs(s)?;
            Ok(DesiredToolServer {
                project: s.project.clone(),
                name: s.name.clone(),
                image: s.ir.image.clone(),
                spec_json: spec.json,
                spec_version: spec.version,
                spec_hash: spec.hash,
                desired: presence(s.delta),
            })
        })
        .collect::<Result<_, ApiError>>()?;
    Ok(DesiredRows {
        projects,
        agents,
        tool_servers,
        labels: labels(candidate),
    })
}

fn presence(delta: Delta) -> Desired {
    match delta {
        Delta::Removed => Desired::Absent,
        Delta::Added | Delta::Changed | Delta::Unchanged => Desired::Present,
    }
}

/// One agent row. A change in a section is `Changed` (R73: `policy_apply_id` moves, one
/// `agent_desired` row); an agent that changed only in metadata, or not at all, is `None`, so
/// `policy_apply_id` and `bundle_hash` stay, but its `spec_json` is still rewritten.
fn agent_row(a: &AgentDelta) -> Result<DesiredAgent, ApiError> {
    let change = match a.delta {
        Delta::Added => Some(AgentChange::Added),
        Delta::Removed => Some(AgentChange::Removed),
        Delta::Changed if !a.sections.is_empty() => Some(AgentChange::Changed),
        Delta::Changed | Delta::Unchanged => None,
    };
    let sections = match change {
        Some(AgentChange::Changed) => a.sections.clone(),
        _ => Vec::new(),
    };
    Ok(DesiredAgent {
        key: a.key.clone(),
        image: a.ir.runtime.image.clone(),
        spec_json: serde_jcs::to_string(&a.ir).map_err(|_| ApiError::Internal)?,
        spec_version: AGENT_SPEC_VERSION,
        hashes: a.hashes,
        change,
        sections,
    })
}

fn labels(candidate: &PolicyIr) -> Vec<BundleLabel> {
    let mut out = Vec::new();
    for project in candidate.projects.values() {
        for (key, value) in &project.labels {
            out.push(BundleLabel {
                target: LabelTarget::Project(project.name.clone()),
                key: key.clone(),
                value: value.clone(),
            });
        }
        for agent in project.agents.values() {
            for (key, value) in &agent.labels {
                out.push(BundleLabel {
                    target: LabelTarget::Agent(agent.key.clone()),
                    key: key.clone(),
                    value: value.clone(),
                });
            }
        }
    }
    out
}

/// The `bundle_applied` diff: project names, and `<project>/<name>` for agents and tool
/// servers, each list sorted as text. An agent changed only in metadata is listed as changed.
pub(crate) fn bundle_diff(changes: &ApplyChanges) -> BundleDiff {
    let projects = |d| sorted(changes.projects_with(d).map(ToString::to_string));
    let agents = |d| {
        sorted(
            changes
                .agents
                .iter()
                .filter(|a| a.delta == d)
                .map(|a| a.key.to_string()),
        )
    };
    let tools = |d| {
        sorted(
            changes
                .tool_servers
                .iter()
                .filter(|s| s.delta == d)
                .map(ServerDelta::key),
        )
    };
    BundleDiff {
        projects_added: projects(Delta::Added),
        projects_removed: projects(Delta::Removed),
        agents_added: agents(Delta::Added),
        agents_changed: agents(Delta::Changed),
        agents_removed: agents(Delta::Removed),
        tools_added: tools(Delta::Added),
        tools_changed: tools(Delta::Changed),
        tools_removed: tools(Delta::Removed),
    }
}

fn sorted(names: impl Iterator<Item = String>) -> Vec<String> {
    let mut v: Vec<String> = names.collect();
    v.sort();
    v
}
