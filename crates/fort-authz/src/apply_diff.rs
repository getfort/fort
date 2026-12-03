//! `Apply` per-diff authorisation (design/05 §3.7, RBAC-005): the `(permission, scope)` pairs a
//! bundle change requires. A check lists every missing pair, and nothing is applied unless none
//! is missing.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use fort_core::ProjectId;
use fort_core::identity::{Caller, Permission, Scope};
use fort_core::policy_ir::runtime::RuntimeIntent;
use fort_core::policy_ir::{
    AgentIr, AgentName, PolicyIr, ProjectName, RepoPath, ServerName, ToolServerIr,
};

use crate::authorizer::Authorizer;

/// One required permission at one scope. Orders by permission, then scope.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Required {
    /// The permission.
    pub permission: Permission,
    /// Where it must be held.
    pub scope: Scope,
}

impl fmt::Display for Required {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}@{}", self.permission, self.scope)
    }
}

/// Everything changing `from` into `to` requires. `changed` are the repo paths that differ;
/// `project_id` resolves a project that already exists.
///
/// A project the lookup cannot resolve is added in this same apply (the store assigns its id
/// only at commit), so its agent and tool-server requirements apply at global scope: only a
/// global binding can cover a project that does not exist yet. Nothing is dropped.
pub fn required(
    changed: &[RepoPath],
    from: &PolicyIr,
    to: &PolicyIr,
    project_id: &dyn Fn(&ProjectName) -> Option<ProjectId>,
) -> BTreeSet<Required> {
    let mut out = BTreeSet::new();
    let mut add = |permission, scope| {
        out.insert(Required { permission, scope });
    };
    let names: BTreeSet<&ProjectName> = from.projects.keys().chain(to.projects.keys()).collect();
    for name in names {
        let scope = project_id(name).map_or(Scope::Global, Scope::Project);
        let (old, new) = (from.projects.get(name), to.projects.get(name));
        match (old, new) {
            (None, Some(_)) => {
                add(Permission::ProjectsCreate, Scope::Global);
                add(Permission::PolicyApply, Scope::Global);
            }
            (Some(_), None) => {
                add(Permission::ProjectsDelete, scope);
                add(Permission::PolicyApply, Scope::Global);
            }
            _ => {}
        }
        let no_agents: BTreeMap<AgentName, AgentIr> = BTreeMap::new();
        let no_servers: BTreeMap<ServerName, ToolServerIr> = BTreeMap::new();
        let old_agents = old.map_or(&no_agents, |p| &p.agents);
        let new_agents = new.map_or(&no_agents, |p| &p.agents);
        if old_agents.keys().any(|a| !new_agents.contains_key(a)) {
            add(Permission::AgentsDelete, scope);
        }
        // A new agent, or a change that needs a new sandbox (design/06 §2.6, RECREATE).
        let created = |(name, a): (&AgentName, &AgentIr)| {
            old_agents
                .get(name)
                .is_none_or(|old| recreates(&old.runtime, &a.runtime))
        };
        if new_agents.iter().any(created) {
            add(Permission::AgentsCreate, scope);
        }
        let old_servers = old.map_or(&no_servers, |p| &p.tool_servers);
        let new_servers = new.map_or(&no_servers, |p| &p.tool_servers);
        if servers_changed(old_servers, new_servers) {
            add(Permission::ToolsManage, scope);
        }
    }
    for path in changed {
        let scope = path_project(path)
            .and_then(|p| project_id(&p))
            .map_or(Scope::Global, Scope::Project);
        add(Permission::PolicyApply, scope);
    }
    out
}

/// Every pair `caller` does not hold, sorted; empty means the apply may proceed.
/// Every pair is decided against one snapshot of the set.
pub fn missing(authz: &Authorizer, caller: &Caller, req: &BTreeSet<Required>) -> Vec<Required> {
    let pairs = req.iter().map(|r| (r.permission, r.scope));
    let missed = authz.missing_at(caller, pairs);
    missed
        .into_iter()
        .map(|(permission, scope)| Required { permission, scope })
        .collect()
}

/// A change of the static intent, which needs a new sandbox: the fields of design/06 §3.4's
/// `static_hash` (the host's Landlock mode is the same on both sides). Every field is named, so
/// a new one does not compile until it is placed.
fn recreates(a: &RuntimeIntent, b: &RuntimeIntent) -> bool {
    fn fields(i: &RuntimeIntent) -> impl PartialEq + '_ {
        let RuntimeIntent {
            agent: _,
            image,
            argv,
            env,
            resources,
            restart,
            binaries,
            providers,
            egress: _,
            tool_endpoints: _,
        } = i;
        (image, argv, env, resources, restart, binaries, providers)
    }
    fields(a) != fields(b)
}

/// A server added, removed or changed in meaning. Source positions are ignored, as in
/// `ir_hash` (T-POL-001-d): moving a declaration or adding a comment above it changes nothing.
fn servers_changed(
    a: &BTreeMap<ServerName, ToolServerIr>,
    b: &BTreeMap<ServerName, ToolServerIr>,
) -> bool {
    a.len() != b.len()
        || a.iter().any(|(k, old)| match b.get(k) {
            Some(new) => server_changed(old, new),
            None => true,
        })
}

fn server_changed(a: &ToolServerIr, b: &ToolServerIr) -> bool {
    let mut b = b.clone();
    b.source = a.source.clone();
    *a != b
}

/// The project a repo path belongs to: `projects/<name>/…` with a valid name.
fn path_project(path: &RepoPath) -> Option<ProjectName> {
    let rest = path.as_str().strip_prefix("projects/")?;
    let (name, _) = rest.split_once('/')?;
    ProjectName::new(name).ok()
}

#[cfg(test)]
#[path = "apply_diff_tests.rs"]
mod tests;
