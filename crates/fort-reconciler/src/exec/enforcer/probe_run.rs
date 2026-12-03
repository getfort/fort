//! Probe runs in the registry (M08e2c): a run is registered before its first create call so its
//! sandboxes are supervised from the first moment, and forgotten run-wide once every sandbox of
//! it is confirmed gone. A forgotten run is remembered, so a late map or create registration
//! cannot bring it back. A sandbox that a listing finds later is still registered (a stalled
//! create that completed after the removal): the memory is never what keeps a live sandbox
//! unsupervised.

use std::collections::{HashMap, HashSet, VecDeque};

use fort_core::AgentId;
use fort_store::types::ProbeIds;

use super::Registry;
use crate::exec::enforcer::identity::{Identity, Origin, canonical_probe};

/// The most removed runs one process remembers. Past it the oldest run is forgotten: probe
/// agent ids are fresh for every run, so an old run is the one least likely to register again,
/// and a late sandbox of a forgotten run is a discovered one, which is registered and
/// supervised like any other (the memory only stops a stale map or create from restoring a
/// removed run). Nothing global is held for this bound.
pub(super) const ENDED_LIMIT: usize = 4_096;

impl Registry {
    /// Tells the registry that `agent` belongs to probe run `run`: its targets carry the run
    /// (and so need a sandbox labelled with it as proof), and so does every later registration.
    /// A removed run is not registered again.
    pub fn probe(&mut self, agent: AgentId, run: String) {
        if self.ended.refuses(agent, Some(&run)) {
            return;
        }
        for target in self
            .targets
            .values_mut()
            .filter(|t| t.identity.agent == agent)
        {
            if target.identity.probe.as_ref() != Some(&run) {
                target.identity.probe = Some(run.clone());
                target.verified_identity = None;
                target.rearm();
            }
        }
        self.probes.insert(agent, run);
    }

    /// Forgets the whole run: every agent's entry and every target of the run, then remembers
    /// it as removed. Called only once every sandbox of the run is confirmed gone with its
    /// result durable; an evaluation still in flight finds no target and records nothing.
    pub fn forget_probe(&mut self, run: &ProbeIds) {
        let id = run.probe_id.to_string();
        let agents: HashSet<AgentId> = run.agents.values().map(|a| a.id).collect();
        self.targets.retain(|_, t| {
            t.identity.probe.as_deref() != Some(id.as_str()) && !agents.contains(&t.identity.agent)
        });
        self.probes
            .retain(|agent, run| *run != id && !agents.contains(agent));
        self.ended.remember(id, agents);
    }
}

/// Runs removed in this process, newest last: their ids and their agents' ids. An agent is
/// counted once per remembered run, so evicting one run never forgets another's agent.
#[derive(Debug, Default)]
pub(super) struct Ended {
    order: VecDeque<(String, Vec<AgentId>)>,
    runs: HashSet<String>,
    agents: HashMap<AgentId, usize>,
}

impl Ended {
    /// Remembers `run`, evicting the oldest run first when the bound is reached.
    fn remember(&mut self, run: String, agents: HashSet<AgentId>) {
        if !self.runs.insert(run.clone()) {
            return;
        }
        if self.order.len() >= ENDED_LIMIT
            && let Some((old, old_agents)) = self.order.pop_front()
        {
            self.runs.remove(&old);
            for agent in old_agents {
                if let Some(count) = self.agents.get_mut(&agent) {
                    *count = count.saturating_sub(1);
                    if *count == 0 {
                        self.agents.remove(&agent);
                    }
                }
            }
        }
        let agents: Vec<AgentId> = agents.into_iter().collect();
        for agent in &agents {
            *self.agents.entry(*agent).or_insert(0) += 1;
        }
        self.order.push_back((run, agents));
    }

    /// A map or a create of a removed run's agent, or naming the run. A sandbox a listing found
    /// is never refused: a stalled create may complete after the removal, and it must be
    /// supervised like any other sandbox.
    pub(super) fn refuses_identity(&self, identity: &Identity) -> bool {
        !matches!(identity.origin, Origin::Discovered(_))
            && self.refuses(identity.agent, identity.probe.as_deref())
    }

    /// A registration for an agent of a removed run, or naming one: a run id that is no valid
    /// run is compared as written, so it matches only itself.
    pub(super) fn refuses(&self, agent: AgentId, run: Option<&str>) -> bool {
        self.agents.contains_key(&agent)
            || run.is_some_and(|run| {
                self.runs
                    .contains(&canonical_probe(run).unwrap_or_else(|| run.to_owned()))
            })
    }
}

#[cfg(test)]
#[path = "probe_run_tests.rs"]
mod tests;
