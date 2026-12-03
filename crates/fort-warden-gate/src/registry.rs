//! `GateRegistry` for [`Gate`] (design/02 §4.1; design/06 §3.11 "Gate registry calls"), and the
//! gate's `CurrentAsk` over a new bundle (design/03 §3.10.1, R72, R84).

use std::collections::HashMap;
use std::sync::Arc;

use async_trait::async_trait;
use fort_core::gate::{AgentIds, DeploymentState, GateError, GateRegistry, ProbeTap};
use fort_core::mcp::CanonicalCall;
use fort_core::policy_ir::PolicyIr;
use fort_core::runtime::ApplyId;
use fort_core::{AgentId, AgentRef, BundleHash, Generation, ProjectId, SandboxId};
use fort_warden_approvals::{BookError, CurrentAsk, CurrentAskResult, RebaseReport};
use fort_warden_policy::{PolicyEngine, ToolCallContext, VerdictOutcome};

use crate::state::{AgentView, Gate, LoadedBundle, ProbeSlot, SandboxBinding};

#[async_trait]
impl GateRegistry for Gate {
    async fn load_bundle(
        &self,
        hash: BundleHash,
        apply_id: ApplyId,
        ir: Arc<PolicyIr>,
        ids: Arc<AgentIds>,
    ) -> Result<(), GateError> {
        let deps = self.deps();
        let engine = deps.engine.as_ref();
        let bundle = Arc::new(LoadedBundle::build(engine, hash, Some(apply_id), ir, &ids)?);
        {
            // Waits for every in-flight decision (each holds `swap` for reading until its last
            // approval open), and new ones wait for the swap. Released before the rebase, so a
            // call decided under the new bundle may still find grants the rebase will revoke.
            // The gate filters two kinds itself (`pipeline::grant::usable`): a run grant where
            // the ask now allows none (R72), and a grant of an `any` approval where the ask now
            // needs OIDC (R83). It does not filter a once grant of an approval that allowed run
            // grants (`widen_allowed`) where the ask now allows none, as `GrantRef` does not
            // carry `widen_allowed`: only the rebase revokes that one, and until it does the
            // grant can still be used. An open racing the rebase fails on the book's policy
            // epoch (design/03 §3.10.1).
            let _swap = self.state.swap.write().await;
            let _w = self.state.write();
            // Everything that can fail is done before the first store: a panic in the build
            // leaves the old bundle and the old names (a half-applied load would pair the new
            // rules, found by agent name, with the old names). The two stores are finished
            // values with nothing fallible between them.
            let agents = self.next_agents(&ids);
            self.state.active.store(Some(Arc::clone(&bundle)));
            self.state.agents.store(agents);
        }
        #[cfg(test)]
        hold_swap_window(self).await;
        let ask = GateAsk {
            bundle,
            engine: Arc::clone(&deps.engine),
            agents: self.state.agents.load_full(),
        };
        match self.rebase_book(&ask).await {
            Ok(_) => Ok(()),
            // Only an unrebuilt book is let through: start-up rebases after `rebuild()`
            // (design/02 §4.1). Any other failure is a failed apply step (ENF-011): the tightened
            // ask may not have reached pending approvals, so it is never reported as success.
            Err(BookError::NotReady) => {
                tracing::info!(bundle = %hash, "approval book not rebuilt yet; start-up rebases");
                Ok(())
            }
            Err(e) => {
                tracing::error!(bundle = %hash, error = %e, "rebase failed; the apply step fails");
                Err(GateError::Load {
                    detail: format!("rebase: {e}"),
                })
            }
        }
    }

    async fn load_probe_bundle(
        &self,
        project: ProjectId,
        hash: BundleHash,
        ir: Arc<PolicyIr>,
        ids: Arc<AgentIds>,
        tap: Arc<dyn ProbeTap>,
    ) -> Result<(), GateError> {
        let deps = self.deps();
        let bundle = LoadedBundle::build(deps.engine.as_ref(), hash, None, ir, &ids)?;
        let _swap = self.state.swap.write().await;
        let _w = self.state.write();
        self.refresh_agents(&ids);
        self.state.probe.store(Some(Arc::new(ProbeSlot {
            project,
            bundle,
            tap,
        })));
        deps.book.set_probe_project(Some(project));
        Ok(())
    }

    async fn unload_probe_bundle(&self) {
        let _swap = self.state.swap.write().await;
        let _w = self.state.write();
        self.state.probe.store(None);
        self.deps().book.set_probe_project(None);
    }

    fn active(&self) -> Option<(BundleHash, Arc<PolicyIr>)> {
        self.state
            .active
            .load()
            .as_ref()
            .map(|b| (b.hash, Arc::clone(&b.ir)))
    }

    async fn stage_deployment(
        &self,
        agent: &AgentRef,
        generation: Generation,
        bundle: BundleHash,
        sandbox: Option<SandboxId>,
    ) -> Result<(), GateError> {
        let _w = self.state.write();
        let staged = Some((generation, bundle));
        let Some(sandbox) = sandbox else {
            self.state.agents.rcu(|map| {
                let mut map = HashMap::clone(map);
                let view = map.entry(agent.id).or_insert_with(|| AgentView::new(agent));
                view.refresh(agent);
                view.staged = staged;
                map
            });
            return Ok(());
        };
        let bound = self.state.sandboxes.load().get(&sandbox).cloned();
        match bound {
            Some(b) if b.agent_id == agent.id => {
                self.state.sandboxes.rcu(|map| {
                    let mut map = HashMap::clone(map);
                    if let Some(b) = map.get_mut(&sandbox) {
                        b.staged = staged;
                    }
                    map
                });
                Ok(())
            }
            _ => Err(GateError::UnknownAgent),
        }
    }

    async fn bind_sandbox(
        &self,
        sandbox: SandboxId,
        agent: AgentId,
        generation: Generation,
        bundle: BundleHash,
    ) -> Result<(), GateError> {
        let mut ended = self.state.write();
        // An ended sandbox stays ended (a late post-commit must not revive it).
        if ended.contains(&sandbox) {
            return Err(GateError::Internal);
        }
        let new = SandboxBinding {
            agent_id: agent,
            generation,
            bundle_hash: bundle,
            staged: None,
        };
        let same = |b: &SandboxBinding| (b.agent_id, b.generation, b.bundle_hash);
        let map = self.state.sandboxes.load_full();
        match map.get(&sandbox) {
            Some(b) if same(b) == same(&new) => return Ok(()),
            Some(_) => return Err(GateError::Internal),
            None => {}
        }
        let others: Vec<SandboxId> = map
            .iter()
            .filter(|(_, b)| b.holds(agent, generation))
            .map(|(id, _)| id.clone())
            .collect();
        if others.is_empty() {
            let mut map = HashMap::clone(&map);
            map.insert(sandbox, new);
            self.state.sandboxes.store(Arc::new(map));
            return Ok(());
        }
        // Another sandbox claimed this deployment (a first request) and the create named a
        // different one: end both, fail closed. The reconciler ends this one and retries at
        // the next generation (design/06 §3.11).
        let mut map = HashMap::clone(&map);
        for id in others {
            if let Some(b) = map.get_mut(&id) {
                if b.generation == generation {
                    map.remove(&id);
                    ended.insert(id);
                } else {
                    b.staged = None;
                }
            }
        }
        self.state.sandboxes.store(Arc::new(map));
        ended.insert(sandbox);
        self.clear_staged(agent, |(g, _)| g == generation);
        Err(GateError::Internal)
    }

    async fn commit_deployment(&self, agent: AgentId, generation: Generation, bundle: BundleHash) {
        // Two swaps, so a panic between them (which poisons the writer lock; `write` recovers it)
        // leaves one map committed and the other not. Neither order can widen access: the rules
        // always come from the active bundle (POL-006); the agent's `current_generation` and
        // `staged` and a binding's generation, bundle hash and `staged` only say which sandbox
        // generation is accepted (`SandboxBinding::accepts`) and what `deployment` reports. The
        // half-applied state accepts the old generation, the new one, or both for this agent's
        // sandboxes, and never another agent's names or rules.
        let _w = self.state.write();
        let committed = Some((generation, bundle));
        self.state.agents.rcu(|map| {
            let mut map = HashMap::clone(map);
            if let Some(view) = map.get_mut(&agent) {
                view.current_generation = Some(generation);
                if view.staged == committed {
                    view.staged = None;
                }
            }
            map
        });
        self.state.sandboxes.rcu(|map| {
            let mut map = HashMap::clone(map);
            for b in map.values_mut() {
                if b.agent_id == agent && b.staged == committed {
                    (b.generation, b.bundle_hash, b.staged) = (generation, bundle, None);
                }
            }
            map
        });
    }

    async fn end_sandbox(&self, sandbox: SandboxId) {
        let mut ended = self.state.write();
        let mut map = HashMap::clone(&self.state.sandboxes.load());
        let gone = map.remove(&sandbox);
        self.state.sandboxes.store(Arc::new(map));
        ended.insert(sandbox);
        // Its create, or an update staged on it, is over too: generations are never reused.
        if let Some(b) = gone {
            let live = (b.generation, b.bundle_hash);
            self.clear_staged(b.agent_id, |t| t == live || Some(t) == b.staged);
        }
    }

    async fn remove_agent(&self, agent: AgentId) {
        let _w = self.state.write();
        self.state.sandboxes.rcu(|map| {
            let mut map = HashMap::clone(map);
            map.retain(|_, b| b.agent_id != agent);
            map
        });
        self.state.agents.rcu(|map| {
            let mut map = HashMap::clone(map);
            map.remove(&agent);
            map
        });
    }

    fn deployment(
        &self,
        agent: AgentId,
        generation: Generation,
        bundle: BundleHash,
    ) -> DeploymentState {
        // One consistent view of every map: a write in progress is seen whole or not at all.
        let _w = self.state.write();
        let tuple = Some((generation, bundle));
        let view = self.state.agents.load();
        let view_staged = view.get(&agent).and_then(|v| v.staged);
        let sandboxes = self.state.sandboxes.load();
        let bindings = || sandboxes.values().filter(|b| b.agent_id == agent);
        if view_staged == tuple || bindings().any(|b| b.staged == tuple) {
            return DeploymentState::Staged;
        }
        if bindings().any(|b| (b.generation, b.bundle_hash) == (generation, bundle)) {
            return DeploymentState::Live;
        }
        let active = self.state.active.load_full();
        if let Some(a) = active.as_ref().filter(|a| a.hash == bundle) {
            if !a.agents.contains(&agent) {
                return DeploymentState::AgentNotInBundle;
            }
            return DeploymentState::NotStaged;
        }
        let named = |s: Option<(Generation, BundleHash)>| s.is_some_and(|(_, h)| h == bundle);
        let known = view.values().any(|v| named(v.staged))
            || sandboxes
                .values()
                .any(|b| b.bundle_hash == bundle || named(b.staged));
        if known {
            DeploymentState::NotStaged
        } else {
            DeploymentState::BundleUnknown
        }
    }
}

impl Gate {
    /// Clears `agent`'s staged create when `over` says it is over. Under the write lock.
    fn clear_staged(&self, agent: AgentId, over: impl Fn((Generation, BundleHash)) -> bool) {
        self.state.agents.rcu(|map| {
            let mut map = HashMap::clone(map);
            if let Some(view) = map.get_mut(&agent)
                && view.staged.is_some_and(&over)
            {
                view.staged = None;
            }
            map
        });
    }

    /// The book's rebase over `ask`; a test can plant its answer.
    async fn rebase_book(&self, ask: &GateAsk) -> Result<RebaseReport, BookError> {
        #[cfg(test)]
        if let Some(e) = self.state.faults.take_rebase_error() {
            return Err(e);
        }
        let deps = self.deps();
        deps.book.rebase(ask, deps.clock.now()).await
    }

    /// The agents map after a load: a view for every id, or its names refreshed (R80). Built from
    /// the current map under the writer lock and stored by the caller; stores nothing itself.
    fn next_agents(&self, ids: &AgentIds) -> Arc<HashMap<AgentId, AgentView>> {
        #[cfg(test)]
        assert!(
            !self.state.faults.take_panic_agents(),
            "planted fault: building the agents map"
        );
        let mut map = HashMap::clone(&self.state.agents.load());
        for r in ids.values() {
            map.entry(r.id)
                .or_insert_with(|| AgentView::new(r))
                .refresh(r);
        }
        Arc::new(map)
    }

    /// Inserts a view for every id of a load, or refreshes its names (R80).
    fn refresh_agents(&self, ids: &AgentIds) {
        self.state.agents.rcu(|map| {
            let mut map = HashMap::clone(map);
            for r in ids.values() {
                map.entry(r.id)
                    .or_insert_with(|| AgentView::new(r))
                    .refresh(r);
            }
            map
        });
    }
}

/// The gate's step 6 over a new bundle, for `ApprovalBook::rebase` (design/03 §3.10.1, R72).
pub(crate) struct GateAsk {
    pub(crate) bundle: Arc<LoadedBundle>,
    pub(crate) engine: Arc<dyn PolicyEngine>,
    pub(crate) agents: Arc<HashMap<AgentId, AgentView>>,
}

impl CurrentAsk for GateAsk {
    fn ask_options(
        &self,
        agent: AgentId,
        generation: Generation,
        call: &CanonicalCall,
    ) -> CurrentAskResult {
        let _ = generation;
        let Some(view) = self.agents.get(&agent) else {
            return CurrentAskResult::NoAsk;
        };
        // Probe agents are evaluated against the probe slot, which an apply never changes (R84).
        if view.is_probe() {
            return CurrentAskResult::NotGoverned;
        }
        if !self.bundle.agents.contains(&agent) {
            return CurrentAskResult::NoAsk;
        }
        let Some((path, tool, arguments)) = parse_call(call) else {
            return CurrentAskResult::NoAsk;
        };
        let Some(binding) = self.bundle.servers.get(&(agent, path)) else {
            return CurrentAskResult::NoAsk;
        };
        let key = view.key();
        let ctx = ToolCallContext {
            agent: &key,
            server: &binding.server,
            tool: &tool,
            arguments: Some(&arguments),
            caller_chain: &view.ancestors,
        };
        match self
            .engine
            .decide_tool_call(&self.bundle.policy, &ctx)
            .outcome
        {
            VerdictOutcome::Ask { options, .. } => CurrentAskResult::Ask(options),
            _ => CurrentAskResult::NoAsk,
        }
    }
}

/// `(server.path, tool, arguments)` of a canonical call (design/02 §5.5).
fn parse_call(call: &CanonicalCall) -> Option<(String, String, serde_json::Value)> {
    let mut v: serde_json::Value = serde_json::from_slice(call.as_bytes()).ok()?;
    let path = v.pointer("/server/path")?.as_str()?.to_owned();
    let tool = v.get("tool")?.as_str()?.to_owned();
    let arguments = v.get_mut("arguments")?.take();
    Some((path, tool, arguments))
}

/// Tests only: holds a bundle load between its swap and its rebase while a test says so.
#[cfg(test)]
async fn hold_swap_window(gate: &Gate) {
    let window = gate
        .state
        .swap_window
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clone();
    if let Some((entered, release)) = window {
        entered.notify_one();
        release.notified().await;
    }
}

#[cfg(test)]
#[path = "registry_tests.rs"]
mod tests;
