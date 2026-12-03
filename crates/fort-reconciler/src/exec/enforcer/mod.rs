//! Independent restrictive actor. Its event loop never awaits inventory, ledger,
//! target reads, a runtime Stop, worker leases or follow-up bookkeeping.
pub(crate) mod authority;
mod bootstrap;
pub(crate) mod discovery;
mod dispatch;
mod followup;
mod identity;
pub(crate) mod journal;
mod legacy;
pub(crate) mod non_worker;
mod registry;
mod sources;
mod stopped;
mod unnamed;
pub(crate) use unnamed::labels_digest;
pub(crate) mod worker;

use std::collections::HashMap;
use std::sync::{Arc, Mutex, OnceLock, Weak};
use std::time::Duration;

use fort_core::AgentId;
use fort_core::approval::{StopChange, StopTarget};
use fort_core::runtime::{AdoptedSandbox, AgentDeployment, OpId, SandboxName, WorkspaceRef};
use fort_store::types::{ProbeIds, SandboxRecord};
use tokio::sync::broadcast::{self, error::RecvError};
use tokio::time::Instant;

use crate::control::{RestrictionControl, lock};
use crate::exec::StopState;
use crate::queue::KeyedQueue;
use crate::worker::Shared;
use crate::{QueueKey, ReconcilerDeps};
use identity::Identity;
use registry::{BootSwitch, Cause, Registry};

pub(crate) const READ_BUDGET: Duration = Duration::from_secs(1);
const TICK: Duration = Duration::from_millis(100);
pub(super) const INVENTORY_ALL: u8 = 31;

pub(crate) struct Enforcer {
    pub(super) deps: ReconcilerDeps,
    pub(super) control: Arc<RestrictionControl>,
    pub(crate) queue: Arc<KeyedQueue>,
    pub(crate) stops: Arc<StopState>,
    registry: Mutex<Registry>,
    sources: sources::Sources,
    shared: OnceLock<Weak<Shared>>,
    follow: Mutex<HashMap<AgentId, bool>>,
    jobs: Mutex<std::collections::HashSet<OpId>>,
    recovering: Mutex<std::collections::HashSet<OpId>>,
    debt: Mutex<HashMap<OpId, fort_store::types::StopContextV1>>,
    /// The next wait after a failed drift-hold correction, per Stop (kept across its jobs).
    hold_waits: Mutex<HashMap<OpId, std::time::Duration>>,
    legacy: Mutex<HashMap<OpId, (String, Option<WorkspaceRef>)>>,
    #[cfg(test)]
    claim_hook: review_tests::ClaimHook,
}

impl Enforcer {
    pub(crate) fn bootstrap(deps: &ReconcilerDeps, control: &Arc<RestrictionControl>) -> Arc<Self> {
        // Subscribe before spawning any reader or producer.
        let receiver = deps.stops.subscribe();
        let queue = Arc::new(KeyedQueue::default());
        let actor = Arc::new(Self {
            deps: deps.clone(),
            control: control.clone(),
            stops: Arc::new(StopState::new(queue.clone())),
            queue,
            registry: Mutex::new(Registry::default()),
            sources: sources::Sources::default(),
            shared: OnceLock::new(),
            follow: Mutex::new(HashMap::new()),
            jobs: Mutex::new(std::collections::HashSet::new()),
            recovering: Mutex::new(std::collections::HashSet::new()),
            debt: Mutex::new(HashMap::new()),
            hold_waits: Mutex::new(HashMap::new()),
            legacy: Mutex::new(HashMap::new()),
            #[cfg(test)]
            claim_hook: review_tests::ClaimHook::default(),
        });
        bootstrap::start(&actor);
        control.producer(deps.clone());
        let running = actor.clone();
        deps.tasks.spawn(async move {
            running.run(receiver).await;
        });
        actor
    }

    pub(crate) fn attach(self: &Arc<Self>, shared: &Arc<Shared>) {
        let mut follow = lock(&self.follow);
        if self.shared.set(Arc::downgrade(shared)).is_err() {
            return;
        }
        let pending: Vec<_> = follow.keys().copied().collect();
        follow.clear();
        drop(follow);
        for agent in pending {
            self.follow_up(agent);
        }
    }

    pub(super) fn shared(&self) -> Option<Arc<Shared>> {
        self.shared.get().and_then(Weak::upgrade)
    }

    pub(super) fn source_done(&self, bit: u8, success: bool) {
        self.sources
            .done(bit, success, |ready| self.control.inventory(ready));
    }

    pub(crate) fn register_create(
        &self,
        d: &AgentDeployment,
        w: &WorkspaceRef,
        op: OpId,
        name: SandboxName,
    ) {
        lock(&self.registry).register(Identity::creating(d, w, op, name));
        self.control.signal();
    }

    pub(crate) fn register_created(
        &self,
        d: &AgentDeployment,
        w: &WorkspaceRef,
        op: OpId,
        observed: &fort_core::runtime::SandboxObservation,
    ) {
        let mut identity = Identity::creating(d, w, op, observed.sandbox.name.clone());
        identity.sandbox = observed.sandbox.clone();
        lock(&self.registry).register_observed(identity, observed);
        self.control.signal();
    }

    /// Resolve only a registered, verified target; name-only callers cannot
    /// authorize a replacement or an unclassified discovery.
    pub(crate) fn target_agent(&self, sandbox: &fort_core::runtime::SandboxRef) -> Option<AgentId> {
        let key = format!("{}/{}", sandbox.workspace.as_str(), sandbox.name.as_str());
        let registry = lock(&self.registry);
        let target = registry.targets.get(&key)?;
        (!target.replaced
            && target.verified()
            && sandbox
                .id
                .as_ref()
                .is_none_or(|id| target.identity.sandbox.id.as_ref() == Some(id)))
        .then_some(target.identity.agent)
    }

    pub(crate) fn stop_debt(&self, sandbox: &fort_core::runtime::SandboxRef) -> bool {
        journal::held(self, sandbox)
    }

    pub(crate) fn create_debt(&self, d: &AgentDeployment, workspace: &WorkspaceRef) -> bool {
        let Ok(name) = super::ops::sandbox_name(d.agent.id, d.generation) else {
            return true;
        };
        self.stop_debt(&fort_core::runtime::SandboxRef {
            workspace: workspace.clone(),
            name,
            id: None,
        })
    }

    pub(crate) fn permissive_call(&self, sandbox: &fort_core::runtime::SandboxRef) {
        let key = format!("{}/{}", sandbox.workspace.as_str(), sandbox.name.as_str());
        let mut registry = lock(&self.registry);
        if let Some(target) = registry.targets.get_mut(&key) {
            if let Some(next) = target.observation.checked_add(1) {
                target.observation = next;
                target.rearm();
            } else {
                target.replaced = true;
            }
        }
        drop(registry);
        self.control.signal();
    }

    /// A probe agent of `run` is about to be created: its sandbox is supervised from the
    /// create call on, and stays supervised until [`Self::unregister_probe`].
    pub(crate) fn register_probe(&self, agent: AgentId, run: &ProbeIds) {
        lock(&self.registry).probe(agent, run.probe_id.to_string());
        self.control.signal();
    }

    /// Every sandbox of `run` is confirmed gone and recorded: the whole run is forgotten at
    /// once, and a late registration of it is refused. A partly removed run stays registered
    /// (the caller does not call this), so a stop still reaches what remains.
    pub(crate) fn unregister_probe(&self, run: &ProbeIds) {
        lock(&self.registry).forget_probe(run);
        self.control.signal();
    }

    pub(crate) fn register_link(&self, row: &SandboxRecord) {
        lock(&self.registry).register(Identity::mapped(row));
        self.control.signal();
    }

    pub(crate) fn publish_discovery(&self, sandbox: AdoptedSandbox) {
        lock(&self.registry).discover(sandbox);
        self.control.signal();
    }

    /// The next 1 s listing republishes every item, so a reconnect or a watcher's `Lagged`/`Ended`
    /// starts a fresh adoption pass although the sandboxes themselves did not change.
    pub(crate) fn request_relist(&self) {
        lock(&self.registry).request_relist();
        self.control.signal();
    }

    #[allow(
        dead_code,
        reason = "retained inbox is consumed by the dependent M08e2 adoption card"
    )]
    pub(crate) fn peek_discoveries(&self) -> Vec<(u64, AdoptedSandbox)> {
        lock(&self.registry)
            .inbox
            .iter()
            .map(|(id, sandbox)| (*id, sandbox.clone()))
            .collect()
    }

    /// Acknowledges one discovery and ends the hold its listing put on the agent's creates (A2).
    /// Without this an orphan's agent would stay held for ever.
    pub(crate) fn ack_discovery(&self, id: u64) {
        lock(&self.registry).ack_release(id);
        self.control.signal();
    }

    /// Acknowledges a discovery fresh reads found obsolete, classifying nothing.
    pub(crate) fn ack_obsolete(&self, id: u64) {
        lock(&self.registry).ack_obsolete(id);
        self.control.signal();
    }

    /// A sandbox whose mapping ended (forgotten, or seen gone): its classification and listing are
    /// forgotten, so a sandbox still listed is republished and classified again (an orphan).
    pub(crate) fn forget_classification(&self, id: &fort_core::SandboxId) {
        lock(&self.registry).forget_classification(id);
        self.control.signal();
    }

    /// Acknowledges a live probe run's discovery, classifying nothing, and forgets its listing so
    /// the next listing republishes it.
    pub(crate) fn ack_live(&self, id: u64) {
        lock(&self.registry).ack_live(id);
        self.control.signal();
    }

    fn cause(&self, agent: AgentId) -> Option<Cause> {
        if self.deps.stops.is_stopped(agent).is_some() {
            Some(Cause::Switch(self.stops.cached_stop_id(agent)))
        } else if self.control.snapshot().global_policy_active == Some(true) {
            Some(Cause::Global)
        } else if self.control.known_loss() {
            Some(Cause::Ungoverned)
        } else {
            None
        }
    }

    pub(crate) fn initial_dispatched(&self) -> bool {
        let registry = lock(&self.registry);
        !registry.overflow
            && registry.targets.values().all(|t| {
                let cause = self.cause(t.identity.agent);
                cause.is_none()
                    || (t.cause == cause
                        && (t.covered
                            || t.receipt.as_ref().is_some_and(|r| {
                                r.dispatched && r.owner.key == t.verification_key()
                            })))
            })
    }

    pub(crate) fn held(&self, agent: Option<AgentId>) -> bool {
        if let Some(agent) = agent
            && self.deps.stops.is_stopped(agent).is_some()
        {
            return true;
        }
        let registry = lock(&self.registry);
        registry.overflow
            || agent.is_some_and(|a| {
                registry.collisions.contains(&a)
                    || registry
                        .targets
                        .values()
                        .any(|t| t.identity.agent == a && t.replaced)
            })
    }

    async fn run(self: Arc<Self>, mut receiver: broadcast::Receiver<StopChange>) {
        let mut channel_open = true;
        loop {
            tokio::select! {
                biased;
                () = self.control.cancel.cancelled() => return,
                change = receiver.recv(), if channel_open => match change {
                    Ok(change) => {
                        self.stops.note(&change);
                        let target = match change { StopChange::Stopped { target, .. } => Some(target), StopChange::Released { .. } => None };
                        if let Some(target) = target { self.force_switch(target); }
                    }
                    Err(RecvError::Lagged(_)) => self.force_switch(StopTarget::All),
                    Err(RecvError::Closed) => { channel_open = false; self.control.unknown(); }
                },
                () = self.control.wake.notified() => {},
                () = tokio::time::sleep(TICK) => {},
            }
            self.evaluate();
        }
    }

    fn force_switch(&self, scope: StopTarget) {
        let mut registry = lock(&self.registry);
        for target in registry.targets.values_mut() {
            let covered = match scope {
                StopTarget::All => true,
                StopTarget::Agent(a) => a == target.identity.agent,
            };
            if covered && self.deps.stops.is_stopped(target.identity.agent).is_some() {
                target.boot_switch = BootSwitch::Inactive;
                target.rearm();
                self.queue.cancel(QueueKey::Agent(target.identity.agent));
            }
        }
        drop(registry);
        self.control.signal();
    }

    fn evaluate(self: &Arc<Self>) {
        // Unknown commit and departed owners are retried independently; each
        // operation has at most one recovery read, even while storage is held.
        // Retained legacy holds retry by id: a committed write may leave inventory.
        let mut retry: Vec<_> = lock(&self.debt).keys().copied().collect();
        retry.extend(lock(&self.legacy).keys().copied());
        for op in retry {
            journal::recover(self, op);
        }
        let mut dispatch = Vec::new();
        let mut reads = Vec::new();
        let now = Instant::now();
        {
            let mut registry = lock(&self.registry);
            for (key, target) in &mut registry.targets {
                let cause = self.cause(target.identity.agent);
                if target.cause != cause {
                    let first = target.cause.is_none();
                    target.cause = cause;
                    target.boot_switch =
                        BootSwitch::from(first && matches!(cause, Some(Cause::Switch(None))));
                    if cause.is_none() || first {
                        target.violation = None;
                        target.saw_down = false;
                    }
                    target.rearm();
                    if cause.is_some() {
                        self.queue.cancel(QueueKey::Agent(target.identity.agent));
                    }
                }
                // Reserved probe targets need the run identity before any proof;
                // other targets remain independent of a held leftover reader.
                if target.identity.sandbox.workspace.as_str() == "fort-probe"
                    && target.identity.probe.is_none()
                    && !matches!(target.identity.origin, identity::Origin::Discovered(_))
                {
                    continue;
                }
                if now >= target.next_read
                    && let Some(owner) = target.begin_read()
                {
                    target.next_read = now + Duration::from_secs(1);
                    reads.push((key.clone(), target.identity.clone(), owner));
                }
                if cause.is_some()
                    && now >= target.next_stop
                    && let Some(owner) = target.begin_dispatch()
                {
                    dispatch.push((key.clone(), owner));
                }
            }
        }
        for (key, identity, owner) in reads {
            bootstrap::observe(self, key, identity, owner);
        }
        unnamed::read_due(self);
        for (key, owner) in dispatch {
            dispatch::start(self, key, owner);
        }
        self.control.signal_ready();
    }
}

#[cfg(test)]
mod review_tests;

#[cfg(test)]
#[path = "probe_supervision_tests.rs"]
mod probe_supervision_tests;

#[cfg(test)]
#[path = "relist_tests.rs"]
mod relist_tests;

#[cfg(test)]
#[path = "runtime_upgrade_tests.rs"]
mod runtime_upgrade_tests;
