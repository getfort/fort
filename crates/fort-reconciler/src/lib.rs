//! The control loop that converges desired state (the applied bundle) with actual state (the
//! runtime and the tool host) (design/06 §3.4–§3.11).
//!
//! M08d: the model and its read-only loaders ([`model`]), the state machine ([`state`]), the
//! planner ([`plan`]), the keyed queue ([`queue`]) and backoff ([`backoff`]).
//! [`Reconciler::spawn`] starts the workers and the resync and drift timers; each worker loads
//! a key, plans it, and hands the plan to the executor (M08e1), which journals every runtime
//! write (op row, intent entry awaited durable, call with the op id, result) and makes the
//! gate-registry calls. [`Handle::deploy_probe`] / [`Handle::remove_probe`] stay unimplemented
//! (M08e2); the config-drift watcher is M15d.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

mod adopt;
pub mod backoff;
pub mod beat;
pub mod config;
pub mod config_drift;
pub mod control;
mod deps;
mod drift;
mod error;
mod exec;
pub mod model;
pub mod plan;
pub mod probe;
pub mod queue;
mod runtime_status;
pub mod state;
mod watchers;
mod worker;

use std::sync::Arc;
use std::time::Instant;

use fort_core::runtime::ReconcileTrigger;
use fort_core::toolhost::ToolServerId;
use fort_core::{AgentId, ProjectId};

pub use beat::ReconcilerBeat;
pub use config::ReconcilerConfig;
pub use deps::ReconcilerDeps;
pub use error::ReconcileError;
pub use probe::{ProbeDeployed, ProbeDeployment, ProbeMutex};
pub use runtime_status::{RuntimeStatus, StatusSnapshot};

/// What the keyed queue reconciles (design/06 §3.8): one entry per key, de-duplicated.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum QueueKey {
    /// A project's workspace and providers.
    Project(ProjectId),
    /// A tool server's container.
    ToolServer(ToolServerId),
    /// An agent's sandbox.
    Agent(AgentId),
}

/// The reconciler; [`Reconciler::spawn`] starts it.
#[derive(Debug)]
pub struct Reconciler;

impl Reconciler {
    /// Starts `[reconciler] workers` workers and the resync and drift timers on the deps'
    /// tracker; they stop with the deps' cancel token.
    pub fn spawn(deps: ReconcilerDeps) -> Handle {
        let beat = ReconcilerBeat::new(Arc::clone(&deps.clock));
        Self::spawn_with(deps, beat)
    }

    /// [`Reconciler::spawn`] with the progress record fortd made before anything started, so
    /// the watchdog can read it (OPS-012). The beat moves from its start-up phase to running
    /// once the workers are up.
    pub fn spawn_with(deps: ReconcilerDeps, beat: ReconcilerBeat) -> Handle {
        if deps.control.bootstrap(&deps).is_err() {
            let queue = Arc::new(queue::KeyedQueue::default());
            queue.close();
            beat.set_waiting(true);
            tracing::error!("reconciler restriction control refused attachment");
            return Handle::new(deps, queue, beat);
        }
        let Some(enforcer) = deps.control.enforcer() else {
            let queue = Arc::new(queue::KeyedQueue::default());
            queue.close();
            beat.set_waiting(true);
            return Handle::new(deps, queue, beat);
        };
        let queue = enforcer.queue.clone();
        worker::start(&deps, &queue, &beat);
        beat.set_running();
        Handle::new(deps, queue, beat)
    }
}

/// The reconciler's handle: enqueue work and run the probe deployment. Cloned freely.
#[derive(Clone)]
pub struct Handle {
    deps: ReconcilerDeps,
    queue: Arc<queue::KeyedQueue>,
    beat: ReconcilerBeat,
    /// The sandboxes whose post-link step the probe flows completed (they run outside the
    /// workers, which keep their own set).
    probe_bound: Arc<exec::Bound>,
}

impl std::fmt::Debug for Handle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Handle").finish_non_exhaustive()
    }
}

impl Handle {
    fn new(deps: ReconcilerDeps, queue: Arc<queue::KeyedQueue>, beat: ReconcilerBeat) -> Self {
        Self {
            deps,
            queue,
            beat,
            probe_bound: Arc::default(),
        }
    }

    /// The reconciler's progress record, for the watchdog.
    #[must_use]
    pub fn beat(&self) -> ReconcilerBeat {
        self.beat.clone()
    }

    /// Reconcile `key` now (an event: apply, stop, watch, RPC).
    pub fn enqueue(&self, key: QueueKey) {
        self.queue.push(key, tokio::time::Instant::now());
    }

    /// Reconcile every desired and observed object now (apply commit).
    pub fn enqueue_all(&self) {
        worker::enqueue_all(&self.deps, &self.queue, false);
    }

    /// Runs the executor's own steps (op journal, intent entries, write intents, gate-registry
    /// calls) for exactly these probe rows, outside the planner and the keyed queue; returns
    /// when every sandbox is Ready or `deadline` passes (R79).
    pub async fn deploy_probe(
        &self,
        probe: ProbeDeployment,
        deadline: Instant,
    ) -> Result<ProbeDeployed, ReconcileError> {
        probe::deploy(&self.deps, &self.probe_bound, probe, deadline).await
    }

    /// Removes one probe run's sandboxes and tool-server container with the executor's steps
    /// (R79).
    pub async fn remove_probe(
        &self,
        probe: &fort_store::types::ProbeIds,
    ) -> Result<(), ReconcileError> {
        probe::remove(&self.deps, &self.probe_bound, probe).await
    }
}

/// The stop switch kicks the reconciler through core's trait (design/03 §3.6 step 6, R78).
impl ReconcileTrigger for Handle {
    fn enqueue(&self, agent: AgentId) {
        Handle::enqueue(self, QueueKey::Agent(agent));
    }
}

#[cfg(test)]
mod lib_tests;

#[cfg(test)]
extern crate self as fort_reconciler;
#[cfg(test)]
#[path = "test_support/mod.rs"]
mod support;
