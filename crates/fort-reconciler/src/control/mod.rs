//! Shared restrictive knowledge, constructed before daemon bootstrap. A snapshot is
//! observational; only current internal admission checks may release a runtime write.

mod edges;
mod poll;
mod runtime;
mod state;
pub(crate) mod stop_call;

pub(crate) use edges::EdgeKind;

use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError, Weak};

use fort_core::AgentId;
use fort_core::runtime::{Runtime, RuntimeError, RuntimeInfo};
use tokio::sync::{Notify, watch};
use tokio_util::sync::CancellationToken;

use crate::ReconcilerDeps;
use crate::exec::enforcer::Enforcer;
use crate::runtime_status::RuntimeStatus;

/// Current knowledge, never an authorization token.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RestrictionSnapshot {
    /// Monotonic observation/restriction epoch; overflow keeps admission held.
    pub epoch: u64,
    /// All required initial inventory sources have answered authoritatively.
    pub inventory_ready: bool,
    /// Last contact is known successful.
    pub connected: bool,
    /// A paired authoritative observation proves governance.
    pub governed: bool,
    /// Known global state; `None` refuses permissive work.
    pub global_policy_active: Option<bool>,
}

/// A handle cannot be rebound or resurrected after its daemon lifetime ends.
#[derive(Clone, Copy, Debug, thiserror::Error, PartialEq, Eq)]
pub enum ControlError {
    /// The lifetime supplied to the constructor ended.
    #[error("restriction control cancelled")]
    Cancelled,
    /// A different set of collaborators tried to reuse this handle.
    #[error("restriction control dependency context mismatch")]
    ContextMismatch,
}

/// One mandatory restriction source shared by bootstrap, workers and later watchers.
/// No constructor or unsupported observation defaults to healthy.
pub struct RestrictionControl {
    pub(crate) cancel: CancellationToken,
    state: Mutex<state::State>,
    context: Mutex<Option<Vec<usize>>>,
    actor: Mutex<Weak<Enforcer>>,
    wrappers: Mutex<Vec<Weak<runtime::ControlledRuntime>>>,
    invoker: OnceLock<Arc<stop_call::StopInvoker>>,
    lifetime: OnceLock<fort_core::runtime::OpId>,
    changed: watch::Sender<()>,
    pub(crate) wake: Notify,
    /// Wakes the edge reporter when an edge is queued (never `wake`, which the enforcer waits on).
    edge_wake: Notify,
    /// The runtime status that sees interceptor-bound write results (design/06 §3.16). Weak:
    /// the status holds this control, so a strong reference here would be a cycle.
    status: OnceLock<Weak<RuntimeStatus>>,
}

impl std::fmt::Debug for RestrictionControl {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RestrictionControl")
            .field("snapshot", &self.snapshot())
            .finish_non_exhaustive()
    }
}

pub(crate) fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

impl RestrictionControl {
    /// Creates unknown knowledge bound permanently to `cancel`. Use the same daemon
    /// lifetime for deps; no tasks or permissive work are started by construction.
    pub fn new(cancel: CancellationToken) -> Arc<Self> {
        Arc::new(Self {
            cancel,
            state: Mutex::new(state::State::new()),
            context: Mutex::new(None),
            actor: Mutex::new(Weak::new()),
            wrappers: Mutex::new(Vec::new()),
            invoker: OnceLock::new(),
            lifetime: OnceLock::new(),
            changed: watch::channel(()).0,
            wake: Notify::new(),
            edge_wake: Notify::new(),
            status: OnceLock::new(),
        })
    }

    /// Shares observations from every runtime caller without changing Runtime's API.
    pub fn wrap_runtime(self: &Arc<Self>, inner: Arc<dyn Runtime>) -> Arc<dyn Runtime> {
        let wrapped = Arc::new(runtime::ControlledRuntime {
            inner: stop_call::StopInvoker::new(inner, Arc::downgrade(self)),
            control: self.clone(),
        });
        let mut wrappers = lock(&self.wrappers);
        wrappers.retain(|w| w.strong_count() > 0);
        wrappers.push(Arc::downgrade(&wrapped));
        wrapped
    }

    /// Subscribes before any inventory reads. Same-context calls reuse the actor;
    /// different dependencies and cancelled lifetimes refuse attachment.
    pub fn bootstrap(self: &Arc<Self>, deps: &ReconcilerDeps) -> Result<(), ControlError> {
        if self.cancel.is_cancelled() || deps.cancel.is_cancelled() {
            return Err(ControlError::Cancelled);
        }
        if !Arc::ptr_eq(self, &deps.control) {
            return Err(ControlError::ContextMismatch);
        }
        let key = context_key(deps);
        let mut context = lock(&self.context);
        match context.as_ref() {
            Some(existing) if *existing != key => return Err(ControlError::ContextMismatch),
            Some(_) => return Ok(()),
            None => {}
        }
        let wrapper = lock(&self.wrappers)
            .iter()
            .filter_map(Weak::upgrade)
            .find(|w| Arc::as_ptr(w).cast::<()>().addr() == address(&deps.runtime))
            .ok_or(ControlError::ContextMismatch)?;
        if self.invoker.set(wrapper.inner.clone()).is_err() {
            return Err(ControlError::ContextMismatch);
        }
        *context = Some(key);
        let actor = Enforcer::bootstrap(deps, self);
        *lock(&self.actor) = Arc::downgrade(&actor);
        Ok(())
    }

    /// Returns only observations. The caller must not cache these as permission.
    pub fn snapshot(&self) -> RestrictionSnapshot {
        lock(&self.state).snapshot
    }

    /// Waits for initialized knowledge and initial dispatch, even when a cause
    /// remains active. Cancellation always wins; ready does not mean unrestricted.
    pub async fn ready(&self) -> Result<(), ControlError> {
        let mut changed = self.changed.subscribe();
        loop {
            if self.cancel.is_cancelled() {
                return Err(ControlError::Cancelled);
            }
            if self.initialized() {
                return Ok(());
            }
            tokio::select! {
                biased;
                () = self.cancel.cancelled() => return Err(ControlError::Cancelled),
                _ = changed.changed() => {}
            }
        }
    }

    fn initialized(&self) -> bool {
        let state = lock(&self.state);
        let known = state.known() && state.snapshot.inventory_ready && !state.gating_pending();
        drop(state);
        known && self.enforcer().is_some_and(|e| e.initial_dispatched())
    }

    pub(crate) fn enforcer(&self) -> Option<Arc<Enforcer>> {
        lock(&self.actor).upgrade()
    }

    pub(crate) fn stop_invoker(&self) -> Option<Arc<stop_call::StopInvoker>> {
        self.invoker.get().cloned()
    }

    pub(crate) fn stop_lifetime(&self) -> Result<fort_core::runtime::OpId, RuntimeError> {
        if let Some(id) = self.lifetime.get() {
            return Ok(*id);
        }
        let mut bytes = [0; 16];
        getrandom::fill(&mut bytes).map_err(|_| RuntimeError::Unavailable {
            retry_after: std::time::Duration::ZERO,
        })?;
        let id = fort_core::runtime::OpId::from_random(bytes);
        let _ = self.lifetime.set(id);
        self.lifetime
            .get()
            .copied()
            .ok_or(RuntimeError::Unavailable {
                retry_after: std::time::Duration::ZERO,
            })
    }

    /// The restriction state is known and lets a permissive store write through, as [`Self::held`]
    /// judges it, minus the enforcer's per-agent holds: what a relink needs (ENF-011). A relink
    /// sends nothing to the runtime and is the very thing that ends its agent's create hold.
    pub(crate) fn admits_relink(&self) -> bool {
        if self.cancel.is_cancelled() {
            return false;
        }
        let state = lock(&self.state);
        !state.gating_pending()
            && state.known()
            && state.snapshot.inventory_ready
            && !state.loss
            && state.snapshot.governed
            && state.snapshot.global_policy_active == Some(false)
    }

    pub(crate) fn held(&self, agent: Option<AgentId>) -> bool {
        self.held_reason(agent).is_some()
    }

    /// Why [`Self::held`] holds `agent`: the first condition that holds, as a fixed name (no
    /// values), or `None` when nothing does.
    pub(crate) fn held_reason(&self, agent: Option<AgentId>) -> Option<&'static str> {
        if self.cancel.is_cancelled() {
            return Some("cancelled");
        }
        let state = lock(&self.state);
        let reason = if state.gating_pending() {
            Some("gating_edge_pending")
        } else if !state.known() {
            Some("state_unknown")
        } else if !state.snapshot.inventory_ready {
            Some("inventory_not_ready")
        } else if state.loss {
            Some("governance_lost")
        } else if !state.snapshot.governed {
            Some("ungoverned")
        } else if state.snapshot.global_policy_active != Some(false) {
            Some("global_policy")
        } else {
            None
        };
        drop(state);
        reason.or_else(|| match self.enforcer() {
            None => Some("no_enforcer"),
            Some(e) if e.held(agent) => Some("enforcer_hold"),
            Some(_) => None,
        })
    }

    pub(crate) fn signal_ready(&self) {
        self.changed.send_replace(());
    }

    pub(crate) fn signal(&self) {
        self.changed.send_replace(());
        self.wake.notify_one();
        self.edge_wake.notify_one();
    }

    /// Changes whenever the control's knowledge or queue changes (a connect edge, a global flip).
    pub(crate) fn subscribe(&self) -> watch::Receiver<()> {
        self.changed.subscribe()
    }

    /// How often the reported link came up, and how often it came back after a failure. Not an
    /// epoch: `RestrictionSnapshot::epoch` keeps its general freshness meaning.
    pub(crate) fn link_counts(&self) -> (u64, u64) {
        lock(&self.state).link_counts()
    }

    /// Queues one more evidence record behind the restriction edges, in order, retried until
    /// durable by the same reporter. It never gates admission.
    pub(crate) fn push_status(&self, body: fort_core::ledger::payload::EntryBody) {
        lock(&self.state).edge(body);
        self.signal();
    }

    /// Registers the status that observes interceptor-bound write results; the first one wins.
    pub(crate) fn attach_status(&self, status: Weak<RuntimeStatus>) {
        let _ = self.status.set(status);
    }

    pub(crate) fn status(&self) -> Option<Arc<RuntimeStatus>> {
        self.status.get().and_then(Weak::upgrade)
    }

    /// Whether an edge of `kind` is queued and not yet durable.
    pub(crate) fn edge_pending(&self, kind: EdgeKind) -> bool {
        lock(&self.state).edge_pending(kind)
    }

    pub(crate) fn observe_info(&self, answer: &Result<RuntimeInfo, RuntimeError>) {
        lock(&self.state).info(answer);
        self.signal();
    }

    pub(crate) fn sight_global(&self) {
        lock(&self.state).global_sighting();
        self.signal();
    }

    pub(crate) fn unknown(&self) {
        lock(&self.state).unknown();
        self.signal();
    }

    pub(crate) fn finish_poll(
        &self,
        begun: (u64, u64),
        info: &Result<RuntimeInfo, RuntimeError>,
        global: &Result<bool, RuntimeError>,
    ) {
        lock(&self.state).finish_poll(begun, info, global);
        self.signal();
    }

    pub(crate) fn begin_poll(&self) -> (u64, u64) {
        lock(&self.state).poll_epoch()
    }

    pub(crate) fn known_loss(&self) -> bool {
        lock(&self.state).loss
    }

    pub(crate) fn pending_edge(&self) -> Option<(u64, fort_core::ledger::payload::EntryBody)> {
        lock(&self.state).pending.front().cloned()
    }

    pub(crate) fn ack_edge(&self, sequence: u64) {
        let mut state = lock(&self.state);
        if state.pending.front().is_some_and(|(id, _)| *id == sequence) {
            state.pending.pop_front();
        }
        drop(state);
        self.signal();
    }

    pub(crate) fn producer(self: &Arc<Self>, deps: ReconcilerDeps) {
        poll::start(self, deps);
    }

    pub(crate) fn inventory(&self, ready: bool) {
        lock(&self.state).snapshot.inventory_ready = ready;
        self.signal();
    }
}

fn address<T: ?Sized>(value: &Arc<T>) -> usize {
    Arc::as_ptr(value).cast::<()>().addr()
}

fn context_key(d: &ReconcilerDeps) -> Vec<usize> {
    // The running tracked actor owns these Arcs until cancellation; addresses cannot
    // be recycled within this lifetime. After cancellation bootstrap always refuses.
    vec![
        address(&d.runtime),
        address(&d.ledger),
        address(&d.agents),
        address(&d.sandboxes),
        address(&d.ops),
        address(&d.stops),
        address(&d.stop_records),
        address(&d.probes),
        address(&d.projects),
        address(&d.bundles),
        address(&d.providers),
        address(&d.tool_servers),
        address(&d.clock),
    ]
}
