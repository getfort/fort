//! The reconciler (design/06 §3.1; M08i2 step 14), against `main`'s reconciler (coordinator
//! decision on #206, option A with A2): a deferred trigger for the API and `Stops` that the
//! spawn completes, the runtime status read from the reconciler's own (M08e2), and
//! the config-drift watcher. The #191 integration is listed in the impl-plan, §1a.

use std::sync::{Arc, OnceLock};
use std::time::Duration;

use fort_api::{ApplyTrigger, RuntimeStatus, RuntimeStatusSource};
use fort_core::AgentId;
use fort_core::runtime::ReconcileTrigger;
use fort_reconciler::config_drift::{ConfigDriftDeps, ConfigDriftWatcher};
use fort_reconciler::{Handle, Reconciler, ReconcilerBeat, ReconcilerDeps};
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;

/// The fixed text of a failed poll; never the error's own text.
const UNREACHABLE: &str = "runtime unreachable";

/// The reconciler's handle once it is spawned. A kick before then is dropped, logged at
/// debug: `spawn` queues every key right after `set`, which covers it.
#[derive(Default)]
pub(crate) struct Deferred(OnceLock<Handle>);

impl Deferred {
    fn set(&self, handle: Handle) -> Option<&Handle> {
        if self.0.set(handle).is_err() {
            tracing::error!("the reconciler was spawned twice");
            return None;
        }
        self.0.get()
    }

    /// The handle once the reconciler is spawned, `None` before (M16b: the probe runner is
    /// installed from it).
    pub(crate) fn get(&self) -> Option<&Handle> {
        self.0.get()
    }
}

impl ReconcileTrigger for Deferred {
    fn enqueue(&self, agent: AgentId) {
        if let Some(h) = self.0.get() {
            ReconcileTrigger::enqueue(h, agent);
        } else {
            tracing::debug!(%agent, "reconcile kick before the reconciler started");
        }
    }
}

impl ApplyTrigger for Deferred {
    fn enqueue_all(&self) {
        if let Some(h) = self.0.get() {
            h.enqueue_all();
        } else {
            tracing::debug!("reconcile-all kick before the reconciler started");
        }
    }
}

/// `GetRuntimeInfo`'s status, read from the reconciler's status: the reconciler's control
/// polls the runtime once a second and the status is a projection of what it learned, so there
/// is no second poller (design/06 §3.16). While the runtime is not known to answer, the error is
/// the fixed [`UNREACHABLE`], never the failure's own text.
pub(crate) struct StatusSource(pub(crate) Arc<fort_reconciler::RuntimeStatus>);

impl RuntimeStatusSource for StatusSource {
    fn status(&self) -> RuntimeStatus {
        let snap = self.0.snapshot();
        RuntimeStatus {
            connected: snap.connected,
            last_contact: self.0.last_contact(),
            last_error: (!snap.connected).then(|| UNREACHABLE.to_owned()),
            global_policy_active: snap.global_policy_active,
        }
    }
}

/// `fort_runtime_connected`, `fort_runtime_governed`, `fort_degraded{reason="gateway_extension_auth"}`,
/// `fort_runtime_watch_reconnects_total` and `fort_runtime_drift_total{kind}`.
pub(crate) struct StatusMetrics(pub(crate) Arc<fort_reconciler::RuntimeStatus>);

impl fort_api::MetricsSource for StatusMetrics {
    fn render(&self) -> String {
        self.0.render_metrics()
    }
}

/// Spawns the reconciler (sharing `beat` with the watchdog), completes the deferred trigger,
/// then queues every key once so a kick dropped before `set` is still reconciled (§1a).
pub(crate) fn spawn(deps: ReconcilerDeps, deferred: &Deferred, beat: ReconcilerBeat) {
    let handle = Reconciler::spawn_with(deps, beat);
    if let Some(h) = deferred.set(handle) {
        h.enqueue_all();
        tracing::info!("reconciler started");
    }
}

/// The config-drift watcher (#152); its flag renders `fort_degraded{reason="config_drift"}`.
pub(crate) fn drift(
    deps: ConfigDriftDeps,
    tasks: &TaskTracker,
    cancel: CancellationToken,
) -> Option<Arc<ConfigDriftWatcher>> {
    match ConfigDriftWatcher::spawn(deps, tasks, cancel) {
        Ok(w) => Some(Arc::new(w)),
        Err(e) => {
            tracing::warn!(error = %e, "config-drift watcher not started");
            None
        }
    }
}

/// `fort_reconciler_lease_allowance_seconds`: how long a reconciler lease may go without
/// completing a step before the watchdog calls it a stall (M08i3).
pub(crate) struct AllowanceMetric(pub(crate) Duration);

impl fort_api::MetricsSource for AllowanceMetric {
    fn render(&self) -> String {
        format!(
            "fort_reconciler_lease_allowance_seconds {}\n",
            self.0.as_secs()
        )
    }
}

/// `fort_degraded{reason="config_drift"}`.
pub(crate) struct DriftMetric(pub(crate) Option<Arc<ConfigDriftWatcher>>);

impl fort_api::MetricsSource for DriftMetric {
    fn render(&self) -> String {
        let v = u8::from(self.0.as_ref().is_some_and(|w| w.drifted()));
        format!("fort_degraded{{reason=\"config_drift\"}} {v}\n")
    }
}

#[cfg(test)]
#[path = "reconciler_tests.rs"]
mod tests;
