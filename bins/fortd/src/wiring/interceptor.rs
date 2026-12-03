//! Wires the gateway-interceptor shell (design/07 §2.5, M09b): Warden's `ControlPlaneGuard`
//! hosted on the two Unix sockets the gateway calls, and the guard's denial-summary timer.
//! Daemon composition (M08i) builds `InterceptorWiring` with the write-intent registry it shares
//! with the runtime adapter; until then the component reports itself unwired.

use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::Duration;

use fort_core::Clock;
use fort_core::ledger::DecisionSink;
use fort_core::provider::ProfileCatalogSource;
use fort_core::write_intent::WriteIntents;
use fort_openshell::interceptor::{
    self, InterceptorConfig, InterceptorDeps, InterceptorHandles, InterceptorStartError,
};
use fort_store::repos::{RuntimeOpRepo, SandboxMapRepo};
use fort_warden_gate::control_plane::GuardLimits;
use fort_warden_gate::{ControlPlaneGuardImpl, GuardDeps};
use tokio::sync::watch;
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;

use super::{Deps, WiringError};

/// What the shell and its guard need from the rest of fortd.
#[derive(Clone)]
pub(crate) struct InterceptorWiring {
    /// Shared with `OpenShellRuntime` (design/06 §2.8).
    pub(crate) intents: Arc<WriteIntents>,
    /// fortd's operator certificate fingerprint (design/07 §3.5).
    pub(crate) operator_fingerprint: String,
    /// The ledger.
    pub(crate) ledger: Arc<dyn DecisionSink>,
    /// `committed()`: the sandbox map.
    pub(crate) sandboxes: Arc<dyn SandboxMapRepo>,
    /// `committed()`: the op journal.
    pub(crate) ops: Arc<dyn RuntimeOpRepo>,
    /// The clock.
    pub(crate) clock: Arc<dyn Clock>,
    /// The provider-profile catalogue (M10c), the one the provider service changes.
    pub(crate) profiles: Arc<dyn ProfileCatalogSource>,
    /// fortd's shutdown.
    pub(crate) shutdown: CancellationToken,
    /// fortd's serve barrier: the sockets bind at `spawn`, and serve once it reads `true`.
    pub(crate) serve: watch::Receiver<bool>,
}

fn failed(reason: impl std::fmt::Display) -> WiringError {
    WiringError::Failed {
        component: "interceptor",
        reason: reason.to_string(),
    }
}

/// An unusable gateway JWT key or kid, or a socket directory that is not as design/11 §3.3 says,
/// exits 78, so systemd does not restart-loop (OPS-018); anything else 1.
fn start_failed(e: &InterceptorStartError) -> WiringError {
    match e {
        InterceptorStartError::JwtKey(_) => WiringError::Key {
            component: "interceptor",
            reason: e.to_string(),
        },
        InterceptorStartError::SocketDir { .. } => WiringError::Setup {
            component: "interceptor",
            reason: e.to_string(),
        },
        _ => failed(e),
    }
}

/// The running interceptor: its handles, and its guard, kept for the last denial flush.
pub(crate) struct Interceptor {
    pub(crate) handles: InterceptorHandles,
    pub(crate) guard: Arc<ControlPlaneGuardImpl>,
}

/// Builds the guard, binds both sockets now (a failure stops fortd from starting) and spawns
/// the servers, the post-commit worker and the denial-summary timer on `tasks`.
pub(crate) fn spawn(deps: &Deps, tasks: &TaskTracker) -> Result<Interceptor, WiringError> {
    let Some(w) = deps.interceptor.clone() else {
        return Err(WiringError::NotImplemented {
            component: "interceptor",
        });
    };
    let cfg = &deps.config.interceptor;
    let mut pinned: BTreeSet<String> = cfg.extra_operator_fingerprints.iter().cloned().collect();
    pinned.insert(w.operator_fingerprint);
    let guard = ControlPlaneGuardImpl::new(GuardDeps {
        pinned,
        intents: w.intents,
        middleware_name: cfg.middleware_name.clone(),
        ledger: w.ledger,
        sandboxes: w.sandboxes,
        ops: w.ops,
        clock: Arc::clone(&w.clock),
        limits: GuardLimits {
            intent_ttl: cfg.intent_ttl.get(),
            denial_ledger_rate_per_second: cfg.denial_ledger_rate_per_second,
            committed_lookup_budget: cfg.committed_lookup_budget.get(),
            require_bundle_signature: cfg.require_bundle_signature,
        },
    })
    .map_err(failed)?;
    let guard = Arc::new(guard);
    let shell = InterceptorConfig {
        interceptor: cfg.clone(),
    };
    let shell_deps = InterceptorDeps {
        guard: guard.clone(),
        clock: w.clock,
        profiles: w.profiles,
    };
    let handles = interceptor::spawn(shell, shell_deps, w.shutdown.clone(), w.serve, tasks)
        .map_err(|e| start_failed(&e))?;
    let every = cfg.denial_summary_interval.get();
    tasks.spawn(flush_every(guard.clone(), every, w.shutdown));
    Ok(Interceptor { handles, guard })
}

/// The last flush, once the interceptor's servers have drained (shutdown step 4, after the
/// enforcement group stopped, before `daemon_stop`): a rate-limited denial handled after the
/// timer's own final flush is still written (ICP-008).
pub(crate) fn flush_after_drain(guard: &ControlPlaneGuardImpl) {
    guard.flush();
}

/// Writes the guard's denial summaries every `every`, and once more at shutdown (ICP-008).
async fn flush_every(
    guard: Arc<ControlPlaneGuardImpl>,
    every: Duration,
    shutdown: CancellationToken,
) {
    let start = tokio::time::Instant::now() + every;
    let mut tick = tokio::time::interval_at(start, every);
    loop {
        tokio::select! {
            () = shutdown.cancelled() => break,
            _ = tick.tick() => guard.flush(),
        }
    }
    guard.flush();
}

#[cfg(test)]
#[path = "interceptor_tests.rs"]
mod tests;
