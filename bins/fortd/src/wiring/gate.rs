//! The gate (design/02; M08i2 step 8b and 11): `fort_warden_gate::Gate` built from `fortd.toml`
//! `[gate]`, `[openshell]` and `[ledger]`, and its supervisor-middleware shell (M04d), the gRPC
//! service OpenShell calls. The shell binds at step 11 and serves only after the serve barrier.

use std::sync::Arc;

use fort_config::DaemonConfig;
use fort_core::Clock;
use fort_core::approval::StopSwitch;
use fort_core::attest::AttestKeys;
use fort_core::gate::{GateRegistry, ToolCallGate};
use fort_core::ledger::DecisionSink;
use fort_core::limiter::NoopLimiter;
use fort_openshell::middleware::{
    JwksMonitor, KeyReload, MiddlewareConfig, MiddlewareDeps, MiddlewareError, MiddlewareShell,
};
use fort_warden_approvals::ApprovalBook;
use fort_warden_gate::{Gate, GateConfig, GateDeps};
use fort_warden_inspect::ParseLimits;
use fort_warden_policy::PolicyEngine;
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;

use super::WiringError;

/// `GateConfig` from `fortd.toml`; the parser limits the file does not set keep their defaults.
pub(crate) fn config(cfg: &DaemonConfig) -> GateConfig {
    let g = &cfg.gate;
    let size = |n: u64, d: usize| usize::try_from(n).unwrap_or(d);
    let base = ParseLimits::default();
    let limits = ParseLimits {
        max_body_bytes: size(g.limits.max_body_bytes, base.max_body_bytes),
        max_depth: g.limits.max_depth,
        max_members: size(g.limits.max_members, base.max_members),
        max_string_bytes: size(g.limits.max_string_bytes, base.max_string_bytes),
        ..base
    };
    GateConfig {
        deadline: g.deadline.get(),
        store_timeout: g.store_timeout.get(),
        signal_budget: g.signal_budget.get(),
        max_inflight_per_sandbox: g.max_inflight_per_sandbox,
        max_inflight_total: g.max_inflight_total,
        limits,
        relay_host: cfg.openshell.relay_host.clone(),
        relay_port: cfg.openshell.relay_port,
        store_tool_arguments: cfg.ledger.store_tool_arguments,
        max_call_bytes: cfg.ledger.max_call_bytes,
        durable_wait: cfg.ledger.gate_durable_wait(),
    }
}

/// What the gate is built from.
pub(crate) struct GateInputs {
    pub(crate) engine: Arc<dyn PolicyEngine>,
    pub(crate) book: Arc<ApprovalBook>,
    pub(crate) stops: Arc<dyn StopSwitch>,
    pub(crate) ledger: Arc<dyn DecisionSink>,
    pub(crate) attest: Arc<AttestKeys>,
    pub(crate) clock: Arc<dyn Clock>,
}

/// Step 8b: the gate, not yet bound. No signals and no limiter in v0 (design/02 §6).
pub(crate) fn build(cfg: &DaemonConfig, i: GateInputs) -> Arc<Gate> {
    Arc::new(Gate::new(GateDeps {
        config: config(cfg),
        engine: i.engine,
        book: i.book,
        stops: i.stops,
        ledger: i.ledger,
        signals: Vec::new(),
        limiter: Arc::new(NoopLimiter),
        attest: i.attest,
        clock: i.clock,
    }))
}

/// The bound shell: the SIGHUP key reload, and the serve task, awaited at shutdown step 4; and the
/// JWKS cross-check, which `serve` starts once the gateway answers (SPA-467).
pub(crate) struct GateRun {
    /// The shell's accept beat, for the watchdog (OPS-012); the gate's decisions are `Gate::heartbeat()`.
    pub(crate) accept: fort_core::Heartbeat,
    pub(crate) reload: KeyReload,
    pub(crate) drained: JoinHandle<()>,
    pub(crate) jwks: JwksMonitor,
}

/// What `run` needs besides the config.
pub(crate) struct RunInputs<'a> {
    pub(crate) calls: Arc<dyn ToolCallGate>,
    pub(crate) registry: Arc<dyn GateRegistry>,
    pub(crate) clock: Arc<dyn Clock>,
    pub(crate) barrier: &'a watch::Receiver<bool>,
    pub(crate) shutdown: CancellationToken,
    pub(crate) tasks: &'a TaskTracker,
    /// Tests dial the JWKS check through this instead of TCP; production has no such field.
    #[cfg(test)]
    pub(crate) jwks_dial: Option<Arc<dyn fort_openshell::middleware::Dial>>,
}

fn key_or_failed(e: &MiddlewareError) -> WiringError {
    match e {
        // OPS-018: unusable key material must not restart-loop.
        MiddlewareError::Keys(_) | MiddlewareError::Tls(_) => WiringError::Key {
            component: "gate",
            reason: e.to_string(),
        },
        _ => WiringError::Failed {
            component: "gate",
            reason: e.to_string(),
        },
    }
}

/// Step 11: reads the JWT key files, loads TLS and binds the listener now, so any of them
/// failing stops fortd (design/02 §2.2); serves only once `barrier` is released.
pub(crate) fn run(cfg: &DaemonConfig, i: RunInputs<'_>) -> Result<GateRun, WiringError> {
    // The JWKS check comes first: a CA it cannot use stops fortd before anything is bound.
    let check = super::jwks::check(cfg)?;
    #[cfg(test)]
    let check = match i.jwks_dial.clone() {
        Some(dial) => check.with_dialer(dial),
        None => check,
    };
    let mcfg = MiddlewareConfig {
        gate: cfg.gate.clone(),
    };
    let mdeps = MiddlewareDeps {
        gate: i.calls,
        registry: i.registry,
        clock: i.clock,
    };
    let shell = MiddlewareShell::new(mcfg, mdeps).map_err(|e| key_or_failed(&e))?;
    let reload = shell.key_reload();
    let accept = shell.accept_beat();
    let jwks = shell.jwks_monitor(check);
    let serve = shell.bind(i.shutdown).map_err(|e| key_or_failed(&e))?;
    let (barrier, tasks) = (i.barrier, i.tasks);
    let b = barrier.clone();
    let drained = tasks.spawn(async move {
        if super::released(b).await
            && let Err(e) = serve.await
        {
            tracing::error!(error = %e, "gate middleware stopped");
        }
    });
    Ok(GateRun {
        accept,
        reload,
        drained,
        jwks,
    })
}
