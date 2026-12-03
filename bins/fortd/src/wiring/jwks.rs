//! The gate's gateway-JWKS cross-check, run by the daemon (design/02 §2.4; SPA-339, SPA-467):
//! the check is built from `[openshell]` and `[gate.jwt]`, starts once the gateway first
//! answers `Runtime::info`, repeats every `gate.jwt.jwks_check_interval`, and its signals
//! render on `/metrics`. It only compares: nothing here can change a key or a decision.

use std::sync::{Arc, OnceLock};
use std::time::Duration;

use fort_config::DaemonConfig;
use fort_core::runtime::Runtime;
use fort_openshell::middleware::{JwksCheck, JwksMonitor, JwksSignals};
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;

use super::WiringError;

/// The check for `cfg`: the gateway's JWKS under `openshell.endpoint`, the gateway CA and TLS
/// name, and the configured timeout. A CA that cannot be read or holds no certificate is a
/// `WiringError::Key`, so fortd never runs without the check by accident (OPS-018).
pub(crate) fn check(cfg: &DaemonConfig) -> Result<JwksCheck, WiringError> {
    JwksCheck::for_gateway(
        &cfg.gate.jwt,
        &cfg.openshell.endpoint,
        &cfg.openshell.ca_cert,
        &cfg.openshell.tls_server_name,
    )
    .map_err(|e| WiringError::Key {
        component: "gate_jwks",
        reason: e.to_string(),
    })
}

/// Polls `runtime.info()` every `every` until it first succeeds, then runs `monitor` (a check
/// at once, then every `gate.jwt.jwks_check_interval`) until `cancel`.
pub(crate) fn spawn(
    monitor: JwksMonitor,
    runtime: Arc<dyn Runtime>,
    every: Duration,
    cancel: CancellationToken,
    tasks: &TaskTracker,
) {
    tasks.spawn(async move {
        loop {
            let answered = tokio::select! {
                () = cancel.cancelled() => return,
                r = runtime.info() => r.is_ok(),
            };
            if answered {
                break;
            }
            tokio::select! {
                () = cancel.cancelled() => return,
                () = tokio::time::sleep(every) => {}
            }
        }
        monitor.run(cancel).await;
    });
}

/// The check's signals on `/metrics`; zeros until [`set`](Self::set) hands over the monitor's.
#[derive(Default)]
pub(crate) struct JwksMetric(OnceLock<Arc<JwksSignals>>);

impl JwksMetric {
    /// Hands over the running monitor's signals (once).
    pub(crate) fn set(&self, signals: Arc<JwksSignals>) {
        let _ = self.0.set(signals);
    }
}

impl fort_api::MetricsSource for JwksMetric {
    fn render(&self) -> String {
        let (mismatch, failed, compared, degraded) = self.0.get().map_or((0, 0, 0, false), |s| {
            (
                s.mismatch_total(),
                s.check_failed_total(),
                s.last_compared_secs(),
                s.degraded(),
            )
        });
        let degraded = u8::from(degraded);
        format!(
            "# TYPE fort_gate_jwks_mismatch_total counter\n\
             fort_gate_jwks_mismatch_total {mismatch}\n\
             # TYPE fort_gate_jwks_check_failed_total counter\n\
             fort_gate_jwks_check_failed_total {failed}\n\
             # TYPE fort_gate_jwks_last_compared_timestamp_seconds gauge\n\
             fort_gate_jwks_last_compared_timestamp_seconds {compared}\n\
             fort_degraded{{reason=\"gate_jwks_mismatch\"}} {degraded}\n"
        )
    }
}

#[cfg(test)]
#[path = "jwks_tests.rs"]
mod tests;
