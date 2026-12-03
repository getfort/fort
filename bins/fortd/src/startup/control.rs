//! Start-up step 14 (design/06 §3.2): the control group's task that runs the probe cleanup, the
//! tool adoption, the reconciler and the probe runner (M16b), and the wait READY makes for it.

use std::sync::Arc;
use std::time::Duration;

use fort_core::ledger::DurableSink;
use fort_core::runtime::Runtime;
use fort_reconciler::ProbeMutex;
use tokio::sync::oneshot;

use super::build::Built;
use crate::wiring::tool_adopt::{self, AdoptGate};
use crate::wiring::{self, Deps};

/// Step 14, on the control group: the probe cleanup, then the tool adoption, then the
/// reconciler, which sets the deferred trigger, then the probe runner, which needs it (M16b).
/// The receiver fires once the reconciler runs and the adoption has finished (with no Docker
/// there is nothing to adopt).
pub(super) fn control(
    built: &mut Built,
    deps: &Deps,
    adopt_gate: Arc<AdoptGate>,
    sink: Arc<dyn DurableSink>,
) -> oneshot::Receiver<()> {
    let control = &built.groups.control;
    let runs = std::mem::take(&mut built.bundle.probe_runs);
    let (d, host, rows) = (deps.clone(), built.tools.host.clone(), built.store.clone());
    let (deferred, cancel) = (built.deferred.clone(), control.token.clone());
    let tracker = control.tracker.clone();
    let beat = built.reconciler_beat.clone();
    let adopts = built.tools.docker.is_some();
    let (services, book) = (built.api.handle.clone(), built.approvals.book.clone());
    // One mutex for the whole process: the cleanup and every `RunProbe` take it (R101).
    let lock = ProbeMutex::default();
    let (done, settled) = oneshot::channel();
    control.tracker.spawn(async move {
        // The cleanup runs before the workers exist: its steps are the reconciler's progress.
        let cleanup = wiring::probe::cleanup(&d, runs, lock.clone(), &tracker);
        Box::pin(beat.startup_scope(cleanup)).await;
        let adopt = tool_adopt::adopt(
            host.clone(),
            rows,
            adopt_gate,
            deferred.clone(),
            cancel,
            &tracker,
        );
        crate::wiring::reconciler::spawn(d.reconciler.clone(), &deferred, beat);
        // The runner goes in before the adoption wait, so on the normal path it answers the
        // first `RunProbe` after READY. Until adoption has finished (READY past the `settle` cap,
        // or a slow Docker), a run's deploy is refused by `AdoptGate` (`DockerUnavailable`): the
        // run comes out INCONCLUSIVE, never PASS, and creates no rows. That fails closed, so the
        // order stays (M16b, review of the #378 merge on #209).
        let install = wiring::probe::Install {
            deps: &d,
            reconciler: &deferred,
            services: &services,
            book: &book,
            sink,
            tools: host,
            tasks: &tracker,
            lock,
            durable: super::serve::DURABLE,
        };
        if let Err(e) = wiring::probe::install(install) {
            tracing::warn!(error = ?e, "the probe runner is not installed: RunProbe stays unavailable");
        }
        if adopts {
            let _ = adopt.await;
        }
        let _ = done.send(());
    });
    settled
}

/// How long one look at the runtime may take while READY waits, and the pause between looks.
const LOOK: (Duration, Duration) = (Duration::from_secs(2), Duration::from_secs(1));

/// Waits for step 14's task, at most `limit`, and not while the runtime is unreachable: the
/// OpenShell gateway starts only after fortd's READY (design/11 §3.7.2), and the start-up cleanup
/// waits for it, so waiting then would hold both for the whole `limit`. Past it, or with the
/// runtime down, READY goes out all the same (R97, start-up never fails) and the reconciler keeps
/// starting behind it.
#[allow(
    clippy::cognitive_complexity,
    reason = "tokio::select! expands to a large match; the function is three arms and one log line each"
)]
pub(super) async fn settle(
    settled: oneshot::Receiver<()>,
    limit: Duration,
    runtime: Arc<dyn Runtime>,
) {
    let limit_hit = tokio::select! {
        _ = settled => return,
        () = runtime_down(runtime) => false,
        () = tokio::time::sleep(limit) => true,
    };
    if limit_hit {
        tracing::warn!(
            limit_secs = limit.as_secs(),
            "the reconciler is not serving yet; fortd reports ready all the same"
        );
    } else {
        // The normal boot: the gateway starts only after READY.
        tracing::info!(
            "the runtime is not up yet; fortd reports ready, the reconciler starts behind it"
        );
    }
}

/// Returns once one look at `Runtime::info()` fails or times out.
async fn runtime_down(runtime: Arc<dyn Runtime>) {
    while matches!(
        tokio::time::timeout(LOOK.0, runtime.info()).await,
        Ok(Ok(_))
    ) {
        tokio::time::sleep(LOOK.1).await;
    }
}

#[cfg(test)]
#[path = "control_tests.rs"]
mod tests;
