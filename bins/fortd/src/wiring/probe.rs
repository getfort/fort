//! Wires the probe (design/16; the `RunProbe` service is M16b) and runs the start-up probe
//! cleanup (design/06 §3.5.1, R89, R97, R101). `cleanup` is final: the executor's code lives
//! in `fort_reconciler::probe` (ARC-004). `install` hands the runner what only a composed
//! fortd has, once the reconciler exists (step 14).

use std::sync::Arc;
use std::time::Duration;

use fort_api::ServicesHandle;
use fort_api::probe::ProbeParts;
use fort_core::ledger::DurableSink;
use fort_reconciler::ProbeMutex;
use fort_store::types::ProbeIds;
use fort_toolhost::ToolHost;
use fort_warden_approvals::ApprovalBook;
use tokio_util::task::TaskTracker;

use super::reconciler::Deferred;
use super::{Deps, WiringError};

fn failed(reason: &str) -> WiringError {
    WiringError::Failed {
        component: "probe",
        reason: reason.to_owned(),
    }
}

/// Cleans the probe runs of earlier processes (`runs`, snapshotted at design/06 §3.2 step 8)
/// before `Reconciler::spawn`; never fails start-up. Called by `startup.rs` (M08i).
pub(crate) async fn cleanup(
    deps: &Deps,
    runs: Vec<ProbeIds>,
    lock: ProbeMutex,
    tasks: &TaskTracker,
) {
    fort_reconciler::probe::startup_probe_cleanup(
        &deps.reconciler,
        deps.probes.clone(),
        runs,
        lock,
        tasks,
    )
    .await;
}

/// What `install` is built from: what step 14 holds once the reconciler is spawned.
pub(crate) struct Install<'a> {
    pub(crate) deps: &'a Deps,
    /// Holds the reconciler's handle once it is spawned.
    pub(crate) reconciler: &'a Deferred,
    /// The API's services, which take the runner.
    pub(crate) services: &'a ServicesHandle,
    /// The approval book, whose probe decider the runner takes once.
    pub(crate) book: &'a Arc<ApprovalBook>,
    /// The ledger, for the run's record and its forced checkpoint.
    pub(crate) sink: Arc<dyn DurableSink>,
    /// Reads container addresses.
    pub(crate) tools: Arc<dyn ToolHost>,
    /// The daemon's control group: a run is a task here.
    pub(crate) tasks: &'a TaskTracker,
    /// The one process-wide probe mutex, the same one the start-up cleanup holds (R101).
    pub(crate) lock: ProbeMutex,
    /// The ledger write timeout.
    pub(crate) durable: Duration,
}

/// Builds the probe runner and installs it into the API once. Any missing piece leaves
/// `RunProbe` answering `probe_unavailable` (fail closed); the daemon stays up.
pub(crate) fn install(i: Install<'_>) -> Result<(), WiringError> {
    let Install {
        deps,
        reconciler,
        services,
        book,
        sink,
        tools,
        tasks,
        lock,
        durable,
    } = i;
    let relay = deps
        .relay
        .as_ref()
        .ok_or_else(|| failed("the relay is not wired"))?;
    let handle = reconciler
        .get()
        .cloned()
        .ok_or_else(|| failed("the reconciler is not spawned"))?;
    let decider = book
        .take_probe_decider()
        .ok_or_else(|| failed("the probe decider was already taken"))?;
    let image = fort_config::manifest::Manifest::embedded()
        .map_err(|e| failed(&format!("the release manifest cannot be read: {e}")))?
        .probe_image;
    let parts = ProbeParts {
        probes: deps.probes.clone(),
        book: book.clone(),
        decider,
        sink,
        attest: relay.keys.clone(),
        relay_probe: relay.probe.clone(),
        tools,
        deployer: Arc::new(handle),
        tasks: tasks.clone(),
        lock,
        image,
        durable_timeout: durable,
    };
    if services.install_probe_runner(parts) {
        Ok(())
    } else {
        Err(failed("a probe runner is already installed"))
    }
}
