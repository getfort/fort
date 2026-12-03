//! Step 9: the cleanup that always runs (design/16 §3.2). The order and the exception matter:
//! the rows are removed only after the runtime resources are gone. `remove_rows` soft-deletes
//! the run and `leftovers()` lists only live rows, so deleting them while a sandbox or the tool
//! container survives would hide those from the start-up cleanup and let another run start.

use async_trait::async_trait;
use fort_core::ProjectId;
use fort_core::TimestampMs;
use fort_core::gate::GateRegistry;
use fort_core::policy_ir::PolicyIr;
use fort_reconciler::{ProbeDeployed, ProbeDeployment};
use fort_store::repos::ProbeRepo;
use fort_store::types::ProbeIds;
use fort_toolhost::relay::ProbeGrants;
use std::sync::Arc;
use std::time::Duration;
use tokio_util::task::TaskTracker;

/// The reconciler's two probe flows (`Handle::{deploy_probe, remove_probe}`), as a seam.
#[async_trait]
pub trait ProbeDeployer: Send + Sync {
    /// Creates the project workspace, the tool server and the two sandboxes; returns when every
    /// sandbox is Ready or `deadline` passes.
    async fn deploy(
        &self,
        probe: ProbeDeployment,
        deadline: std::time::Instant,
    ) -> Result<ProbeDeployed, ()>;
    /// Removes the run's sandboxes and tool container.
    async fn remove(&self, ids: &ProbeIds) -> Result<(), ()>;
}

#[async_trait]
impl ProbeDeployer for fort_reconciler::Handle {
    async fn deploy(
        &self,
        probe: ProbeDeployment,
        deadline: std::time::Instant,
    ) -> Result<ProbeDeployed, ()> {
        let run = probe.ids.probe_id;
        logged(
            self.deploy_probe(probe, deadline).await,
            "the probe deploy failed",
            &run,
        )
    }

    async fn remove(&self, ids: &ProbeIds) -> Result<(), ()> {
        logged(
            self.remove_probe(ids).await,
            "the probe removal failed",
            &ids.probe_id,
        )
    }
}

/// The run's answer as the runner sees it, with the reason kept in the log: the runner records
/// only `deploy_failed`, so without this line nothing says why (the reconciler's error names the
/// failed step and the runtime's or tool host's refusal, never a token or a tool argument).
pub(crate) fn logged<T, E: std::fmt::Display>(
    r: Result<T, E>,
    what: &'static str,
    run: &dyn std::fmt::Display,
) -> Result<T, ()> {
    r.map_err(|e| tracing::warn!(run = %run, error = %e, "{what}"))
}

/// The relay's probe slot (`ProbeGrants`), as a seam: `granted()` is private to toolhost, so a
/// test cannot read the real slot back, and the runner is tested against a recording slot.
pub trait RelaySlot: Send + Sync {
    /// Loads the probe bundle's IR for agents of `project`.
    fn load(&self, project: ProjectId, ir: Arc<PolicyIr>);
    /// Empties the slot.
    fn unload(&self);
}

impl RelaySlot for ProbeGrants {
    fn load(&self, project: ProjectId, ir: Arc<PolicyIr>) {
        Self::load(self, project, ir);
    }

    fn unload(&self) {
        Self::unload(self);
    }
}

/// What the cleanup did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Cleaned {
    /// Everything was removed (or deliberately kept).
    pub clean: bool,
    /// The rows were deliberately kept (`--keep-on-failure` after a FAIL).
    pub kept: bool,
}

/// Cleans up after a run. `keep`: leave everything in place for inspection (the next start-up
/// removes it). A failure makes the run unclean, never louder than that: it does not change a
/// FAIL (`outcome::result`).
///
/// The removal and then the rows' removal run as one task on `tasks`, so neither the RPC
/// deadline nor `budget` ever cancels the reconciler's removal half done (coordinator decision
/// on #209). `finish` waits for it at most `budget`; past that the run is unclean (INCONCLUSIVE),
/// the task carries on and removes the rows once the removal completes, and until then every
/// `RunProbe` answers `probe_cleanup_pending`. A removal that fails leaves the rows: the
/// start-up cleanup still sees the run.
#[allow(
    clippy::too_many_arguments,
    reason = "every collaborator of the always-run cleanup is a seam tests replace"
)]
pub(crate) async fn finish(
    deployer: Arc<dyn ProbeDeployer>,
    probes: Arc<dyn ProbeRepo>,
    gate: &dyn GateRegistry,
    relay: &dyn RelaySlot,
    tasks: &TaskTracker,
    ids: &ProbeIds,
    now: TimestampMs,
    keep: bool,
    budget: Duration,
) -> Cleaned {
    if keep {
        return Cleaned {
            clean: true,
            kept: true,
        };
    }
    let run = ids.clone();
    // The rows go only after the runtime resources are gone.
    let removal = tasks.spawn(async move {
        let done =
            deployer.remove(&run).await.is_ok() && probes.remove_rows(&run, now).await.is_ok();
        if !done {
            tracing::warn!(
                "doctor --probe: cleanup incomplete; the start-up cleanup will finish it"
            );
        }
        done
    });
    let clean = matches!(tokio::time::timeout(budget, removal).await, Ok(Ok(true)));
    // The slots never outlive the run, whatever the removal did.
    gate.unload_probe_bundle().await;
    relay.unload();
    if !clean {
        tracing::warn!(
            "doctor --probe: cleanup not finished within its budget; the run is unclean"
        );
    }
    Cleaned { clean, kept: false }
}

#[cfg(test)]
#[path = "cleanup_tests.rs"]
mod tests;
