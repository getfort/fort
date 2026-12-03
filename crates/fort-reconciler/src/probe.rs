//! The probe deployment and the start-up probe cleanup (design/06 §3.5.1; R79, R89, R97, R101).
//! Signatures frozen here (M01l); bodies M08e2c.

mod cleanup;
mod deploy;
mod remove;

use std::sync::Arc;

use fort_core::runtime::{AgentDeployment, ProjectRuntimeSpec};
use fort_core::{AgentId, SandboxId};
use fort_store::repos::ProbeRepo;
use fort_store::types::ProbeIds;
use fort_toolhost::ToolServerSpec;
use tokio_util::task::TaskTracker;

use crate::deps::ReconcilerDeps;
use crate::error::ReconcileError;
use crate::exec::enforcer::Enforcer;
use crate::exec::{Bound, Exec, Fence};

/// The process-wide probe mutex (R101): constructed once by fortd's wiring and shared by the
/// API's `RunProbe` (held for a whole run) and [`startup_probe_cleanup`] (held per attempt).
pub type ProbeMutex = Arc<tokio::sync::Mutex<()>>;

/// One probe run's deployment, as `ProbeRunner` hands it to `Handle::deploy_probe`.
#[derive(Clone, Debug)]
pub struct ProbeDeployment {
    /// The run's rows.
    pub ids: ProbeIds,
    /// The `fort-probe` project.
    pub project: ProjectRuntimeSpec,
    /// The probe tool server.
    pub tool_server: ToolServerSpec,
    /// The probe agents.
    pub agents: Vec<AgentDeployment>,
}

/// What `Handle::deploy_probe` reports once every sandbox is Ready.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProbeDeployed {
    /// Each probe agent and its sandbox.
    pub sandboxes: Vec<(AgentId, SandboxId)>,
}

/// One cleanup attempt over `runs`: for each entry `ProbeRepo::leftovers()` still lists, the
/// same executor steps as `Handle::remove_probe`, then `ProbeRepo::remove_rows`. Deletes only
/// sandboxes and the probe container whose `fort.io/probe` value is the `probe_id` of an entry
/// of `runs`, never by label alone (R101). Returns the number of runs cleaned; every run is
/// tried, and the first failure is returned once all have been.
pub async fn cleanup_probe_leftovers(
    deps: &ReconcilerDeps,
    probes: &dyn ProbeRepo,
    runs: &[ProbeIds],
) -> Result<u32, ReconcileError> {
    cleanup::attempt(deps, &Bound::default(), probes, runs).await
}

/// The start-up failure policy (R97); never fails start-up. With runs to clean, waits for
/// `Runtime::info()` with the start-up backoff (1 s to 30 s), then makes one
/// [`cleanup_probe_leftovers`] attempt over `runs` holding `lock`; on error logs `warn`, appends
/// `system` `probe_cleanup_failed` and spawns a background retry on `tasks` (30 s to 5 min, until
/// it succeeds or shutdown). Returns the number of runs the first attempt cleaned.
pub async fn startup_probe_cleanup(
    deps: &ReconcilerDeps,
    probes: Arc<dyn ProbeRepo>,
    runs: Vec<ProbeIds>,
    lock: ProbeMutex,
    tasks: &TaskTracker,
) -> u32 {
    cleanup::startup(deps, probes, runs, lock, tasks).await
}

/// The enforcer a probe flow registers its run with; none (an unattached or refused control) is
/// a refusal, never a run without supervision.
pub(crate) fn enforcer_of(deps: &ReconcilerDeps) -> Result<Arc<Enforcer>, ReconcileError> {
    deps.control
        .enforcer()
        .ok_or_else(|| failed("the restriction control has no enforcer"))
}

/// The executor's view for a probe flow: the process's stop state, no main-bundle fence (the
/// probe guard checks the stop and control instead, R79) and no leased pass.
pub(crate) fn probe_exec<'a>(
    deps: &'a ReconcilerDeps,
    bound: &'a Bound,
    enforcer: &'a Enforcer,
) -> Exec<'a> {
    Exec {
        deps,
        bound,
        stops: &enforcer.stops,
        fence: Fence::default(),
        stop_pass: None,
    }
}

/// A probe step that cannot go on, as a runtime protocol error (nothing is written).
pub(crate) fn failed(what: &str) -> ReconcileError {
    crate::exec::ops::missing(what)
}

/// `Handle::deploy_probe`.
pub(crate) async fn deploy(
    deps: &ReconcilerDeps,
    bound: &Bound,
    probe: ProbeDeployment,
    deadline: std::time::Instant,
) -> Result<ProbeDeployed, ReconcileError> {
    deploy::run(deps, bound, probe, deadline).await
}

/// `Handle::remove_probe`.
pub(crate) async fn remove(
    deps: &ReconcilerDeps,
    bound: &Bound,
    ids: &ProbeIds,
) -> Result<(), ReconcileError> {
    remove::run(deps, bound, ids).await
}
