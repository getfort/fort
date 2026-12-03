//! What the reconciler runs against: the argument of [`crate::Reconciler::spawn`].

use std::sync::Arc;

use fort_core::Clock;
use fort_core::approval::{GenerationListener, StopSwitch};
use fort_core::gate::GateRegistry;
use fort_core::ledger::DurableSink;
use fort_core::runtime::{Runtime, SandboxIndex};
use fort_store::repos::{
    AgentRepo, BundleRepo, ProbeRepo, ProjectRepo, ProviderRepo, RuntimeOpRepo, SandboxMapRepo,
    StopRepo, ToolServerRepo,
};
use fort_toolhost::ToolHost;
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;

use crate::config::ReconcilerConfig;

/// The reconciler's collaborators, built once by fortd's `wiring::reconciler` (M08i). `Clone`
/// so `startup_probe_cleanup` can hand a copy to its background retry (R97). M08d and M08e add
/// the fields their bodies need.
#[derive(Clone)]
pub struct ReconcilerDeps {
    /// `[reconciler]`.
    pub config: ReconcilerConfig,
    /// Mandatory restriction source, constructed before any runtime consumer.
    pub control: Arc<crate::control::RestrictionControl>,
    /// What the API and the gauges read, and the extension-auth state: built over `control` and
    /// held here, because the control holds it only weakly.
    pub status: Arc<crate::RuntimeStatus>,
    /// Probe leftovers are an initial inventory source even before probe flows exist.
    pub probes: Arc<dyn ProbeRepo>,
    /// The agent runtime (the OpenShell adapter).
    pub runtime: Arc<dyn Runtime>,
    /// Tool-server containers.
    pub toolhost: Arc<dyn ToolHost>,
    /// The gate's deployment registry (design/06 §3.11 "Gate registry calls").
    pub gate: Arc<dyn GateRegistry>,
    /// Told when a generation is superseded (approvals).
    pub generations: Arc<dyn GenerationListener>,
    /// Intent and result entries, awaited durable before each runtime write (RTM-011).
    pub ledger: Arc<dyn DurableSink>,
    /// The ledger's read side, to find again which drift an op corrects (query only).
    pub ledger_read: Arc<dyn fort_store::repos::LedgerRepo>,
    /// Projects.
    pub projects: Arc<dyn ProjectRepo>,
    /// Agents and their desired state.
    pub agents: Arc<dyn AgentRepo>,
    /// Sandbox ↔ agent map.
    pub sandboxes: Arc<dyn SandboxMapRepo>,
    /// The op journal (RTM-002, RTM-006).
    pub ops: Arc<dyn RuntimeOpRepo>,
    /// Tool-server rows.
    pub tool_servers: Arc<dyn ToolServerRepo>,
    /// The authoritative stop scope of each agent (owner decision 1 on PR #106).
    pub stops: Arc<dyn StopSwitch>,
    /// Provider rows, to delete a removed project's providers (owner decision 2 on PR #106).
    pub providers: Arc<dyn ProviderRepo>,
    /// The active bundle, read fresh by the pre-write fence (ENF-023; owner decision on #156,
    /// issuecomment-6614891469).
    pub bundles: Arc<dyn BundleRepo>,
    /// Sandbox → agent routing for the ledger, told about each new sandbox (design/04 §3.6;
    /// owner decision on #156, issuecomment-6615589914).
    pub sandbox_index: Arc<SandboxIndex>,
    /// Persisted stops, for the `stop_id` of `agent_stop_requested` (question 5, decided (a) on
    /// #156, issuecomment-6625440152).
    pub stop_records: Arc<dyn StopRepo>,
    /// Where a drift detection the ledger refused is kept until the drainer lands it (LED-017).
    pub outbox: Arc<dyn fort_store::repos::LedgerOutboxRepo>,
    /// The OpenShell version this build pins (`openshell.expected_gateway_version`): a sandbox
    /// whose `fort.io/openshell` label is missing or another predates it and never runs again
    /// (M26a, design/11 §3.15.2).
    pub expected_runtime_version: String,
    /// Time.
    pub clock: Arc<dyn Clock>,
    /// Every reconciler task is spawned here.
    pub tasks: TaskTracker,
    /// Cancelled at shutdown (design/06 §3.3 step 3).
    pub cancel: CancellationToken,
}
