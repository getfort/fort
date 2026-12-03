//! The planner (design/06 §3.5–§3.8): pure functions from desired and observed state to a
//! status transition and the actions that carry it out. The executor (M08e) performs the
//! actions; the planner never does I/O.

mod agent;
pub(crate) mod failure;
mod lifecycle;
mod live;
mod project;
mod runtime_upgrade;
mod supervisor;

use std::collections::BTreeMap;
use std::time::Duration;

use fort_core::policy_ir::ProviderName;
use fort_core::runtime::IntentHashes;
use fort_core::toolhost::ToolServerId;
use fort_core::{BundleHash, Generation, ProjectId, TimestampMs};
use fort_store::types::AgentStatus;

pub use agent::{converged, plan};
pub use project::{plan_project, plan_tool_server};

use crate::backoff::Backoff;
use crate::config::ReconcilerConfig;

/// One step for the executor.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Action {
    /// Create the project's workspace.
    EnsureProject(ProjectId),
    /// Delete the project's workspace.
    DeleteProject(ProjectId),
    /// `begin_generation`, then create the sandbox of that generation.
    CreateAgent {
        /// The new generation.
        generation: Generation,
    },
    /// Load the new network policy into the live sandbox.
    UpdatePolicy {
        /// The sandbox's resource version, for the optimistic update.
        expected_resource_version: u64,
    },
    /// Stop the live sandbox.
    Stop,
    /// Start the stopped sandbox.
    Start,
    /// Delete the live sandbox.
    Delete,
    /// End the mapping of a lost sandbox whose name now holds another sandbox, with no runtime
    /// call: what a Delete of it settles, without naming it to the runtime (RTM-003).
    ForgetSandbox,
    /// Delete a provider of a removed project: the executor deletes the runtime provider, then
    /// its `providers` row, which `DeleteProject` waits for.
    DeleteProvider(ProviderName),
    /// Converge a tool server's container.
    EnsureToolServer(ToolServerId),
    /// Remove a tool server's container.
    RemoveToolServer(ToolServerId),
    /// A ledger entry on the agent's stream (design/06 §3.16).
    Ledger {
        /// The entry kind.
        kind: &'static str,
        /// Its fields.
        detail: BTreeMap<&'static str, String>,
    },
    /// Tell the approvals book that this generation is superseded.
    SupersedeGeneration(Generation),
    /// Record the loaded revision on the sandbox row (`SandboxMapRepo::record_policy`) with the
    /// intent it applies: row 6 for a sandbox linked with nothing recorded yet (the create's
    /// own intent and bundle, which a later apply has not reached), row 11 once the requested
    /// update is Loaded (the agent's current ones).
    RecordPolicy {
        /// The revision's version.
        version: u64,
        /// The gateway's hash of it.
        policy_hash: String,
        /// The bundle the revision applies.
        bundle_hash: BundleHash,
        /// The intent hashes it applies.
        hashes: IntentHashes,
    },
}

impl Action {
    /// A write to the runtime (what RTM-002 counts).
    pub fn is_runtime_write(&self) -> bool {
        matches!(
            self,
            Self::EnsureProject(_)
                | Self::DeleteProject(_)
                | Self::CreateAgent { .. }
                | Self::UpdatePolicy { .. }
                | Self::Stop
                | Self::Start
                | Self::Delete
                | Self::DeleteProvider(_)
        )
    }

    pub(crate) fn ledger(kind: &'static str) -> Self {
        Self::Ledger {
            kind,
            detail: BTreeMap::new(),
        }
    }

    pub(crate) fn ledger_with(kind: &'static str, detail: &[(&'static str, String)]) -> Self {
        Self::Ledger {
            kind,
            detail: detail.iter().cloned().collect(),
        }
    }
}

/// The agent row's next values, written with compare-and-swap (`AgentRepo::transition`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Next {
    /// The new status.
    pub status: AgentStatus,
    /// Its reason code.
    pub reason: &'static str,
    /// Failures in the window.
    pub failure_count: u32,
    /// Start of the failure window.
    pub failure_window_start: Option<TimestampMs>,
    /// When to retry; while `restarting`, the attempt's deadline.
    pub next_attempt_at: Option<TimestampMs>,
    /// The restart request was planned and is consumed.
    pub restart_consumed: bool,
    /// The streak's base: the runtime's restart count when the sandbox last ran stably.
    pub last_restart_count: u32,
    /// The restart count waiting to prove stable (design/15 §2.2.2).
    pub stable_restart_count: Option<u32>,
    /// When it was first seen Ready.
    pub stable_since: Option<TimestampMs>,
}

/// One agent's plan.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AgentPlan {
    /// The transition, if the row changes.
    pub next: Option<Next>,
    /// What to do, in order.
    pub actions: Vec<Action>,
}

impl AgentPlan {
    /// Any runtime write.
    pub fn writes(&self) -> bool {
        self.actions.iter().any(Action::is_runtime_write)
    }
}

/// A project's or tool server's plan.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Plan {
    /// What to do, in order.
    pub actions: Vec<Action>,
}

/// The planner's knobs, from `[reconciler]`.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct PlanConfig {
    /// Crash-loop limit (RTM-015).
    pub crash_loop_limit: u32,
    /// Recreates allowed in the window.
    pub recreate_limit: u32,
    /// The recreate window.
    pub recreate_window: Duration,
    /// Create → Ready + Loaded.
    pub ready_timeout: Duration,
    /// Row 17a's window after the gateway came back.
    pub gateway_restart_window: Duration,
    /// Row 17b's quiet exit after a held sandbox (60 min).
    pub quiet_exit_after: Duration,
    /// Sandbox-failure backoff.
    pub backoff: Backoff,
    /// The jitter point for this plan, `[0, 1)`.
    pub jitter_unit: f64,
}

impl PlanConfig {
    /// From `[reconciler]`.
    pub fn from_config(c: &ReconcilerConfig, jitter_unit: f64) -> Self {
        Self {
            crash_loop_limit: c.crash_loop_limit,
            recreate_limit: c.recreate_limit,
            recreate_window: c.recreate_window.get(),
            ready_timeout: c.ready_timeout.get(),
            gateway_restart_window: Duration::from_mins(10),
            quiet_exit_after: Duration::from_hours(1),
            backoff: Backoff::from_config(c),
            jitter_unit,
        }
    }
}
