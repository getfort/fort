//! What the runtime and tool host show (design/06 §3.4). `Default` is "nothing seen".

use fort_core::policy_ir::ProviderName;
use fort_core::runtime::{PolicyObservation, SandboxObservation};
use fort_core::toolhost::ToolServerState;
use fort_core::{SandboxId, TimestampMs};
use fort_store::types::{RuntimeOp, SandboxRecord};

/// Whether the runtime is governed (`Runtime::info`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Governance {
    /// Every extension present, no global policy.
    Governed,
    /// `governed = false` or a global policy is active: row 29 stops.
    Ungoverned,
    /// `info` failed: no permissive row, and row 29 is not guessed.
    #[default]
    Unknown,
}

/// Whether every readiness read succeeded.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Readiness {
    /// All read.
    Known,
    /// One failed (or the spec did not decode): only restrictive rows run.
    #[default]
    Unknown,
}

/// The gateway connection (row 17a); filled by M08e's watchers.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct GatewayView {
    /// When the connection was re-established after a loss.
    pub reconnected_at: Option<TimestampMs>,
}

/// The exit from the `gateway_extension_auth` degraded state (design/06 §3.16).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AuthExit {
    /// A confirmed recovery (`true`) or the quiet exit after the hold (`false`).
    pub confirmed: bool,
    /// When it happened.
    pub at: TimestampMs,
}

/// The `gateway_extension_auth` view (row 17b, M0 finding 12); filled by M08e.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ExtensionAuthView {
    /// Degraded now.
    pub degraded: bool,
    /// The exit, once there was one.
    pub exit: Option<AuthExit>,
    /// Since when this sandbox has been held in `ConfigurationPending`.
    pub held_since: Option<TimestampMs>,
    /// Row 17b already restarted this sandbox for this outage.
    pub restarted_this_outage: bool,
}

/// One agent as observed.
#[derive(Clone, Debug, Default)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "independent observed facts, each read and planned on separately"
)]
pub struct ObservedAgent {
    /// Its live sandbox row.
    pub sandbox: Option<SandboxRecord>,
    /// The runtime's view of that sandbox (`None`: not found, or not read).
    pub runtime: Option<SandboxObservation>,
    /// That observed sandbox was created under another OpenShell version than the pinned one:
    /// its `fort.io/openshell` label is missing or differs (M26a). Never set without an
    /// observation; such a sandbox is stopped and recreated, never started (design/11 §3.15.2).
    pub runtime_stale: bool,
    /// The id of another sandbox now under the mapped one's name (a different id, or not
    /// labelled for this agent): the mapped one is lost, and no runtime write may name it
    /// (RTM-003).
    pub name_reused: Option<SandboxId>,
    /// Its policy revisions.
    pub policy: Option<PolicyObservation>,
    /// An `issued` op for this agent.
    pub open_op: Option<RuntimeOp>,
    /// Whether the op journal was read, so `open_op` is confirmed (row 24 with no sandbox
    /// needs it).
    pub journal: Readiness,
    /// Every tool server it calls is `Healthy` on the tool host.
    pub tools_ready: bool,
    /// Every provider it attaches exists in its workspace.
    pub providers_present: bool,
    /// Its project's workspace exists.
    pub project_ready: bool,
    /// See [`Governance`].
    pub governance: Governance,
    /// See [`Readiness`].
    pub readiness: Readiness,
    /// Row 17a.
    pub gateway: GatewayView,
    /// Row 17b.
    pub extension_auth: ExtensionAuthView,
}

/// One project as observed.
#[derive(Clone, Debug, Default)]
pub struct ObservedProject {
    /// Its workspace exists with our labels.
    pub workspace_ready: bool,
    /// Live sandboxes in its workspace.
    pub sandboxes_left: u32,
    /// Its tool servers not yet confirmed removed.
    pub tool_servers_left: u32,
    /// Its providers still registered.
    pub providers_left: Vec<ProviderName>,
    /// `ToolHost::adopt` has run since start-up (set by M08e), so an unknown status means gone.
    pub toolhost_adopted: bool,
}

/// One tool server as observed.
#[derive(Clone, Debug, Default)]
pub struct ObservedToolServer {
    /// The tool host's live state, if it knows the server.
    pub state: Option<ToolServerState>,
    /// The spec the running container was made from.
    pub spec_hash: Option<fort_core::toolhost::SpecHash>,
    /// Confirmed removed: `Stopped` with no container (what `ToolHost::remove` leaves), or
    /// unknown after `ToolHost::adopt` has run.
    pub removed: bool,
    /// Its project's workspace exists.
    pub project_ready: bool,
    /// Absent agents still referencing it that are not yet deleted.
    pub agents_removing: u32,
}
