//! Agents, sandboxes, runtime ops and probe rows (design/15 `agents`, `sandboxes`, `runtime_ops`).

use fort_core::gate::AgentIds;
use fort_core::policy_ir::ImageRef;
use fort_core::runtime::{ApplyId, IntentHashes, OpId, SandboxName, WorkspaceRef};
use fort_core::toolhost::ToolServerId;
use fort_core::{AgentId, AgentRef, BundleHash, Generation, ProjectId, SandboxId};

use super::{
    Desired, DesiredAgent, DesiredToolServer, OrgId, Page, RequestKey, TimestampMs, text_enum,
};

/// `AgentRepo::list`: agents of one org, optionally one project, by project and name.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AgentQuery {
    /// The org.
    pub org: OrgId,
    /// Only this project.
    pub project: Option<ProjectId>,
    /// Only this status (`fort agent list --state`).
    pub status: Option<AgentStatus>,
    /// Include soft-deleted rows (design/15 S9).
    pub include_deleted: bool,
    /// The page.
    pub page: Page,
}

text_enum!(
    /// `agents.status` (design/06 §3.5).
    AgentStatus {
        /// Desired, nothing created yet.
        Pending => "pending",
        /// A sandbox is being created.
        Creating => "creating",
        /// Running.
        Running => "running",
        /// Its policy is being updated in place.
        Updating => "updating",
        /// Being restarted.
        Restarting => "restarting",
        /// Crashed; backing off.
        Crashed => "crashed",
        /// Being stopped.
        Stopping => "stopping",
        /// Stopped.
        Stopped => "stopped",
        /// Being removed.
        Deleting => "deleting",
        /// Removed.
        Deleted => "deleted",
        /// Gave up after repeated failures.
        Failed => "failed",
        /// Exited on its own.
        Completed => "completed",
    }
);

text_enum!(
    /// `RestartAgent`'s mode (design/06 §2.4).
    RestartMode {
        /// New sandbox, generation + 1 (the default).
        Recreate => "recreate",
        /// Stop and start the same sandbox, same generation.
        InPlace => "in_place",
    }
);

/// A pending `RestartAgent` request (`agents.restart_request_json`), consumed once by the planner.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RestartRequest {
    /// How.
    pub mode: RestartMode,
    /// The client's request id.
    pub request_id: OpId,
}

impl RestartRequest {
    /// Whether this pending request stays when `asked` arrives. A recreate outranks an
    /// in-place restart (a reconfigure recreates the sandbox because the credential handles
    /// it holds are revoked), so the weaker request never replaces it.
    #[must_use]
    pub fn survives(&self, asked: &RestartRequest) -> bool {
        self.mode == RestartMode::Recreate && asked.mode == RestartMode::InPlace
    }
}

/// One `agents` row.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AgentRecord {
    /// Id, project and names.
    pub agent: AgentRef,
    /// The org.
    pub org_id: OrgId,
    /// The pinned image.
    pub image: ImageRef,
    /// `AgentSpec` + `RuntimeIntent`, JCS.
    pub spec_json: String,
    /// Its format version.
    pub spec_version: u32,
    /// The intent hashes at the last apply or re-hash; `intent_hash` is
    /// `sha256(static_hash ‖ network_hash)` of the two stored columns.
    pub hashes: IntentHashes,
    /// The bundle that last changed this agent's runtime (R9).
    pub bundle_hash: BundleHash,
    /// The apply that last added or changed the agent in any section (R73); `None` for probe rows.
    pub policy_apply_id: Option<ApplyId>,
    /// The last apply that added or changed the agent and carried a widening proof
    /// (`applies.authorised_by` set); an apply that widens nothing keeps it (APR-003 rule a',
    /// SPA-636). `None` when no widening apply changed it, and for probe rows.
    pub widening_apply_id: Option<ApplyId>,
    /// The sandbox incarnation; `None` before the first sandbox (R10).
    pub generation: Option<Generation>,
    /// What the active bundle wants.
    pub desired: Desired,
    /// Lifecycle.
    pub status: AgentStatus,
    /// Reason code of the last transition; empty when none.
    pub status_reason: String,
    /// Cache of an active covering stop; the `stops` table is authoritative.
    pub stopped: bool,
    /// A restart not yet planned.
    pub restart_request: Option<RestartRequest>,
    /// The runtime's restart count when the sandbox last ran stably (RTM-015 counts from it).
    pub last_restart_count: u32,
    /// The restart count first seen Ready since then; the streak ends once it stays Ready for
    /// 10 s from `stable_since` (design/15 §2.2.2). `None` when no wait is under way.
    pub stable_restart_count: Option<u32>,
    /// When `stable_restart_count` was first seen Ready.
    pub stable_since: Option<TimestampMs>,
    /// Failures in the current window.
    pub failure_count: u32,
    /// Start of the failure window.
    pub failure_window_start: Option<TimestampMs>,
    /// When the reconciler retries.
    pub next_attempt_at: Option<TimestampMs>,
    /// Created.
    pub created_at: TimestampMs,
    /// Last change.
    pub updated_at: TimestampMs,
    /// Set once removed (S9).
    pub deleted_at: Option<TimestampMs>,
}

/// `AgentRepo::transition`: compare-and-swap on `(status, generation)`; `Conflict` when the row
/// moved meanwhile, `NotFound` when it does not exist.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AgentTransition {
    /// The agent.
    pub id: AgentId,
    /// The status the caller read.
    pub expected_status: AgentStatus,
    /// The generation the caller read.
    pub expected_generation: Option<Generation>,
    /// The new status.
    pub status: AgentStatus,
    /// Its reason code; empty when none.
    pub status_reason: String,
    /// New failure count.
    pub failure_count: u32,
    /// New failure window start.
    pub failure_window_start: Option<TimestampMs>,
    /// New retry time.
    pub next_attempt_at: Option<TimestampMs>,
    /// The restart request left pending (`None` once consumed).
    pub restart_request: Option<RestartRequest>,
    /// New streak base: the restart count when the sandbox last ran stably.
    pub last_restart_count: u32,
    /// New restart count waiting to prove stable (design/15 §2.2.2).
    pub stable_restart_count: Option<u32>,
    /// When it was first seen Ready.
    pub stable_since: Option<TimestampMs>,
    /// The restart request id the caller read (owner decision 9 on #166): the store writes
    /// `restart_request` only while the agent still holds that request, so a newer one is kept.
    pub read_restart: Option<OpId>,
    /// The deployment the caller acted on: the store writes the transition only while the row
    /// still holds it, else `Conflict` (an apply keeps an `updating` agent's status and
    /// generation). `None`: no check.
    pub read_deployment: Option<DeploymentRead>,
    /// Now.
    pub now: TimestampMs,
}

/// An agent row's deployment identity, as [`AgentTransition::read_deployment`] checks it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DeploymentRead {
    /// The row's bundle.
    pub bundle_hash: BundleHash,
    /// The row's intent hashes.
    pub hashes: IntentHashes,
    /// The row's apply.
    pub policy_apply_id: Option<ApplyId>,
}

impl DeploymentRead {
    /// The deployment `r` holds.
    pub fn of(r: &AgentRecord) -> Self {
        Self {
            bundle_hash: r.bundle_hash,
            hashes: r.hashes,
            policy_apply_id: r.policy_apply_id,
        }
    }
}

/// `AgentRepo::request_restart`: sets the agent's pending restart request and, with `key`,
/// records the request (`api_requests`) in the same transaction. Nothing else changes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RestartWrite {
    /// The agent.
    pub agent: AgentId,
    /// The request left pending for the planner.
    pub request: RestartRequest,
    /// The request record, when the call carried a `request_id`.
    pub key: Option<RequestKey>,
    /// The record's result (metadata only).
    pub result_json: String,
    /// Now: the record's `created_at`.
    pub at: TimestampMs,
    /// Records committed before this have expired and are replaced.
    pub since: TimestampMs,
}

/// `AgentRepo::begin_generation`: CAS on `(status, generation)`, then `generation + 1`,
/// `status = creating`, the restart counts of the new sandbox from zero (`last_restart_count`
/// 0, no stable-run wait) and a `create_sandbox` runtime op in state `issued`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BeginGeneration {
    /// The agent.
    pub id: AgentId,
    /// The status the caller read.
    pub expected_status: AgentStatus,
    /// The generation the caller read.
    pub expected_generation: Option<Generation>,
    /// The op id (= OpenShell `request_id`).
    pub op: OpId,
    /// The sandbox name the op creates.
    pub target: SandboxName,
    /// `sha256` of the request without secrets.
    pub payload_digest: [u8; 32],
    /// Now.
    pub now: TimestampMs,
}

/// One `sandboxes` row.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SandboxRecord {
    /// OpenShell's id.
    pub sandbox_id: SandboxId,
    /// The org.
    pub org_id: OrgId,
    /// The agent.
    pub agent_id: AgentId,
    /// Its generation.
    pub generation: Generation,
    /// The sandbox name.
    pub name: SandboxName,
    /// Its workspace.
    pub workspace: WorkspaceRef,
    /// OpenShell's policy version; 0 before the first load.
    pub policy_version: u64,
    /// OpenShell's policy hash, in OpenShell's format; empty before the first load.
    pub policy_hash: String,
    /// The bundle in the middleware entry config.
    pub bundle_hash: BundleHash,
    /// The intent hashes it was created or last updated with.
    pub hashes: IntentHashes,
    /// The last op that touched it.
    pub last_op_id: OpId,
    /// Found by adoption (RTM-003), not created by this install.
    pub adopted: bool,
    /// Created.
    pub created_at: TimestampMs,
    /// Ended; a live sandbox has none (at most one per agent, RTM-008).
    pub ended_at: Option<TimestampMs>,
}

/// `SandboxMapRepo::link`, one transaction: insert the sandbox (`sandboxes_one_live`,
/// `sandboxes_agent_generation`, `sandboxes_name` → `Constraint`), `op → succeeded`, and
/// `agents.status`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LinkSandbox {
    /// OpenShell's id.
    pub sandbox_id: SandboxId,
    /// The agent.
    pub agent_id: AgentId,
    /// Its generation.
    pub generation: Generation,
    /// The sandbox name.
    pub name: SandboxName,
    /// Its workspace.
    pub workspace: WorkspaceRef,
    /// The bundle in its entry config.
    pub bundle_hash: BundleHash,
    /// The intent hashes it was created with.
    pub hashes: IntentHashes,
    /// The op that created or adopted it.
    pub op: OpId,
    /// Found by adoption.
    pub adopted: bool,
    /// The agent's new status.
    pub agent_status: AgentStatus,
    /// Now.
    pub now: TimestampMs,
}

/// `SandboxMapRepo::record_policy`: what a successful policy load left on a live sandbox.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecordPolicy {
    /// The sandbox.
    pub sandbox_id: SandboxId,
    /// OpenShell's new policy version.
    pub policy_version: u64,
    /// OpenShell's new policy hash.
    pub policy_hash: String,
    /// The bundle now in its entry config.
    pub bundle_hash: BundleHash,
    /// The intent hashes now applied.
    pub hashes: IntentHashes,
    /// The op that loaded it.
    pub op: OpId,
    /// Now.
    pub now: TimestampMs,
}

text_enum!(
    /// `runtime_ops.kind`.
    OpKind {
        /// Create a workspace.
        EnsureProject => "ensure_project",
        /// Delete a workspace.
        DeleteProject => "delete_project",
        /// Create a sandbox.
        CreateSandbox => "create_sandbox",
        /// Load a new sandbox policy.
        UpdatePolicy => "update_policy",
        /// Stop a sandbox.
        StopSandbox => "stop_sandbox",
        /// Start a sandbox.
        StartSandbox => "start_sandbox",
        /// Delete a sandbox.
        DeleteSandbox => "delete_sandbox",
        /// Register a provider.
        RegisterProvider => "register_provider",
        /// Rotate a provider's credential.
        RotateProvider => "rotate_provider",
        /// Delete a provider.
        DeleteProvider => "delete_provider",
    }
);

text_enum!(
    /// `runtime_ops.state`.
    OpState {
        /// Sent or about to be sent; replayed with the same id after a crash (RTM-006).
        Issued => "issued",
        /// Done.
        Succeeded => "succeeded",
        /// Failed with a reason code.
        Failed => "failed",
        /// Given up.
        Abandoned => "abandoned",
    }
);

/// One `runtime_ops` row: the op journal (RTM-002, RTM-006).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RuntimeOp {
    /// A version-4 UUID = OpenShell `request_id`.
    pub id: OpId,
    /// The org.
    pub org_id: OrgId,
    /// What it does.
    pub kind: OpKind,
    /// The agent, for sandbox ops.
    pub agent_id: Option<AgentId>,
    /// The project, for workspace and provider ops.
    pub project_id: Option<ProjectId>,
    /// The agent generation, for sandbox ops.
    pub generation: Option<Generation>,
    /// Workspace, sandbox or provider name.
    pub target: String,
    /// `sha256` of the request without secrets.
    pub payload_digest: [u8; 32],
    /// Its state.
    pub state: OpState,
    /// Attempts so far.
    pub attempts: u32,
    /// Reason code of the last failure; empty when none.
    pub last_error: String,
    /// Issued.
    pub created_at: TimestampMs,
    /// Last change.
    pub updated_at: TimestampMs,
}

/// `RuntimeOpRepo::issue`: a new op in state `issued`; an existing id is `Constraint`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NewRuntimeOp {
    /// A version-4 UUID.
    pub id: OpId,
    /// What it does.
    pub kind: OpKind,
    /// The agent, for sandbox ops.
    pub agent_id: Option<AgentId>,
    /// The project.
    pub project_id: Option<ProjectId>,
    /// The agent generation, for sandbox ops.
    pub generation: Option<Generation>,
    /// Workspace, sandbox or provider name.
    pub target: String,
    /// `sha256` of the request without secrets.
    pub payload_digest: [u8; 32],
    /// Now.
    pub now: TimestampMs,
}

/// How an op ended (`RuntimeOpRepo::finish`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OpOutcome {
    /// Done.
    Succeeded,
    /// Failed; a reason code, never runtime text.
    Failed(String),
    /// Given up.
    Abandoned,
}

/// `ProbeRepo::create_rows` (R79): the rows of one probe run in project `fort-probe`. The run's
/// id is kept as label `fort.io/probe = <probe_id>` (`source = probe`) on each row, which is how
/// `ProbeRepo::leftovers` groups rows by run (the tables have no apply column).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProbeRows {
    /// The run's id; also the `apply_id` the gate and the adapter use for its agents.
    pub probe_id: ApplyId,
    /// The probe bundle (stored first with `ProbeRepo::put_bundle`).
    pub bundle_hash: BundleHash,
    /// The probe's tool server (`project` must be `fort-probe`, else `Constraint`).
    pub tool_server: DesiredToolServer,
    /// The probe's agents (project `fort-probe`, `desired = present`).
    pub agents: Vec<DesiredAgent>,
}

/// The ids of one probe run's rows (`GateRegistry::load_probe_bundle`, R80).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProbeIds {
    /// The run.
    pub probe_id: ApplyId,
    /// The `fort-probe` project row.
    pub project: ProjectId,
    /// The tool server row.
    pub tool_server: ToolServerId,
    /// Every agent of the run.
    pub agents: AgentIds,
}
