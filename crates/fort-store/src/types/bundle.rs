//! Projects, bundles and applies (design/15 `projects`, `bundles`, `applies`, `active_bundle`).

use fort_core::ledger::payload::{AgentChange, AgentSection};
use fort_core::policy_ir::{
    AgentKey, CompilerVersion, ImageRef, IrHash, LabelKey, ProjectName, ServerName,
};
use fort_core::runtime::{ApplyId, IntentHashes, OpId, ProjectState, WorkspaceRef};
use fort_core::toolhost::SpecHash;
use fort_core::{BundleHash, EngineId, PrincipalId, ProjectId, ledger::SystemRecord};

use super::{ActorRef, Desired, OrgId, Page, TimestampMs, text_enum};

/// `ProjectRepo::list`: live projects of one org, by name.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProjectQuery {
    /// The org.
    pub org: OrgId,
    /// Include soft-deleted rows (design/15 S9).
    pub include_deleted: bool,
    /// The page.
    pub page: Page,
}

/// `ProjectRepo::create`: an empty project (M24a).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NewProject {
    /// The org.
    pub org: OrgId,
    /// Its id, chosen by the caller so that the `project_created` entry names it.
    pub id: ProjectId,
    /// The name; the workspace is the same text.
    pub name: ProjectName,
    /// Now.
    pub now: TimestampMs,
}

/// One `projects` row.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Project {
    /// Its id.
    pub id: ProjectId,
    /// `default` in v0.
    pub org_id: OrgId,
    /// Unique among live projects of the org.
    pub name: ProjectName,
    /// Its OpenShell workspace (the project's name).
    pub workspace: WorkspaceRef,
    /// What the active bundle wants.
    pub desired: Desired,
    /// Lifecycle.
    pub state: ProjectState,
    /// Reason code of the last state change; empty when none.
    pub state_reason: String,
    /// Created.
    pub created_at: TimestampMs,
    /// Last change.
    pub updated_at: TimestampMs,
    /// Set once removed; the row stays so its ledger stream resolves (S9).
    pub deleted_at: Option<TimestampMs>,
}

/// One `bundles` row: content-addressed, so storing the same bytes twice is a no-op (POL-001).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoredBundle {
    /// `sha256` of the canonical source tar.
    pub hash: BundleHash,
    /// The semantic identity of the compiled IR.
    pub ir_hash: IrHash,
    /// Bundle YAML schema.
    pub schema_version: u32,
    /// `PolicyIr` format.
    pub ir_version: u32,
    /// The compiler that built it.
    pub compiler_version: CompilerVersion,
    /// The policy engine, e.g. `cedar@4.14.0`.
    pub engine_id: EngineId,
    /// The canonical tar, at most 16 MiB.
    pub source_tar: Vec<u8>,
    /// The IR, JCS.
    pub ir_json: String,
    /// The generated Cedar schema.
    pub cedar_schema: String,
    /// The generated Cedar policies.
    pub cedar_policies: String,
    /// First upload; a later identical upload keeps it.
    pub created_at: TimestampMs,
    /// The first uploader.
    pub created_by: ActorRef,
}

/// The org's active bundle.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ActiveBundle {
    /// The org.
    pub org_id: OrgId,
    /// The bundle.
    pub bundle_hash: BundleHash,
    /// The apply that activated it.
    pub apply_id: ApplyId,
    /// When.
    pub activated_at: TimestampMs,
}

/// A bundle without its bytes (`BundleRepo::list`, newest first).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BundleSummary {
    /// The bundle.
    pub hash: BundleHash,
    /// The policy engine.
    pub engine_id: EngineId,
    /// The compiler.
    pub compiler_version: CompilerVersion,
    /// First upload.
    pub created_at: TimestampMs,
    /// First uploader.
    pub created_by: ActorRef,
}

text_enum!(
    /// `applies.state`.
    ApplyState {
        /// Bundle and diff stored; not yet active.
        Staged => "staged",
        /// Active (`commit_apply`).
        Committed => "committed",
        /// Abandoned (`abort_apply`, or start-up recovery without a stored bundle).
        Aborted => "aborted",
    }
);

/// One `applies` row.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ApplyRecord {
    /// Its id.
    pub id: ApplyId,
    /// The org.
    pub org_id: OrgId,
    /// The bundle being applied.
    pub bundle_hash: BundleHash,
    /// The active bundle when it was staged; `None` for the first apply.
    pub previous_hash: Option<BundleHash>,
    /// Who applied it (APR-003 rule a reads it through `agents.policy_apply_id`).
    pub applied_by: ActorRef,
    /// The human whose step-up or pre-approval authorised it (its `bundle_applied` entry's
    /// `authorised_by`), written when it commits. APR-003 bars them exactly like `applied_by`.
    /// An apply committed before migration 0012 has it from the backfill, which reads its
    /// envelope. `None` means only that no pre-approver was recorded, or that it is staged.
    pub authorised_by: Option<PrincipalId>,
    /// The client's version-4 UUID idempotency key (API-007), in `OpId`'s format.
    pub request_id: Option<OpId>,
    /// Its state.
    pub state: ApplyState,
    /// The design/01 diff, JSON.
    pub diff_json: String,
    /// Its format version.
    pub diff_version: u32,
    /// Staged.
    pub created_at: TimestampMs,
    /// Committed or aborted.
    pub finished_at: Option<TimestampMs>,
    /// Reason code of an abort; empty otherwise.
    pub abort_reason: String,
}

/// The apply step-up proof a staged apply spends (O1, AUTH-019): `BundleRepo::stage_apply`
/// consumes it in the same transaction that stages the apply, so two applies cannot spend one
/// proof and a stage that fails leaves it unspent.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StepUpUse {
    /// The challenge whose row is spent.
    pub challenge_id: fort_core::ChallengeId,
    /// The bound values the row must have (what `ApplyStepUpRepo::consume` checks).
    pub key: super::ApplyKey,
}

/// `BundleRepo::stage_apply`: store the bundle (idempotent by hash) and a `staged` apply,
/// conditional on the active bundle still being `expected_active` (else `Conflict`), and, when
/// `step_up_use` is set, on spending that proof in the same transaction (else
/// `Constraint("step_up_use")`, and nothing is staged).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StageApply {
    /// The new apply's id.
    pub apply_id: ApplyId,
    /// The org.
    pub org_id: OrgId,
    /// The bundle; ignored when a bundle with its hash is already stored.
    pub bundle: StoredBundle,
    /// The active bundle the diff was computed against; `None` when there is none.
    pub expected_active: Option<BundleHash>,
    /// Who applies it.
    pub applied_by: ActorRef,
    /// The client's idempotency key; unique per org (`applies_request`).
    pub request_id: Option<OpId>,
    /// The diff, JSON.
    pub diff_json: String,
    /// Its format version.
    pub diff_version: u32,
    /// The proof this apply spends; `None` for an apply that needs none.
    pub step_up_use: Option<StepUpUse>,
    /// Now.
    pub now: TimestampMs,
}

/// One project the committed bundle declares (or no longer declares, `Absent`). A new project
/// starts `pending`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DesiredProject {
    /// The project; a new live name gets a new id.
    pub name: ProjectName,
    /// Present or removed.
    pub desired: Desired,
}

/// One agent the committed bundle declares, or one it removes (`change = Removed`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DesiredAgent {
    /// `<project>/<agent>`; a new live key gets a new id (R55).
    pub key: AgentKey,
    /// The pinned image.
    pub image: ImageRef,
    /// `AgentSpec` + `RuntimeIntent`, JCS.
    pub spec_json: String,
    /// Its format version.
    pub spec_version: u32,
    /// The intent hashes at apply (design/06 §3.4). When `static_hash` or `network_hash`
    /// differs from the stored row, `agents.bundle_hash` moves to this bundle (R9).
    pub hashes: IntentHashes,
    /// How the diff changed the agent; `None` when it did not. `Added` or `Changed` (in any
    /// section, `rules` included) sets `agents.policy_apply_id` to this apply (R73); `Removed`
    /// sets `desired = absent`. Every `Some` gets one `agent_desired {apply_id, change,
    /// sections}` outbox row on the agent's stream, written by the store (design/04 §2.3).
    pub change: Option<AgentChange>,
    /// The changed sections, sorted (empty for `None`).
    pub sections: Vec<AgentSection>,
}

/// One tool server the committed bundle declares (or no longer declares, `Absent`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DesiredToolServer {
    /// Its project.
    pub project: ProjectName,
    /// Its name within the project.
    pub name: ServerName,
    /// The pinned image.
    pub image: ImageRef,
    /// `ToolServerSpec` without secret values, JSON.
    pub spec_json: String,
    /// Its format version.
    pub spec_version: u32,
    /// Includes the referenced secret versions (design/10).
    pub spec_hash: SpecHash,
    /// Present or removed.
    pub desired: Desired,
}

/// The entity a bundle label names, by name (ids are assigned by `commit_apply`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LabelTarget {
    /// A project.
    Project(ProjectName),
    /// An agent.
    Agent(AgentKey),
    /// A tool server of a project.
    ToolServer(ProjectName, ServerName),
}

/// One label declared in the bundle (`source = bundle`, `updated_at` = the commit's `now`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BundleLabel {
    /// The labelled entity.
    pub target: LabelTarget,
    /// The key.
    pub key: LabelKey,
    /// The value, at most 256 characters.
    pub value: String,
}

/// `BundleRepo::commit_apply`, one transaction: `active_bundle := bundle_hash` (conditional on
/// the active bundle still being the apply's `previous_hash`, else `Conflict`); upsert the
/// listed projects, agents and tool servers; replace every `source = bundle` label with
/// `labels`; `applies → committed`; one `ledger_outbox` row with `record` (`bundle_applied`,
/// R53) and one `agent_desired` row per changed agent. Rows not listed are left as they are.
/// Any row in project `fort-probe` is `Constraint("fort_probe_only")`: `ProbeRepo` is its only
/// writer (R79).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CommitApply {
    /// A `staged` apply (else `Conflict`).
    pub apply_id: ApplyId,
    /// The org.
    pub org_id: OrgId,
    /// Projects in the bundle and those it removes.
    pub projects: Vec<DesiredProject>,
    /// Agents in the bundle and those it removes.
    pub agents: Vec<DesiredAgent>,
    /// Tool servers in the bundle and those it removes.
    pub tool_servers: Vec<DesiredToolServer>,
    /// The bundle's labels, all of them.
    pub labels: Vec<BundleLabel>,
    /// The `bundle_applied` entry.
    pub record: SystemRecord,
    /// Now.
    pub now: TimestampMs,
}

impl CommitApply {
    /// Who authorised the apply, as its `bundle_applied` record says: the principal of its
    /// `authorised_by`, if any.
    pub fn authorised_by(&self) -> Option<PrincipalId> {
        match self.record.body() {
            fort_core::ledger::payload::EntryBody::BundleApplied(b) => {
                b.authorised_by().map(|a| a.principal)
            }
            _ => None,
        }
    }
}
