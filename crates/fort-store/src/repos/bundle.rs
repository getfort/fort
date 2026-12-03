//! Projects, bundles, applies and probe rows (design/01, design/06, R79).

use async_trait::async_trait;
use fort_core::gate::AgentIds;
use fort_core::ledger::LedgerDraft;
use fort_core::runtime::{ApplyId, OpId, ProjectState};
use fort_core::{AgentId, BundleHash, ProjectId};

use crate::error::StoreError;
use crate::types::{
    ActiveBundle, ApplyRecord, BundleSummary, CommitApply, NewProject, OrgId, Page, PageOf,
    ProbeIds, ProbeRows, Project, ProjectQuery, RequestKey, StageApply, StoredBundle, TimestampMs,
};

/// `projects` (design/06).
#[async_trait]
pub trait ProjectRepo: Send + Sync {
    /// Projects of one org, by name.
    async fn list(&self, q: ProjectQuery) -> Result<PageOf<Project>, StoreError>;
    /// A live project by ULID text or name.
    async fn resolve(&self, org: &OrgId, id_or_name: &str) -> Result<Option<Project>, StoreError>;
    /// ✉ Inserts an empty project (`present`, `pending`, workspace = name) and writes `rec`
    /// (`project_created` for exactly this project, on `system`; else
    /// `Constraint("project_record")` and nothing is written) in the same transaction. A live
    /// project of the name is `Constraint("projects")`; one whose removal is unfinished (its
    /// live row is `absent`, S9/R55) is `Conflict`. With `req`, the same transaction records
    /// the request in `api_requests` with `{"project_id": …}` as its result, so a retry after
    /// a restart is answered instead of created again; an unexpired record of that id already
    /// there is `Constraint("api_requests")`. Nothing is written on any refusal.
    async fn create(
        &self,
        p: NewProject,
        rec: LedgerDraft,
        req: Option<&RequestKey>,
    ) -> Result<Project, StoreError>;
    /// Records a lifecycle change (`NotFound` for an unknown project).
    async fn set_state(
        &self,
        id: ProjectId,
        s: ProjectState,
        reason: &str,
        now: TimestampMs,
    ) -> Result<(), StoreError>;
}

/// `bundles`, `applies`, `active_bundle` (design/01, design/06 §3.13).
#[async_trait]
pub trait BundleRepo: Send + Sync {
    /// A stored bundle.
    async fn get(&self, h: &BundleHash) -> Result<Option<StoredBundle>, StoreError>;
    /// The org's active bundle.
    async fn active(&self, org: &OrgId) -> Result<Option<ActiveBundle>, StoreError>;
    /// Stored bundles, newest first.
    async fn list(&self, page: Page) -> Result<PageOf<BundleSummary>, StoreError>;
    /// One apply (APR-003 rule a reads `applied_by` of `agents.policy_apply_id`).
    async fn get_apply(&self, id: ApplyId) -> Result<Option<ApplyRecord>, StoreError>;
    /// The other widening applies that may have changed `agent` before the upgrade to schema 13
    /// (`agent_legacy_wideners`, SPA-636): APR-003 rule a' bars each one's applier and
    /// pre-approver beside `agents.widening_apply_id`'s. Empty for an agent widened since, and
    /// for every agent made after the upgrade.
    async fn legacy_wideners(&self, agent: AgentId) -> Result<Vec<ApplyId>, StoreError>;
    /// The apply staged with this idempotency key (API-007).
    async fn find_apply_by_request(
        &self,
        org: &OrgId,
        r: &OpId,
    ) -> Result<Option<ApplyRecord>, StoreError>;
    /// Stores the bundle (`ON CONFLICT DO NOTHING`, POL-001) and a `staged` apply, conditional
    /// on the active bundle being `expected_active` (else `Conflict`).
    async fn stage_apply(&self, s: StageApply) -> Result<ApplyRecord, StoreError>;
    /// ✉ Activates a staged apply (see [`CommitApply`]) and returns the bundle's `AgentIds`:
    /// every agent of the bundle, existing or new ids (R80).
    async fn commit_apply(&self, c: CommitApply) -> Result<(ApplyRecord, AgentIds), StoreError>;
    /// A staged apply → `aborted` (else `Conflict`).
    async fn abort_apply(
        &self,
        id: ApplyId,
        reason: &str,
        now: TimestampMs,
    ) -> Result<(), StoreError>;
    /// Every staged apply, oldest first (start-up recovery, R53).
    async fn staged_applies(&self) -> Result<Vec<ApplyRecord>, StoreError>;
}

/// Rows of the reserved project `fort-probe` (design/16 §3.2, design/06 §3.5.1, R79): the only
/// writer of such rows. Implemented in M08f.
#[async_trait]
pub trait ProbeRepo: Send + Sync {
    /// Stores the probe bundle (`ON CONFLICT DO NOTHING`); no `applies` row, `active_bundle`
    /// untouched.
    async fn put_bundle(&self, b: &StoredBundle) -> Result<(), StoreError>;
    /// ✉ Upserts project `fort-probe` and inserts the run's tool-server and agent rows
    /// (`policy_apply_id` NULL), each labelled `fort.io/probe = <probe_id>`; one
    /// `agent_desired {apply_id: probe_id}` outbox row per agent. A project other than
    /// `fort-probe` in `r` is `Constraint("fort_probe_only")`.
    async fn create_rows(&self, r: &ProbeRows, now: TimestampMs) -> Result<ProbeIds, StoreError>;
    /// ✉ Soft-deletes every row of the run; its approvals and grants are refused and revoked
    /// as by `refuse_for_agent(agent_removed)`.
    async fn remove_rows(&self, probe: &ProbeIds, now: TimestampMs) -> Result<(), StoreError>;
    /// Live `fort-probe` rows grouped by their `fort.io/probe` label (crash leftovers and a run
    /// in progress; R101, R102), each as `create_rows` returned it.
    async fn leftovers(&self) -> Result<Vec<ProbeIds>, StoreError>;
}
