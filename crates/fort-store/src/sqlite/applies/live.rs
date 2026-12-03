//! The live rows `commit_apply` writes over, found by name (`deleted_at IS NULL`), and the one
//! rule every kind follows for a declared row (S9, R55).

use fort_core::policy_ir::{AgentName, ProjectName, ServerName};
use fort_core::runtime::ApplyId;
use fort_core::{AgentId, OrgId, ProjectId};

use crate::error::StoreError;
use crate::sqlite::approvals::rows::{Tx, bytes32, db_error, parse, parse_opt};
use crate::types::Desired;

/// What an upsert does with a declared row, given the live row's `desired` (if any).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) enum Step {
    /// Removed and not there: nothing.
    Skip,
    /// New: insert a row with a new id.
    Insert,
    /// Update the live row.
    Update,
}

/// The one rule for every kind. A name re-added while its removal is unfinished (the live row
/// is still `absent`; the reconciler sets `deleted_at` once the runtime has deleted it) is
/// `Conflict`: the old row must stay live so the reconciler finishes it, and a re-add after
/// that gets a new id (S9, R55).
pub(super) const fn step(live: Option<Desired>, want: Desired) -> Result<Step, StoreError> {
    match (live, want) {
        (None, Desired::Absent) => Ok(Step::Skip),
        (None, Desired::Present) => Ok(Step::Insert),
        (Some(Desired::Absent), Desired::Present) => Err(StoreError::Conflict),
        (Some(_), _) => Ok(Step::Update),
    }
}

fn desired(s: &str) -> Result<Desired, StoreError> {
    Desired::parse(s).ok_or(StoreError::Corrupt)
}

/// The live project `name` of `org`: its id and what the active bundle wants.
pub(in crate::sqlite) async fn live_project(
    tx: &mut Tx,
    org: &OrgId,
    name: &ProjectName,
) -> Result<Option<(ProjectId, Desired)>, StoreError> {
    let (org, name) = (org.as_str(), name.as_str());
    let row = sqlx::query!(
        "SELECT id, desired FROM projects WHERE org_id = ?1 AND name = ?2 AND deleted_at IS NULL",
        org,
        name,
    )
    .fetch_optional(&mut **tx)
    .await
    .map_err(db_error)?;
    row.map(|r| Ok((parse(&r.id)?, desired(&r.desired)?)))
        .transpose()
}

/// The live agent `name` of a project, as the upsert needs it.
pub(in crate::sqlite) struct LiveAgent {
    pub id: AgentId,
    pub desired: Desired,
    pub hashes: ([u8; 32], [u8; 32]),
    pub bundle: Vec<u8>,
    pub policy_apply: Option<ApplyId>,
    pub widening_apply: Option<ApplyId>,
}

pub(in crate::sqlite) async fn live_agent(
    tx: &mut Tx,
    project: ProjectId,
    name: &AgentName,
) -> Result<Option<LiveAgent>, StoreError> {
    let (project, name) = (project.to_string(), name.as_str());
    let row = sqlx::query!(
        "SELECT id, desired, intent_static_hash, intent_network_hash, bundle_hash, policy_apply_id,
           widening_apply_id
         FROM agents WHERE project_id = ?1 AND name = ?2 AND deleted_at IS NULL",
        project,
        name,
    )
    .fetch_optional(&mut **tx)
    .await
    .map_err(db_error)?;
    let Some(r) = row else { return Ok(None) };
    Ok(Some(LiveAgent {
        id: parse(&r.id)?,
        desired: desired(&r.desired)?,
        hashes: (
            bytes32(&r.intent_static_hash)?,
            bytes32(&r.intent_network_hash)?,
        ),
        bundle: r.bundle_hash,
        policy_apply: parse_opt(r.policy_apply_id.as_deref())?,
        widening_apply: parse_opt(r.widening_apply_id.as_deref())?,
    }))
}

/// The live tool server `name` of a project: its id and `desired`.
pub(in crate::sqlite) async fn live_tool_server(
    tx: &mut Tx,
    project: ProjectId,
    name: &ServerName,
) -> Result<Option<(String, Desired)>, StoreError> {
    let (project, name) = (project.to_string(), name.as_str());
    let row = sqlx::query!(
        "SELECT id, desired FROM tool_servers
         WHERE project_id = ?1 AND name = ?2 AND deleted_at IS NULL",
        project,
        name,
    )
    .fetch_optional(&mut **tx)
    .await
    .map_err(db_error)?;
    row.map(|r| Ok((r.id, desired(&r.desired)?))).transpose()
}
