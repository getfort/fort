//! `ProjectRepo::create`: an empty project, its `project_created` entry and the request that
//! asked for it, in one transaction (M24a).

use fort_core::ledger::payload::EntryBody;
use fort_core::ledger::{LedgerDraft, StreamRef};
use fort_core::runtime::{ProjectState, WorkspaceRef};
use serde_json::json;

use super::super::applies::live::live_project;
use super::super::approvals::rows::{begin, commit, constraint};
use super::super::shells::SqliteStore;
use super::super::{api_requests, outbox};
use crate::error::StoreError;
use crate::types::{Desired, NewProject, Project, RequestKey, TimestampMs};

/// A record is `project_created` for exactly this project, on `system`; anything else would
/// leave the ledger and the table disagreeing (fail closed).
fn check_record(p: &NewProject, rec: &LedgerDraft) -> Result<(), StoreError> {
    let named = matches!(
        rec.body(),
        EntryBody::ProjectCreated(c) if c.project_id == p.id && c.name == p.name
    );
    if named && rec.stream_id() == &StreamRef::System.id() {
        Ok(())
    } else {
        Err(StoreError::Constraint("project_record"))
    }
}

/// How long a request record answers retries (API-007).
const REQUEST_TTL_MS: i64 = 24 * 60 * 60 * 1000;

pub(super) async fn create(
    store: &SqliteStore,
    p: NewProject,
    rec: LedgerDraft,
    req: Option<&RequestKey>,
) -> Result<Project, StoreError> {
    check_record(&p, &rec)?;
    let mut tx = begin(&store.state).await?;
    // A live `absent` row is a removal still being finished: its name stays taken (S9, R55).
    match live_project(&mut tx, &p.org, &p.name).await? {
        Some((_, Desired::Absent)) => return Err(StoreError::Conflict),
        Some((_, Desired::Present)) => return Err(StoreError::Constraint("projects")),
        None => {}
    }
    let (id, org, name, now) = (
        p.id.to_string(),
        p.org.as_str(),
        p.name.as_str(),
        p.now.as_millis(),
    );
    sqlx::query!(
        "INSERT INTO projects (id, org_id, name, openshell_workspace, desired, state, created_at,
           updated_at) VALUES (?1, ?2, ?3, ?3, 'present', 'pending', ?4, ?4)",
        id,
        org,
        name,
        now,
    )
    .execute(&mut *tx)
    .await
    .map_err(constraint("projects"))?;
    if let Some(req) = req {
        let result = json!({ "project_id": id }).to_string();
        let since = TimestampMs::from_millis(now.saturating_sub(REQUEST_TTL_MS));
        api_requests::insert_request(&mut tx, &p.org, req, &result, p.now, since).await?;
    }
    outbox::insert(&mut tx, &[rec]).await?;
    commit(tx).await?;
    Ok(Project {
        id: p.id,
        org_id: p.org,
        workspace: WorkspaceRef::new(p.name.as_str()).map_err(|_| StoreError::Corrupt)?,
        name: p.name,
        desired: Desired::Present,
        state: ProjectState::Pending,
        state_reason: String::new(),
        created_at: p.now,
        updated_at: p.now,
        deleted_at: None,
    })
}
