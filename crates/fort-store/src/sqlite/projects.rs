//! `ProjectRepo` over `projects` (design/15 §2.2, S9), and the keyset page helpers the
//! control-plane reads share.

use async_trait::async_trait;
use fort_core::ledger::LedgerDraft;
use fort_core::policy_ir::ProjectName;
use fort_core::runtime::{ProjectState, WorkspaceRef};
use fort_core::{OrgId, ProjectId};

use super::approvals::rows::{db_error, parse, ts, ts_opt};

mod create;
use super::shells::SqliteStore;
use crate::error::StoreError;
use crate::repos::ProjectRepo;
use crate::types::{
    Desired, NewProject, PageOf, PageToken, Project, ProjectQuery, RequestKey, TimestampMs,
};

/// A store result, for signatures that would not fit on one line otherwise.
pub(super) type Res<T> = Result<T, StoreError>;

/// The first `limit` of `rows` (fetched with one extra row) and the token after the last.
pub(super) fn page_of<T>(mut items: Vec<T>, limit: u32, key: impl Fn(&T) -> String) -> PageOf<T> {
    let limit = usize::try_from(limit).unwrap_or(usize::MAX);
    let more = items.len() > limit;
    items.truncate(limit);
    let next = if more { items.last() } else { None };
    let next = next.map(|t| PageToken::from_wire(key(t)));
    PageOf { items, next }
}

/// The `N` dot-separated parts of a token this store issued (else `Constraint("page_token")`).
pub(super) fn token_parts<const N: usize>(t: &PageToken) -> Result<[&str; N], StoreError> {
    let parts: Vec<&str> = t.as_str().split('.').collect();
    parts.try_into().map_err(bad_token)
}

/// A token part that does not decode.
pub(super) fn bad_token<E>(_: E) -> StoreError {
    StoreError::Constraint("page_token")
}

/// One `projects` row.
struct ProjectRow {
    id: String,
    org_id: String,
    name: String,
    openshell_workspace: String,
    desired: String,
    state: String,
    state_reason: String,
    created_at: i64,
    updated_at: i64,
    deleted_at: Option<i64>,
}

impl TryFrom<ProjectRow> for Project {
    type Error = StoreError;

    fn try_from(r: ProjectRow) -> Result<Self, StoreError> {
        Ok(Self {
            id: parse(&r.id)?,
            org_id: OrgId::new(r.org_id).map_err(|_| StoreError::Corrupt)?,
            name: ProjectName::new(r.name).map_err(|_| StoreError::Corrupt)?,
            workspace: WorkspaceRef::new(r.openshell_workspace).map_err(|_| StoreError::Corrupt)?,
            desired: Desired::parse(&r.desired).ok_or(StoreError::Corrupt)?,
            // `fort-core` names the state in `snake_case`.
            state: serde_json::from_value(r.state.into()).map_err(|_| StoreError::Corrupt)?,
            state_reason: r.state_reason,
            created_at: ts(r.created_at),
            updated_at: ts(r.updated_at),
            deleted_at: ts_opt(r.deleted_at),
        })
    }
}

#[async_trait]
impl ProjectRepo for SqliteStore {
    async fn list(&self, q: ProjectQuery) -> Result<PageOf<Project>, StoreError> {
        let after = q.page.after.as_ref().map(token_parts::<2>).transpose()?;
        if let Some([name, id]) = after {
            ProjectName::new(name).map_err(bad_token)?;
            parse::<ProjectId>(id).map_err(bad_token)?;
        }
        let (after_name, after_id) = after.map(|[n, i]| (n, i)).unzip();
        let (org, deleted, limit) = (q.org.as_str(), q.include_deleted, q.page.effective_limit());
        let fetch = i64::from(limit) + 1;
        let rows = sqlx::query_as!(
            ProjectRow,
            "SELECT id, org_id, name, openshell_workspace, desired, state, state_reason,
               created_at, updated_at, deleted_at
             FROM projects WHERE org_id = ?1 AND (?2 OR deleted_at IS NULL)
               AND (?3 IS NULL OR (name, id) > (?3, ?4))
             ORDER BY name, id LIMIT ?5",
            org,
            deleted,
            after_name,
            after_id,
            fetch,
        )
        .fetch_all(self.state.reader())
        .await
        .map_err(db_error)?;
        let items = rows
            .into_iter()
            .map(Project::try_from)
            .collect::<Result<_, _>>()?;
        Ok(page_of(items, limit, |p: &Project| {
            format!("{}.{}", p.name.as_str(), p.id)
        }))
    }

    async fn resolve(&self, org: &OrgId, id_or_name: &str) -> Result<Option<Project>, StoreError> {
        let org = org.as_str();
        let row = sqlx::query_as!(
            ProjectRow,
            "SELECT id, org_id, name, openshell_workspace, desired, state, state_reason,
               created_at, updated_at, deleted_at
             FROM projects WHERE org_id = ?1 AND deleted_at IS NULL AND (id = ?2 OR name = ?2)",
            org,
            id_or_name,
        )
        .fetch_optional(self.state.reader())
        .await
        .map_err(db_error)?;
        row.map(Project::try_from).transpose()
    }

    async fn create(
        &self,
        p: NewProject,
        rec: LedgerDraft,
        req: Option<&RequestKey>,
    ) -> Result<Project, StoreError> {
        create::create(self, p, rec, req).await
    }

    async fn set_state(&self, p: ProjectId, s: ProjectState, why: &str, t: TimestampMs) -> Res<()> {
        let Ok(serde_json::Value::String(text)) = serde_json::to_value(s) else {
            return Err(StoreError::Constraint("projects_state"));
        };
        // `deleted` is the completion write of a removal: it soft-deletes the row once (S9).
        let (id, now, gone) = (p.to_string(), t.as_millis(), s == ProjectState::Deleted);
        let done = sqlx::query!(
            "UPDATE projects SET state = ?1, state_reason = ?2, updated_at = ?3,
               deleted_at = CASE WHEN ?5 THEN coalesce(deleted_at, ?3) ELSE deleted_at END
             WHERE id = ?4",
            text,
            why,
            now,
            id,
            gone,
        )
        .execute(self.state.writer())
        .await
        .map_err(db_error)?;
        if done.rows_affected() == 0 {
            return Err(StoreError::NotFound);
        }
        Ok(())
    }
}
