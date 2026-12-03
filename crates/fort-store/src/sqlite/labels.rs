//! `LabelRepo` over `labels`, and the bundle labels `commit_apply` replaces (design/15 §2.2).
//! A selector is matched with one fixed query per `key = value` pair; no SQL is built from the
//! selector (ARC-010).

use std::collections::BTreeSet;

use async_trait::async_trait;
use fort_core::OrgId;
use sqlx::SqliteConnection;

use super::applies::{live_agent, live_project, live_tool_server};
use super::approvals::rows::{Tx, constraint, db_error, ts};
use super::projects::{Res, page_of};
use super::shells::SqliteStore;
use crate::error::StoreError;
use crate::repos::LabelRepo;
use crate::types::{BundleLabel, EntityKind, Label, LabelSelector, LabelTarget, Page, PageOf};
use crate::types::{PageToken, TimestampMs};

/// The kind and id of the live entity a bundle label names (else `Constraint("labels_entity")`).
async fn target(tx: &mut Tx, org: &OrgId, t: &LabelTarget) -> Res<(EntityKind, String)> {
    let missing = || StoreError::Constraint("labels_entity");
    let project = match t {
        LabelTarget::Project(p) | LabelTarget::ToolServer(p, _) => p,
        LabelTarget::Agent(k) => &k.project,
    };
    let (project, _) = live_project(tx, org, project).await?.ok_or_else(missing)?;
    let found = match t {
        LabelTarget::Project(_) => Some((EntityKind::Project, project.to_string())),
        LabelTarget::Agent(k) => live_agent(tx, project, &k.agent)
            .await?
            .map(|a| (EntityKind::Agent, a.id.to_string())),
        LabelTarget::ToolServer(_, name) => live_tool_server(tx, project, name)
            .await?
            .map(|(id, _)| (EntityKind::ToolServer, id)),
    };
    found.ok_or_else(missing)
}

/// Replaces every `source = 'bundle'` label of `org` with `labels`, inside `commit_apply`.
pub(super) async fn replace_bundle(
    tx: &mut Tx,
    org: &OrgId,
    labels: &[BundleLabel],
    now: TimestampMs,
) -> Res<()> {
    let (org_id, now) = (org.as_str(), now.as_millis());
    sqlx::query!(
        "DELETE FROM labels WHERE org_id = ?1 AND source = 'bundle'",
        org_id
    )
    .execute(&mut **tx)
    .await
    .map_err(db_error)?;
    for l in labels {
        let (kind, id) = target(tx, org, &l.target).await?;
        let (kind, key) = (kind.as_str(), l.key.as_str());
        sqlx::query!(
            "INSERT INTO labels (org_id, entity_kind, entity_id, key, value, source, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, 'bundle', ?6)",
            org_id,
            kind,
            id,
            key,
            l.value,
            now,
        )
        .execute(&mut **tx)
        .await
        .map_err(constraint("labels"))?;
    }
    Ok(())
}

/// Ids of the live entities of kind `k` in `org`: one fixed query per kind.
async fn candidates(db: &mut SqliteConnection, org: &str, k: EntityKind) -> Res<Vec<String>> {
    let ids = match k {
        EntityKind::Project => {
            sqlx::query_scalar!(
                "SELECT id FROM projects WHERE org_id = ?1 AND deleted_at IS NULL",
                org
            )
            .fetch_all(&mut *db)
            .await
        }
        EntityKind::Agent => {
            sqlx::query_scalar!(
                "SELECT id FROM agents WHERE org_id = ?1 AND deleted_at IS NULL",
                org
            )
            .fetch_all(&mut *db)
            .await
        }
        EntityKind::ToolServer => {
            sqlx::query_scalar!(
                "SELECT id FROM tool_servers WHERE org_id = ?1 AND deleted_at IS NULL",
                org
            )
            .fetch_all(&mut *db)
            .await
        }
        EntityKind::Provider => {
            sqlx::query_scalar!("SELECT id FROM providers WHERE org_id = ?1", org)
                .fetch_all(&mut *db)
                .await
        }
        EntityKind::Principal => {
            sqlx::query_scalar!("SELECT id FROM principals WHERE org_id = ?1", org)
                .fetch_all(&mut *db)
                .await
        }
        EntityKind::Plugin => {
            sqlx::query_scalar!("SELECT name FROM plugins")
                .fetch_all(&mut *db)
                .await
        }
    };
    ids.map_err(db_error)
}

#[async_trait]
impl LabelRepo for SqliteStore {
    async fn for_entity(&self, org: &OrgId, kind: EntityKind, id: &str) -> Res<Vec<Label>> {
        let (org, kind) = (org.as_str(), kind.as_str());
        let rows = sqlx::query!(
            "SELECT key, value, source, updated_at FROM labels
             WHERE org_id = ?1 AND entity_kind = ?2 AND entity_id = ?3 ORDER BY key",
            org,
            kind,
            id,
        )
        .fetch_all(self.state.reader())
        .await
        .map_err(db_error)?;
        let labels = rows.into_iter().map(|r| Label {
            key: r.key,
            value: r.value,
            source: r.source,
            updated_at: ts(r.updated_at),
        });
        Ok(labels.collect())
    }

    async fn select(
        &self,
        org: &OrgId,
        kind: EntityKind,
        sel: &LabelSelector,
        page: Page,
    ) -> Result<PageOf<String>, StoreError> {
        let org = org.as_str();
        // One read transaction: every query sees the same snapshot, so a label replacement
        // committed between them can never combine two states into a false match.
        let mut tx = self.state.reader().begin().await.map_err(db_error)?;
        let ids = candidates(&mut tx, org, kind).await?;
        let mut ids: BTreeSet<String> = ids.into_iter().collect();
        let kind = kind.as_str();
        for (key, value) in &sel.equals {
            let matching = sqlx::query_scalar!(
                "SELECT entity_id FROM labels
                 WHERE org_id = ?1 AND entity_kind = ?2 AND key = ?3 AND value = ?4",
                org,
                kind,
                key,
                value,
            )
            .fetch_all(&mut *tx)
            .await
            .map_err(db_error)?;
            let matching: BTreeSet<String> = matching.into_iter().collect();
            ids.retain(|id| matching.contains(id));
        }
        tx.rollback().await.map_err(db_error)?;
        let after = page.after.as_ref().map(PageToken::as_str);
        ids.retain(|id| after.is_none_or(|a| id.as_str() > a));
        let limit = page.effective_limit();
        let take = usize::try_from(limit).map_or(usize::MAX, |n| n + 1);
        Ok(page_of(
            ids.into_iter().take(take).collect(),
            limit,
            String::clone,
        ))
    }
}
