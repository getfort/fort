//! `ToolServerRepo` (design/10 §6, design/15 §2.2): lists by project and name, the host's
//! desired set without the reserved project ([`PROBE`], R74), and the host's three writes. A
//! `stopped` status on a row the bundle dropped is the removal's completion write: it
//! soft-deletes the row once (design/15 S9), as `projects.set_state` and the agent lifecycle do.
//! `refresh_spec_hashes` writes the real specs right after an apply (decision F1, M08h).

use async_trait::async_trait;
use fort_core::toolhost::{ToolServerId, ToolServerState, ToolServerStatus};

use super::agents::{PROBE, ToolServerRow};
use super::approvals::rows::{begin, commit, db_error, parse};
use super::projects::{Res, bad_token, page_of, token_parts};
use super::shells::SqliteStore;
use crate::error::StoreError;
use crate::repos::ToolServerRepo;
use crate::types::{
    PageOf, SealedBlob, SpecRefresh, TimestampMs, ToolServerQuery, ToolServerRecord,
};

/// `fort-core` names both enums in `snake_case`, the text the `CHECK`s accept.
fn snake(v: serde_json::Result<serde_json::Value>, what: &'static str) -> Res<String> {
    match v {
        Ok(serde_json::Value::String(s)) => Ok(s),
        _ => Err(StoreError::Constraint(what)),
    }
}

fn found(rows: u64) -> Res<()> {
    if rows == 0 {
        return Err(StoreError::NotFound);
    }
    Ok(())
}

#[async_trait]
impl ToolServerRepo for SqliteStore {
    async fn list(&self, q: ToolServerQuery) -> Result<PageOf<ToolServerRecord>, StoreError> {
        let after = q.page.after.as_ref().map(token_parts::<3>).transpose()?;
        let (after_project, after_name, after_id) = match after {
            Some([p, n, i]) => {
                parse::<ToolServerId>(i).map_err(bad_token)?;
                (Some(p), Some(n), Some(i))
            }
            None => (None, None, None),
        };
        let (org, project) = (q.org.as_str(), q.project.map(|p| p.to_string()));
        let limit = q.page.effective_limit();
        let (deleted, fetch) = (q.include_deleted, i64::from(limit) + 1);
        let rows = sqlx::query_as!(
            ToolServerRow,
            "SELECT t.id, t.org_id, t.project_id, p.name AS project_name, t.name, t.image_digest,
               t.spec_json, t.spec_version, t.spec_hash, t.desired, t.rev, t.container_id,
               t.status, t.status_reason, t.restarts, t.relay_token_nonce, t.relay_token_ct,
               t.relay_token_kek_id, t.created_at, t.updated_at, t.deleted_at
             FROM tool_servers t JOIN projects p ON p.id = t.project_id
             WHERE t.org_id = ?1 AND (?2 IS NULL OR t.project_id = ?2)
               AND (?3 OR t.deleted_at IS NULL)
               AND (?4 IS NULL OR (p.name, t.name, t.id) > (?4, ?5, ?6))
             ORDER BY p.name, t.name, t.id LIMIT ?7",
            org,
            project,
            deleted,
            after_project,
            after_name,
            after_id,
            fetch,
        )
        .fetch_all(self.state.reader())
        .await
        .map_err(db_error)?;
        let keyed = rows
            .into_iter()
            .map(|r| {
                let key = format!("{}.{}.{}", r.project_name, r.name, r.id);
                ToolServerRecord::try_from(r).map(|t| (key, t))
            })
            .collect::<Result<Vec<_>, _>>()?;
        let page = page_of(keyed, limit, |(key, _)| key.clone());
        Ok(PageOf {
            items: page.items.into_iter().map(|(_, t)| t).collect(),
            next: page.next,
        })
    }

    async fn desired_all(&self) -> Result<Vec<ToolServerRecord>, StoreError> {
        let rows = sqlx::query_as!(
            ToolServerRow,
            "SELECT t.id, t.org_id, t.project_id, p.name AS project_name, t.name, t.image_digest,
               t.spec_json, t.spec_version, t.spec_hash, t.desired, t.rev, t.container_id,
               t.status, t.status_reason, t.restarts, t.relay_token_nonce, t.relay_token_ct,
               t.relay_token_kek_id, t.created_at, t.updated_at, t.deleted_at
             FROM tool_servers t JOIN projects p ON p.id = t.project_id
             WHERE t.deleted_at IS NULL AND p.name <> ?1 ORDER BY t.id",
            PROBE,
        )
        .fetch_all(self.state.reader())
        .await
        .map_err(db_error)?;
        rows.into_iter().map(ToolServerRecord::try_from).collect()
    }

    async fn set_status(&self, id: &ToolServerId, s: &ToolServerStatus, t: TimestampMs) -> Res<()> {
        let status = snake(serde_json::to_value(s.state), "tool_servers_status")?;
        let reason = match s.last_error {
            Some(kind) => snake(serde_json::to_value(kind), "tool_servers_status_reason")?,
            None => String::new(),
        };
        let (id, now, restarts) = (id.to_string(), t.as_millis(), i64::from(s.restarts));
        let stopped = s.state == ToolServerState::Stopped;
        let done = sqlx::query!(
            "UPDATE tool_servers SET status = ?1, status_reason = ?2, container_id = ?3,
               restarts = ?4, updated_at = ?5,
               deleted_at = CASE WHEN ?6 AND desired = 'absent' THEN coalesce(deleted_at, ?5)
                 ELSE deleted_at END
             WHERE id = ?7",
            status,
            reason,
            s.container_id,
            restarts,
            now,
            stopped,
            id,
        )
        .execute(self.state.writer())
        .await
        .map_err(db_error)?;
        found(done.rows_affected())
    }

    async fn set_rev(&self, id: &ToolServerId, rev: u32, c: &str, t: TimestampMs) -> Res<()> {
        let (id, now, rev) = (id.to_string(), t.as_millis(), i64::from(rev));
        let done = sqlx::query!(
            "UPDATE tool_servers SET rev = ?1, container_id = ?2, updated_at = ?3 WHERE id = ?4",
            rev,
            c,
            now,
            id,
        )
        .execute(self.state.writer())
        .await
        .map_err(db_error)?;
        found(done.rows_affected())
    }

    async fn set_relay_token(&self, id: &ToolServerId, b: &SealedBlob, t: TimestampMs) -> Res<()> {
        let (id, now) = (id.to_string(), t.as_millis());
        let done = sqlx::query!(
            "UPDATE tool_servers SET relay_token_nonce = ?1, relay_token_ct = ?2,
               relay_token_kek_id = ?3, updated_at = ?4
             WHERE id = ?5",
            b.nonce,
            b.ciphertext,
            b.kek_id,
            now,
            id,
        )
        .execute(self.state.writer())
        .await
        .map_err(db_error)?;
        found(done.rows_affected())
    }

    async fn refresh_spec_hashes(&self, rows: &[SpecRefresh]) -> Res<u32> {
        if rows.is_empty() {
            return Ok(0);
        }
        let mut tx = begin(&self.state).await?;
        let mut changed = 0u32;
        for r in rows {
            let (id, version) = (r.id.to_string(), i64::from(r.spec_version));
            let hash = r.spec_hash.as_bytes().as_slice();
            // Present, live rows only; a row already holding the three values is not counted.
            let done = sqlx::query!(
                "UPDATE tool_servers SET spec_json = ?1, spec_version = ?2, spec_hash = ?3
                 WHERE id = ?4 AND desired = 'present' AND deleted_at IS NULL
                   AND (spec_json <> ?1 OR spec_version <> ?2 OR spec_hash <> ?3)",
                r.spec_json,
                version,
                hash,
                id,
            )
            .execute(&mut *tx)
            .await
            .map_err(db_error)?;
            let n = u32::try_from(done.rows_affected()).unwrap_or(u32::MAX);
            changed = changed.saturating_add(n);
        }
        commit(tx).await?;
        Ok(changed)
    }
}
