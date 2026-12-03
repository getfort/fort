//! `GrantRepo` over `grants` (design/03 §2.3). Grants are inserted only by `decide_and_grant`.

use async_trait::async_trait;
use fort_core::approval::Grant;
use fort_core::{ApprovalId, DecisionId, GrantId};

use super::approvals::refuse;
use super::approvals::rows::{GrantRow, begin, commit, db_error};
use super::shells::SqliteStore;
use crate::error::StoreError;
use crate::repos::GrantRepo;
use crate::types::{ConsumeRow, TimestampMs};

#[async_trait]
impl GrantRepo for SqliteStore {
    async fn consume_many(
        &self,
        items: &[(GrantId, u32)],
        by: DecisionId,
        now: TimestampMs,
    ) -> Result<ConsumeRow, StoreError> {
        let (by, now) = (by.to_string(), now.as_millis());
        let mut tx = begin(&self.state).await?;
        for (id, expected) in items {
            let (id, expected) = (id.to_string(), i64::from(*expected));
            // The stale-grant backstop (design/02): a grant another call consumed, or one that
            // expired or was revoked since the gate read it, matches no row.
            let done = sqlx::query!(
                "UPDATE grants SET remaining_uses = remaining_uses - 1,
                   state = CASE WHEN remaining_uses = 1 THEN 'exhausted' ELSE state END,
                   last_used_at = ?1, last_decision_id = ?2
                 WHERE id = ?3 AND state = 'active' AND remaining_uses = ?4
                   AND remaining_uses > 0 AND expires_at > ?1",
                now,
                by,
                id,
                expected,
            )
            .execute(&mut *tx)
            .await
            .map_err(db_error)?;
            if done.rows_affected() != 1 {
                tx.rollback().await.map_err(db_error)?;
                return Ok(ConsumeRow::Conflict);
            }
        }
        commit(tx).await?;
        Ok(ConsumeRow::Ok)
    }

    async fn expire_due(&self, now: TimestampMs, limit: u32) -> Result<Vec<GrantId>, StoreError> {
        let mut tx = begin(&self.state).await?;
        let due = refuse::expire_grants(&mut tx, now, limit).await?;
        commit(tx).await?;
        Ok(due)
    }

    async fn load_active(&self, now: TimestampMs) -> Result<Vec<Grant>, StoreError> {
        let now = now.as_millis();
        sqlx::query_as!(
            GrantRow,
            "SELECT id, approval_id, agent_id, generation, grant_hash, scope, max_uses,
               remaining_uses, state, created_at, expires_at, last_used_at, revoked_reason
             FROM grants WHERE state = 'active' AND expires_at > ?1 ORDER BY id",
            now,
        )
        .fetch_all(self.state.reader())
        .await
        .map_err(db_error)?
        .into_iter()
        .map(Grant::try_from)
        .collect()
    }

    async fn for_approval(&self, id: ApprovalId) -> Result<Option<Grant>, StoreError> {
        let key = id.to_string();
        sqlx::query_as!(
            GrantRow,
            "SELECT id, approval_id, agent_id, generation, grant_hash, scope, max_uses,
               remaining_uses, state, created_at, expires_at, last_used_at, revoked_reason
             FROM grants WHERE approval_id = ?1",
            key,
        )
        .fetch_optional(self.state.reader())
        .await
        .map_err(db_error)?
        .map(Grant::try_from)
        .transpose()
    }
}
