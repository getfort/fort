//! Retention of terminal approvals (design/15 §3.2): one transaction per batch, children first,
//! and never an approval whose grant is still active.

use super::rows::{begin, commit, db_error};
use crate::error::StoreError;
use crate::sqlite::pool::SqliteDb;
use crate::types::TimestampMs;

/// `ApprovalRepo::purge_terminal_before`.
pub(super) async fn terminal_before(
    db: &SqliteDb,
    before: TimestampMs,
    limit: u32,
) -> Result<u64, StoreError> {
    let (before, limit) = (before.as_millis(), i64::from(limit));
    let mut tx = begin(db).await?;
    let ids = sqlx::query_scalar!(
        "SELECT a.id FROM approvals a
         WHERE a.state IN ('approved', 'denied', 'expired', 'refused')
           AND coalesce(a.decided_at, a.expires_at) < ?1
           AND NOT EXISTS (SELECT 1 FROM grants g WHERE g.approval_id = a.id AND g.state = 'active')
         ORDER BY a.id LIMIT ?2",
        before,
        limit,
    )
    .fetch_all(&mut *tx)
    .await
    .map_err(db_error)?;
    for id in &ids {
        sqlx::query!("DELETE FROM step_up_challenges WHERE approval_id = ?1", id)
            .execute(&mut *tx)
            .await
            .map_err(db_error)?;
        sqlx::query!("DELETE FROM grants WHERE approval_id = ?1", id)
            .execute(&mut *tx)
            .await
            .map_err(db_error)?;
        sqlx::query!("DELETE FROM approval_decisions WHERE approval_id = ?1", id)
            .execute(&mut *tx)
            .await
            .map_err(db_error)?;
        sqlx::query!("DELETE FROM approvals WHERE id = ?1", id)
            .execute(&mut *tx)
            .await
            .map_err(db_error)?;
    }
    commit(tx).await?;
    u64::try_from(ids.len()).map_err(|_| StoreError::Corrupt)
}
