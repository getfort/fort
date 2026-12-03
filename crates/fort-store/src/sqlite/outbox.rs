//! `ledger_outbox` (LED-017): the rows every ✉ unit of work writes in its own transaction, and
//! the drain side, `LedgerOutboxRepo`.

use std::sync::{Mutex, PoisonError};

use async_trait::async_trait;
use fort_core::ledger::LedgerDraft;
use sqlx::SqliteConnection;
use ulid::Ulid;

use super::approvals::rows::{begin, commit, db_error, parse, ts};
use super::shells::SqliteStore;
use crate::error::StoreError;
use crate::repos::LedgerOutboxRepo;
use crate::types::{OutboxBacklog, OutboxId, OutboxItem};

/// The last id this process issued. With the table's own maximum it keeps ids strictly
/// increasing when the clock moves back, also after the rows below it were drained
/// (`outbox_ids_monotonic`, design/15 §3.1 step 7).
static LAST_ID: Mutex<Option<Ulid>> = Mutex::new(None);

/// The next id after `floor`: the draft's time with fresh random bits, or `floor + 1` when that
/// is not greater.
fn next_id(floor: Option<Ulid>, ts_ms: i64) -> Result<Ulid, StoreError> {
    let mut last = LAST_ID.lock().unwrap_or_else(PoisonError::into_inner);
    let candidate = Ulid::from_parts(u64::try_from(ts_ms).unwrap_or(0), Ulid::generate().random());
    let next = match floor.max(*last) {
        Some(prev) if candidate <= prev => prev.increment().map_err(|_| StoreError::Corrupt)?,
        _ => candidate,
    };
    *last = Some(next);
    Ok(next)
}

/// Writes `drafts`, in order, inside the caller's transaction.
pub(super) async fn insert(
    conn: &mut SqliteConnection,
    drafts: &[LedgerDraft],
) -> Result<(), StoreError> {
    if drafts.is_empty() {
        return Ok(());
    }
    let max = sqlx::query_scalar!("SELECT max(id) AS max_id FROM ledger_outbox")
        .fetch_one(&mut *conn)
        .await
        .map_err(db_error)?;
    let mut floor = max
        .as_deref()
        .map(Ulid::from_string)
        .transpose()
        .map_err(|_| StoreError::Corrupt)?;
    for draft in drafts {
        // Each draft's own payload version (design/15 §3.3 f), as it will be sealed.
        let version = i64::from(draft.body().payload_version());
        let created_at = draft.ts().as_millis();
        let id = next_id(floor, created_at)?;
        floor = Some(id);
        let id = id.to_string();
        let record = serde_json::to_string(draft)
            .map_err(|_| StoreError::Constraint("ledger_outbox_record"))?;
        let stream = draft.stream_id().as_str();
        let kind = draft.kind().as_str();
        sqlx::query!(
            "INSERT INTO ledger_outbox (id, stream_id, kind, payload_version, record_json, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            id,
            stream,
            kind,
            version,
            record,
            created_at,
        )
        .execute(&mut *conn)
        .await
        .map_err(db_error)?;
    }
    Ok(())
}

#[async_trait]
impl LedgerOutboxRepo for SqliteStore {
    async fn enqueue(&self, draft: LedgerDraft) -> Result<(), StoreError> {
        let mut tx = begin(&self.state).await?;
        insert(&mut tx, std::slice::from_ref(&draft)).await?;
        commit(tx).await
    }

    async fn pending(&self, limit: u32) -> Result<Vec<OutboxItem>, StoreError> {
        let limit = i64::from(limit);
        let rows = sqlx::query!(
            "SELECT id, record_json, payload_version, created_at FROM ledger_outbox ORDER BY id LIMIT ?1",
            limit,
        )
        .fetch_all(self.state.reader())
        .await
        .map_err(db_error)?;
        rows.into_iter()
            .map(|r| {
                Ok(OutboxItem {
                    id: parse(&r.id)?,
                    draft: u16::try_from(r.payload_version)
                        .ok()
                        .and_then(|v| LedgerDraft::from_stored(&r.record_json, v).ok())
                        .ok_or(StoreError::Corrupt)?,
                    created_at: ts(r.created_at),
                })
            })
            .collect()
    }

    async fn delete(&self, ids: &[OutboxId]) -> Result<(), StoreError> {
        let mut tx = begin(&self.state).await?;
        for id in ids {
            let id = id.to_string();
            sqlx::query!("DELETE FROM ledger_outbox WHERE id = ?1", id)
                .execute(&mut *tx)
                .await
                .map_err(db_error)?;
        }
        commit(tx).await
    }

    async fn backlog(&self) -> Result<OutboxBacklog, StoreError> {
        let row = sqlx::query!(
            r#"SELECT count(*) AS "n!: i64", min(created_at) AS "oldest: i64" FROM ledger_outbox"#
        )
        .fetch_one(self.state.reader())
        .await
        .map_err(db_error)?;
        Ok(OutboxBacklog {
            count: u64::try_from(row.n).map_err(|_| StoreError::Corrupt)?,
            oldest_at: row.oldest.map(ts),
        })
    }
}
