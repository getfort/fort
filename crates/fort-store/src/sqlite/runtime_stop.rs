//! Atomic Stop ownership and monotonic result recovery, on state.db only.
use std::collections::BTreeMap;

use fort_core::runtime::OpId;
use sqlx::SqliteConnection;

use super::approvals::rows::{begin, commit, db_error};
use super::runtime_ops::{fetch, insert_op};
use super::runtime_stop_codec as codec;
use super::runtime_stop_state as rules;
use super::shells::SqliteStore;
use crate::StoreError;
use crate::types::{
    NewRuntimeOp, OpKind, OpOutcome, OpState, RuntimeOp, StopContextV1, StopContextV2, StopJournal,
    StopSettlementV1, TimestampMs,
};

type Res<T> = Result<T, StoreError>;

pub(super) async fn journal(conn: &mut SqliteConnection, id: OpId) -> Res<Option<StopJournal>> {
    let Some(op) = fetch(conn, &id.to_string()).await? else {
        return Ok(None);
    };
    #[cfg(test)]
    snapshot_boundary().await;
    if op.kind != OpKind::StopSandbox {
        return Err(StoreError::Constraint("stop_kind"));
    }
    let key = id.to_string();
    let raw = sqlx::query!(
        "SELECT stop_context, stop_settlement, stop_legacy_observation FROM runtime_ops WHERE id = ?1",
        key
    )
    .fetch_one(&mut *conn)
    .await
    .map_err(db_error)?;
    let (context, unnamed) = match raw
        .stop_context
        .as_deref()
        .map(codec::decode_stored)
        .transpose()?
    {
        Some(codec::Stored::Named(c)) => (Some(c), None),
        Some(codec::Stored::Unnamed(c)) => (None, Some(c)),
        None => (None, None),
    };
    let settlement = raw
        .stop_settlement
        .as_deref()
        .map(codec::decode_settlement)
        .transpose()?;
    let legacy_observation = raw
        .stop_legacy_observation
        .as_deref()
        .map(super::runtime_stop_legacy_codec::decode)
        .transpose()?;
    checked_journal(op, (context, unnamed), settlement, legacy_observation)
        .map(|j| StopJournal {
            context_raw: raw.stop_context,
            ..j
        })
        .map(Some)
}

fn checked_journal(
    op: RuntimeOp,
    (context, unnamed): (Option<StopContextV1>, Option<StopContextV2>),
    settlement: Option<StopSettlementV1>,
    legacy_observation: Option<crate::types::LegacyStopObservationV1>,
) -> Res<StopJournal> {
    if let Some(o) = &legacy_observation
        && (context.is_some()
            || unnamed.is_some()
            || settlement.is_some()
            || !super::runtime_stop_legacy::readback(&op, o))
    {
        return Err(StoreError::Corrupt);
    }
    if let Some(c) = &context {
        rules::context(
            &NewRuntimeOp {
                id: op.id,
                kind: op.kind,
                agent_id: op.agent_id,
                project_id: op.project_id,
                generation: op.generation,
                target: op.target.clone(),
                payload_digest: op.payload_digest,
                now: op.created_at,
            },
            c,
        )
        .map_err(|_| StoreError::Corrupt)?;
    }
    if let Some(c) = &unnamed {
        rules::context_v2(
            &NewRuntimeOp {
                id: op.id,
                kind: op.kind,
                agent_id: op.agent_id,
                project_id: op.project_id,
                generation: op.generation,
                target: op.target.clone(),
                payload_digest: op.payload_digest,
                now: op.created_at,
            },
            c,
        )
        .map_err(|_| StoreError::Corrupt)?;
    }
    let owned = context.is_some() || unnamed.is_some();
    if let Some(s) = &settlement
        && (!owned || op.state != rules::state(&s.outcome))
    {
        return Err(StoreError::Corrupt);
    }
    if owned && op.state != OpState::Issued && settlement.is_none() {
        return Err(StoreError::Corrupt);
    }
    Ok(StopJournal {
        op,
        context,
        unnamed,
        context_raw: None,
        settlement,
        legacy_observation,
    })
}

#[cfg(test)]
type Boundary = (
    tokio::sync::oneshot::Sender<()>,
    tokio::sync::oneshot::Receiver<()>,
);
#[cfg(test)]
tokio::task_local! {
    static SNAPSHOT_BOUNDARY: std::sync::Mutex<Option<Boundary>>;
}
#[cfg(test)]
async fn snapshot_boundary() {
    let pause = SNAPSHOT_BOUNDARY
        .try_with(|p| p.lock().unwrap().take())
        .ok()
        .flatten();
    if let Some((arrived, go)) = pause {
        let _ = arrived.send(());
        let _ = go.await;
    }
}

#[cfg(test)]
#[path = "runtime_stop_snapshot_tests.rs"]
mod snapshot_tests;

pub(super) async fn guard_finish(conn: &mut SqliteConnection, id: OpId) -> Res<()> {
    let key = id.to_string();
    let row = sqlx::query!(
        "SELECT stop_context, stop_legacy_observation FROM runtime_ops WHERE id=?1",
        key
    )
    .fetch_optional(conn)
    .await
    .map_err(db_error)?;
    if let Some(row) = row {
        if row.stop_context.is_some() {
            return Err(StoreError::Constraint("owned_stop_finish"));
        }
        if row.stop_legacy_observation.is_some() {
            return Err(StoreError::Constraint("legacy_stop_finish"));
        }
    }
    Ok(())
}

pub(super) async fn issue(s: &SqliteStore, op: NewRuntimeOp, c: StopContextV1) -> Res<RuntimeOp> {
    rules::context(&op, &c)?;
    let encoded = codec::encode_context(&c)?;
    let key = op.id.to_string();
    let mut tx = begin(&s.state).await?;
    let rec = insert_op(&mut tx, op).await?;
    let changed = sqlx::query!("UPDATE runtime_ops SET stop_context = ?2 WHERE id = ?1 AND state = 'issued' AND stop_context IS NULL", key, encoded)
        .execute(&mut *tx).await.map_err(db_error)?;
    if changed.rows_affected() != 1 {
        return Err(StoreError::Conflict);
    }
    commit(tx).await?;
    Ok(rec)
}

pub(super) async fn issue_unnamed(
    s: &SqliteStore,
    op: NewRuntimeOp,
    c: StopContextV2,
) -> Res<RuntimeOp> {
    rules::context_v2(&op, &c)?;
    let encoded = codec::encode_context_v2(&c)?;
    let key = op.id.to_string();
    let mut tx = begin(&s.state).await?;
    let rec = insert_op(&mut tx, op).await?;
    let changed = sqlx::query!("UPDATE runtime_ops SET stop_context = ?2 WHERE id = ?1 AND state = 'issued' AND stop_context IS NULL", key, encoded)
        .execute(&mut *tx).await.map_err(db_error)?;
    if changed.rows_affected() != 1 {
        return Err(StoreError::Conflict);
    }
    commit(tx).await?;
    Ok(rec)
}

pub(super) async fn get(s: &SqliteStore, id: OpId) -> Res<Option<StopJournal>> {
    let mut tx = s.state.reader().begin().await.map_err(db_error)?;
    let row = journal(&mut tx, id).await?;
    commit(tx).await?;
    Ok(row)
}

pub(super) async fn finish(
    s: &SqliteStore,
    id: OpId,
    expected: Option<StopSettlementV1>,
    next: StopSettlementV1,
    now: TimestampMs,
) -> Res<StopJournal> {
    let encoded =
        codec::encode_settlement(&next).map_err(|_| StoreError::Constraint("stop_settlement"))?;
    let mut tx = begin(&s.state).await?;
    let row = journal(&mut tx, id).await?.ok_or(StoreError::NotFound)?;
    if !rules::transition(&row, expected.as_ref(), &next)? {
        commit(tx).await?;
        return Ok(row);
    }
    // The stored text itself is the compare-and-swap value, of either version.
    let context = row.context_raw.clone();
    let previous = row
        .settlement
        .as_ref()
        .map(codec::encode_settlement)
        .transpose()?;
    let (key, state, old, at) = (
        id.to_string(),
        rules::state(&next.outcome).as_str(),
        row.op.state.as_str(),
        now.as_millis(),
    );
    let reason = match &next.outcome {
        OpOutcome::Failed(code) => code.as_str(),
        _ => row.op.last_error.as_str(),
    };
    let changed =
        sqlx::query!(
        "UPDATE runtime_ops SET state = ?2, last_error = ?3, updated_at = ?4, stop_settlement = ?5
         WHERE id = ?1 AND state = ?6 AND stop_context IS ?7 AND stop_settlement IS ?8",
        key, state, reason, at, encoded, old, context, previous,
    )
        .execute(&mut *tx)
        .await
        .map_err(db_error)?;
    if changed.rows_affected() != 1 {
        return Err(StoreError::Conflict);
    }
    let got = journal(&mut tx, id).await?.ok_or(StoreError::Corrupt)?;
    commit(tx).await?;
    Ok(got)
}

pub(super) async fn abandon(
    s: &SqliteStore,
    expected: RuntimeOp,
    now: TimestampMs,
) -> Res<RuntimeOp> {
    if expected.kind != OpKind::StopSandbox
        || expected.state != OpState::Issued
        || expected.attempts != 0
    {
        return Err(StoreError::Conflict);
    }
    let mut tx = begin(&s.state).await?;
    let row = journal(&mut tx, expected.id)
        .await?
        .ok_or(StoreError::NotFound)?;
    if row.context.is_some() {
        return Err(StoreError::Conflict);
    }
    if row.op.state == OpState::Abandoned
        && row.op.attempts == 0
        && row.op.last_error == "legacy_never_issued"
        && rules::same_legacy(&row.op, &expected)
    {
        commit(tx).await?;
        return Ok(row.op);
    }
    if row.op != expected {
        return Err(StoreError::Conflict);
    }
    let (key, at) = (expected.id.to_string(), now.as_millis());
    let changed = sqlx::query!(
        "UPDATE runtime_ops SET state = 'abandoned', last_error = 'legacy_never_issued', updated_at = ?2
         WHERE id = ?1 AND state = 'issued' AND attempts = 0 AND stop_context IS NULL",
        key, at,
    ).execute(&mut *tx).await.map_err(db_error)?;
    if changed.rows_affected() != 1 {
        return Err(StoreError::Conflict);
    }
    let got = fetch(&mut tx, &key).await?.ok_or(StoreError::Corrupt)?;
    commit(tx).await?;
    Ok(got)
}

pub(super) async fn purge(s: &SqliteStore, before: TimestampMs, limit: u32) -> Res<u64> {
    let mut tx = begin(&s.state).await?;
    let mut after = String::new();
    let mut removed = 0;
    let before = before.as_millis();
    while removed < u64::from(limit) {
        let page = sqlx::query!(
            "SELECT id FROM runtime_ops WHERE state <> 'issued' AND updated_at < ?1 AND id > ?2 ORDER BY id LIMIT 64",
            before, after,
        ).fetch_all(&mut *tx).await.map_err(db_error)?;
        if page.is_empty() {
            break;
        }
        for candidate in page {
            after.clone_from(&candidate.id);
            let op = fetch(&mut tx, &candidate.id)
                .await?
                .ok_or(StoreError::Corrupt)?;
            if op.kind == OpKind::StopSandbox {
                let row = journal(&mut tx, op.id).await?.ok_or(StoreError::Corrupt)?;
                if !rules::purgeable(&row) {
                    continue;
                }
            }
            sqlx::query!("DELETE FROM runtime_ops WHERE id = ?1", candidate.id)
                .execute(&mut *tx)
                .await
                .map_err(db_error)?;
            removed += 1;
            if removed == u64::from(limit) {
                break;
            }
        }
    }
    commit(tx).await?;
    Ok(removed)
}

pub(super) async fn unsettled(
    conn: &mut SqliteConnection,
    since: TimestampMs,
    existing: Vec<RuntimeOp>,
) -> Res<Vec<RuntimeOp>> {
    let at = since.as_millis();
    let owned = sqlx::query!("SELECT id FROM runtime_ops WHERE kind = 'stop_sandbox' AND (stop_context IS NOT NULL OR stop_legacy_observation IS NOT NULL) AND updated_at >= ?1 ORDER BY updated_at, id", at)
        .fetch_all(&mut *conn).await.map_err(db_error)?;
    let mut rows: BTreeMap<_, _> = existing.into_iter().map(|op| (op.id, op)).collect();
    for candidate in owned {
        let id = candidate.id.parse().map_err(|_| StoreError::Corrupt)?;
        let row = journal(conn, id).await?.ok_or(StoreError::Corrupt)?;
        if row.legacy_observation.is_none() && row.settlement.as_ref().is_none_or(rules::owed) {
            rows.insert(id, row.op);
        } else {
            rows.remove(&id);
        }
    }
    let mut rows: Vec<_> = rows.into_values().collect();
    rows.sort_by_key(|op| (op.updated_at.as_millis(), op.id));
    Ok(rows)
}
