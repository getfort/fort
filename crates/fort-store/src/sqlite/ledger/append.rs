//! The two write paths of `ledger.db`, each one transaction on the single writer connection:
//! `append_batch` (LED-010, LED-017) and the retention purge, the only path that deletes entries
//! (LED-002). Any error rolls the whole transaction back.

use fort_core::ledger::{EntryCore, SealedEntry, Seq, SourceRef, StreamId};
use sqlx::{Sqlite, Transaction};

use super::super::pool::SqliteDb;
use super::rows::{col, constraint, db_error, derived, seq, stream_kind};
use crate::error::StoreError;
use crate::types::{AppendBatch, AppendOutcome, Checkpoint, LedgerKey};

type Tx = Transaction<'static, Sqlite>;

async fn begin(db: &SqliteDb) -> Result<Tx, StoreError> {
    db.writer().begin().await.map_err(db_error)
}

/// The stored head of `s`: `(seq, hash)`, or `None` for a stream with no entry.
async fn head(tx: &mut Tx, s: &str) -> Result<Option<(Seq, Vec<u8>)>, StoreError> {
    let row = sqlx::query!(
        "SELECT head_seq, head_hash FROM streams WHERE stream_id = ?1",
        s
    )
    .fetch_optional(&mut **tx)
    .await
    .map_err(db_error)?;
    row.map(|r| Ok((seq(r.head_seq)?, r.head_hash))).transpose()
}

/// Appends `e` at its stream's head, else `Constraint("entries_gapless")`: `seq` is head + 1
/// and `prev_hash` the head's hash; a new stream starts at 1 (its genesis is the writer's).
/// Bytes that aren't the entry's own core are `Constraint("entry_jcs")` (reads would be `Corrupt`).
async fn insert(
    tx: &mut Tx,
    entry: &SealedEntry,
    source: Option<&SourceRef>,
) -> Result<(), StoreError> {
    let core = &entry.core;
    if EntryCore::from_jcs(&entry.jcs).ok().as_ref() != Some(core) {
        return Err(StoreError::Constraint("entry_jcs"));
    }
    let stream = core.stream_id.as_str();
    let stored = head(tx, stream).await?;
    let continues = match &stored {
        Some((head_seq, head_hash)) => {
            head_seq.next() == Some(core.seq) && head_hash.as_slice() == core.prev_hash.as_bytes()
        }
        None => core.seq == Seq::FIRST,
    };
    if !continues {
        return Err(StoreError::Constraint("entries_gapless"));
    }
    let cols = derived(entry);
    let (seq_col, at, kind) = (
        col(core.seq),
        core.ts.as_millis(),
        core.body.kind().as_str(),
    );
    let (pv, prev, hash) = (
        i64::from(core.payload_version),
        core.prev_hash.as_bytes().as_slice(),
        entry.hash.as_bytes().as_slice(),
    );
    let source = source.map(SourceRef::as_str);
    sqlx::query!(
        "INSERT INTO entries (stream_id, seq, ts_ms, kind, payload_version, entry_jcs, prev_hash, hash,
           source_ref, approval_id, reason_code, call_hash, ocsf_class_uid, provider)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14)",
        stream, seq_col, at, kind, pv, entry.jcs, prev, hash, source,
        cols.approval_id, cols.reason_code, cols.call_hash, cols.ocsf_class_uid, cols.provider,
    )
    .execute(&mut **tx)
    .await
    .map_err(constraint("entries_gapless"))?;
    move_head(tx, entry, stored.is_none()).await
}

/// Moves `entry`'s stream head to it, registering the stream on its first entry.
async fn move_head(tx: &mut Tx, entry: &SealedEntry, new_stream: bool) -> Result<(), StoreError> {
    let core = &entry.core;
    let (stream, seq_col, at) = (core.stream_id.as_str(), col(core.seq), core.ts.as_millis());
    let hash = entry.hash.as_bytes().as_slice();
    if new_stream {
        let (kind, entity) = stream_kind(&core.stream_id);
        sqlx::query!(
            "INSERT INTO streams (stream_id, kind, entity_id, first_seq, head_seq, head_hash,
               head_ts_ms, created_ts_ms) VALUES (?1, ?2, ?3, ?4, ?4, ?5, ?6, ?6)",
            stream,
            kind,
            entity,
            seq_col,
            hash,
            at,
        )
        .execute(&mut **tx)
        .await
        .map_err(db_error)?;
    } else {
        sqlx::query!(
            "UPDATE streams SET head_seq = ?2, head_hash = ?3, head_ts_ms = ?4 WHERE stream_id = ?1",
            stream, seq_col, hash, at,
        )
        .execute(&mut **tx)
        .await
        .map_err(db_error)?;
    }
    Ok(())
}

async fn stored_source(tx: &mut Tx, r: &SourceRef) -> Result<bool, StoreError> {
    let r = r.as_str();
    let hit = sqlx::query_scalar!("SELECT seq FROM entries WHERE source_ref = ?1", r)
        .fetch_optional(&mut **tx)
        .await
        .map_err(db_error)?;
    Ok(hit.is_some())
}

async fn insert_checkpoint(tx: &mut Tx, c: &Checkpoint) -> Result<(), StoreError> {
    let (s, n, at) = (c.stream_id.as_str(), col(c.seq), c.ts.as_millis());
    let (head, key) = (c.head_hash.as_bytes().as_slice(), c.key_id.as_str());
    sqlx::query!(
        "INSERT INTO checkpoints (stream_id, seq, head_hash, checkpoint_jcs, signature, key_id, ts_ms)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
        s, n, head, c.checkpoint_jcs, c.signature, key, at,
    )
    .execute(&mut **tx)
    .await
    .map_err(constraint("checkpoints_pkey"))?;
    let moved = sqlx::query!(
        "UPDATE streams SET last_checkpoint_seq = CASE WHEN last_checkpoint_seq < ?2 THEN ?2
           ELSE last_checkpoint_seq END WHERE stream_id = ?1",
        s,
        n,
    )
    .execute(&mut **tx)
    .await
    .map_err(db_error)?;
    // A checkpoint of a stream with no entry would never be found again: refused.
    (moved.rows_affected() == 1)
        .then_some(())
        .ok_or(StoreError::NotFound)
}

async fn insert_key(tx: &mut Tx, k: &LedgerKey) -> Result<(), StoreError> {
    let (id, introduced, retired) = (
        k.key_id.as_str(),
        col(k.introduced_seq),
        k.retired_seq.map(col),
    );
    sqlx::query!(
        "INSERT INTO ledger_keys (key_id, alg, purpose, public_key, introduced_seq, retired_seq)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        id,
        k.alg,
        k.purpose,
        k.public_key,
        introduced,
        retired,
    )
    .execute(&mut **tx)
    .await
    .map_err(constraint("ledger_keys_pkey"))?;
    Ok(())
}

pub(super) async fn append_batch(
    db: &SqliteDb,
    b: &AppendBatch,
) -> Result<AppendOutcome, StoreError> {
    let mut tx = begin(db).await?;
    let mut out = AppendOutcome::default();
    for (e, source) in &b.entries {
        if let Some(r) = source
            && stored_source(&mut tx, r).await?
        {
            out.skipped.push(r.clone());
            continue;
        }
        insert(&mut tx, e, source.as_ref()).await?;
        out.appended = out.appended.saturating_add(1);
    }
    for (uid, at) in &b.ocsf_seen {
        let at = at.as_millis();
        sqlx::query!(
            "INSERT INTO ocsf_seen (metadata_uid, seen_ms) VALUES (?1, ?2)
             ON CONFLICT (metadata_uid) DO UPDATE SET seen_ms = excluded.seen_ms",
            uid,
            at,
        )
        .execute(&mut *tx)
        .await
        .map_err(db_error)?;
    }
    for c in &b.checkpoints {
        insert_checkpoint(&mut tx, c).await?;
    }
    for k in &b.keys {
        insert_key(&mut tx, k).await?;
    }
    tx.commit().await.map_err(db_error)?;
    Ok(out)
}

/// Deletes entries `first_seq..=to` of `s` and appends `purge` at the head, in one transaction
/// (design/04 §3.8). `to` must be below the head, at or above `first_seq`, and covered by a
/// stored checkpoint.
pub(super) async fn purge_prefix(
    db: &SqliteDb,
    s: &StreamId,
    to: Seq,
    purge: &SealedEntry,
) -> Result<u64, StoreError> {
    let mut tx = begin(db).await?;
    let (name, last) = (s.as_str(), col(to));
    let row = sqlx::query!(
        "SELECT first_seq, head_seq FROM streams WHERE stream_id = ?1",
        name
    )
    .fetch_optional(&mut *tx)
    .await
    .map_err(db_error)?
    .ok_or(StoreError::NotFound)?;
    let covered = sqlx::query_scalar!(
        "SELECT seq FROM checkpoints WHERE stream_id = ?1 AND seq >= ?2 LIMIT 1",
        name,
        last,
    )
    .fetch_optional(&mut *tx)
    .await
    .map_err(db_error)?;
    if last >= row.head_seq || last < row.first_seq || covered.is_none() {
        return Err(StoreError::Constraint("purge_boundary"));
    }
    if &purge.core.stream_id != s {
        return Err(StoreError::Constraint("entries_gapless"));
    }
    insert(&mut tx, purge, None).await?;
    sqlx::query!("UPDATE ledger_meta SET value = '1' WHERE key = 'purge_in_progress'")
        .execute(&mut *tx)
        .await
        .map_err(db_error)?;
    let deleted = sqlx::query!(
        "DELETE FROM entries WHERE stream_id = ?1 AND seq >= ?2 AND seq <= ?3",
        name,
        row.first_seq,
        last,
    )
    .execute(&mut *tx)
    .await
    .map_err(db_error)?
    .rows_affected();
    let first = last.saturating_add(1);
    sqlx::query!("UPDATE ledger_meta SET value = '0' WHERE key = 'purge_in_progress'")
        .execute(&mut *tx)
        .await
        .map_err(db_error)?;
    sqlx::query!(
        "UPDATE streams SET first_seq = ?2 WHERE stream_id = ?1",
        name,
        first
    )
    .execute(&mut *tx)
    .await
    .map_err(db_error)?;
    tx.commit().await.map_err(db_error)?;
    Ok(deleted)
}
