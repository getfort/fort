//! Reads shared by the repository (reader pool) and the export snapshot (one read
//! transaction): any `sqlx` executor runs them.

use fort_core::OrgId;
use fort_core::ledger::{KeyId, SealedEntry, Seq, StreamId};
use sqlx::{Executor, Sqlite};

use super::rows::{col, db_error, entry, hash32, seq, stream_id, ts};
use crate::error::StoreError;
use crate::types::{Checkpoint, LedgerKey, StreamHead, StreamSummary};

fn key_id(s: &str) -> Result<KeyId, StoreError> {
    KeyId::new(s).map_err(|_| StoreError::Corrupt)
}

pub(super) async fn streams<'e, E: Executor<'e, Database = Sqlite>>(
    ex: E,
) -> Result<Vec<StreamSummary>, StoreError> {
    let rows = sqlx::query!(
        "SELECT stream_id, org_id, first_seq, head_seq, head_hash, head_ts_ms,
           last_checkpoint_seq, created_ts_ms FROM streams ORDER BY stream_id"
    )
    .fetch_all(ex)
    .await
    .map_err(db_error)?;
    rows.into_iter()
        .map(|r| {
            let id = stream_id(&r.stream_id)?;
            Ok(StreamSummary {
                org_id: r.org_id.parse::<OrgId>().map_err(|_| StoreError::Corrupt)?,
                first_seq: seq(r.first_seq)?,
                head: StreamHead {
                    stream_id: id.clone(),
                    seq: (r.head_seq > 0).then(|| seq(r.head_seq)).transpose()?,
                    hash: hash32(&r.head_hash)?,
                    ts: ts(r.head_ts_ms),
                },
                stream_id: id,
                last_checkpoint_seq: (r.last_checkpoint_seq > 0)
                    .then(|| seq(r.last_checkpoint_seq))
                    .transpose()?,
                created_ts: ts(r.created_ts_ms),
            })
        })
        .collect()
}

pub(super) async fn range<'e, E: Executor<'e, Database = Sqlite>>(
    ex: E,
    s: &StreamId,
    from: Seq,
    to: Seq,
) -> Result<Vec<SealedEntry>, StoreError> {
    let (name, from, to) = (s.as_str(), col(from), col(to));
    let rows = sqlx::query!(
        "SELECT entry_jcs, hash FROM entries WHERE stream_id = ?1 AND seq >= ?2 AND seq <= ?3
         ORDER BY seq",
        name,
        from,
        to,
    )
    .fetch_all(ex)
    .await
    .map_err(db_error)?;
    rows.into_iter()
        .map(|r| entry(r.entry_jcs, &r.hash))
        .collect()
}

pub(super) async fn checkpoints<'e, E: Executor<'e, Database = Sqlite>>(
    ex: E,
    s: &StreamId,
    from: Seq,
    to: Seq,
) -> Result<Vec<Checkpoint>, StoreError> {
    let (name, from, to) = (s.as_str(), col(from), col(to));
    let rows = sqlx::query!(
        "SELECT stream_id, seq, head_hash, checkpoint_jcs, signature, key_id, ts_ms FROM checkpoints
         WHERE stream_id = ?1 AND seq >= ?2 AND seq <= ?3 ORDER BY seq",
        name, from, to,
    )
    .fetch_all(ex)
    .await
    .map_err(db_error)?;
    rows.into_iter()
        .map(|r| {
            Ok(Checkpoint {
                stream_id: stream_id(&r.stream_id)?,
                seq: seq(r.seq)?,
                head_hash: hash32(&r.head_hash)?,
                checkpoint_jcs: r.checkpoint_jcs,
                signature: r.signature,
                key_id: key_id(&r.key_id)?,
                ts: ts(r.ts_ms),
            })
        })
        .collect()
}

pub(super) async fn keys<'e, E: Executor<'e, Database = Sqlite>>(
    ex: E,
) -> Result<Vec<LedgerKey>, StoreError> {
    let rows = sqlx::query!(
        "SELECT key_id, alg, purpose, public_key, introduced_seq, retired_seq FROM ledger_keys
         ORDER BY introduced_seq, key_id"
    )
    .fetch_all(ex)
    .await
    .map_err(db_error)?;
    rows.into_iter()
        .map(|r| {
            Ok(LedgerKey {
                key_id: key_id(&r.key_id)?,
                alg: r.alg,
                purpose: r.purpose,
                public_key: r.public_key,
                introduced_seq: seq(r.introduced_seq)?,
                retired_seq: r.retired_seq.map(seq).transpose()?,
            })
        })
        .collect()
}

/// One stored stream's `(stream_id, min(seq), max(seq), count)`, from its own table's key.
type Span = (StreamId, Seq, Seq, u64);

fn span(id: &str, min: i64, max: i64, n: i64) -> Result<Span, StoreError> {
    let n = u64::try_from(n).map_err(|_| StoreError::Corrupt)?;
    Ok((stream_id(id)?, seq(min)?, seq(max)?, n))
}

/// Per stream, the span of the stored entries and of the stored checkpoints, whatever the
/// `streams` rows say (decision `M08i1-g2` on #198). Each `GROUP BY` reads only its table's
/// `(stream_id, seq)` key.
pub(super) async fn inventory(
    conn: &mut sqlx::SqliteConnection,
) -> Result<(Vec<Span>, Vec<Span>), StoreError> {
    let entries = sqlx::query!(
        "SELECT stream_id AS \"stream_id!\", min(seq) AS \"min!: i64\", max(seq) AS \"max!: i64\",
           count(*) AS \"n!: i64\" FROM entries GROUP BY stream_id ORDER BY stream_id"
    )
    .fetch_all(&mut *conn)
    .await
    .map_err(db_error)?;
    let entries = entries
        .iter()
        .map(|r| span(&r.stream_id, r.min, r.max, r.n));
    let entries = entries.collect::<Result<Vec<_>, _>>()?;
    let checkpoints = sqlx::query!(
        "SELECT stream_id AS \"stream_id!\", min(seq) AS \"min!: i64\", max(seq) AS \"max!: i64\",
           count(*) AS \"n!: i64\" FROM checkpoints GROUP BY stream_id ORDER BY stream_id"
    )
    .fetch_all(&mut *conn)
    .await
    .map_err(db_error)?;
    let checkpoints = checkpoints
        .iter()
        .map(|r| span(&r.stream_id, r.min, r.max, r.n));
    Ok((entries, checkpoints.collect::<Result<Vec<_>, _>>()?))
}
