//! One (stream, kind) slice of `LedgerRepo::query`: a static keyset statement per index and
//! direction (ARC-010). A filter that is set is written as a plain equality so SQLite seeks
//! that filter's index; the others stay `(?n IS NULL OR col = ?n)`. SQLite seeks on the
//! `ts_ms` bounds `?3`/`?4` only, so they carry the keyset's timestamp too ([`seek_bounds`]):
//! a later page starts at its cursor instead of at `from`.

use sqlx::{Sqlite, Transaction};

use super::rows::{col, db_error};
use crate::error::StoreError;
use crate::types::{EntryQuery, TimestampMs};

/// A row's position.
pub(super) struct Row {
    pub ts_ms: i64,
    pub stream_id: String,
    pub seq: i64,
}

/// The index a slice seeks, from its most selective filter that is set.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Index {
    /// `entries_call`.
    Call,
    /// `entries_approval`.
    Approval,
    /// `entries_stream_ts`.
    Stream,
    /// `entries_reason`.
    Reason,
    /// `entries_class`.
    Class,
    /// `entries_ts`.
    Time,
}

fn index(q: &EntryQuery, stream: Option<&str>) -> Index {
    if q.call_hash.is_some() {
        Index::Call
    } else if q.approval_id.is_some() {
        Index::Approval
    } else if stream.is_some() {
        Index::Stream
    } else if q.reason_code.is_some() {
        Index::Reason
    } else if q.ocsf_class_uid.is_some() {
        Index::Class
    } else {
        Index::Time
    }
}

/// The `ts_ms` range `[?3, ?4)` a slice seeks: `from`/`to` narrowed by the cursor's timestamp.
/// Rows after the cursor (ascending) are at or after it, rows before it (descending) at or
/// before it; the row-value keyset still breaks ties within that timestamp.
fn seek_bounds(from: i64, to: i64, cursor: i64, descending: bool) -> (i64, i64) {
    if descending {
        (from, to.min(cursor.saturating_add(1)))
    } else {
        (from.max(cursor), to)
    }
}

/// Every statement's binds, in `?1`…`?14` order.
struct Binds<'a> {
    stream: Option<&'a str>,
    kind: Option<&'a str>,
    from: i64,
    to: i64,
    from_seq: Option<i64>,
    reason: Option<String>,
    approval: Option<String>,
    call: Option<Vec<u8>>,
    class: Option<i64>,
    provider: Option<&'a str>,
    a_ts: i64,
    a_stream: String,
    a_seq: i64,
    limit: i64,
}

/// At most `limit` rows of the (stream, kind) slice after `after`.
#[allow(
    clippy::too_many_lines,
    reason = "twelve static statements: one per index and direction"
)]
pub(super) async fn slice(
    tx: &mut Transaction<'static, Sqlite>,
    q: &EntryQuery,
    stream: Option<&str>,
    kind: Option<&str>,
    after: Option<&(i64, String, i64)>,
    limit: i64,
) -> Result<Vec<Row>, StoreError> {
    // No token: a position before (ascending) or after (descending) every stored row.
    let edge = if q.descending { i64::MAX } else { i64::MIN };
    let (a_ts, a_stream, a_seq) = after.map_or((edge, String::new(), edge), Clone::clone);
    let (from, to) = seek_bounds(
        q.from.map_or(i64::MIN, TimestampMs::as_millis),
        q.to.map_or(i64::MAX, TimestampMs::as_millis),
        a_ts,
        q.descending,
    );
    let b = Binds {
        stream,
        kind,
        from,
        to,
        from_seq: q.from_seq.map(col),
        reason: q.reason_code.as_ref().map(|r| r.as_str().to_owned()),
        approval: q.approval_id.map(|a| a.to_string()),
        call: q.call_hash.map(|h| h.as_bytes().to_vec()),
        class: q.ocsf_class_uid.map(i64::from),
        provider: q.provider.as_deref(),
        a_ts,
        a_stream,
        a_seq,
        limit,
    };
    let rows = match (index(q, stream), q.descending) {
        (Index::Call, false) => {
            sqlx::query_as!(
                Row,
                "SELECT ts_ms, stream_id, seq FROM entries
                 WHERE (?1 IS NULL OR stream_id = ?1) AND (?2 IS NULL OR kind = ?2)
                   AND ts_ms >= ?3 AND ts_ms < ?4
                   AND (?5 IS NULL OR seq >= ?5) AND (?6 IS NULL OR reason_code = ?6)
                   AND (?7 IS NULL OR approval_id = ?7) AND call_hash = ?8
                   AND (?9 IS NULL OR ocsf_class_uid = ?9) AND (?10 IS NULL OR provider = ?10)
                   AND (ts_ms, stream_id, seq) > (?11, ?12, ?13)
                 ORDER BY ts_ms, stream_id, seq LIMIT ?14",
                b.stream,
                b.kind,
                b.from,
                b.to,
                b.from_seq,
                b.reason,
                b.approval,
                b.call,
                b.class,
                b.provider,
                b.a_ts,
                b.a_stream,
                b.a_seq,
                b.limit,
            )
            .fetch_all(&mut **tx)
            .await
        }
        (Index::Call, true) => {
            sqlx::query_as!(
                Row,
                "SELECT ts_ms, stream_id, seq FROM entries
                 WHERE (?1 IS NULL OR stream_id = ?1) AND (?2 IS NULL OR kind = ?2)
                   AND ts_ms >= ?3 AND ts_ms < ?4
                   AND (?5 IS NULL OR seq >= ?5) AND (?6 IS NULL OR reason_code = ?6)
                   AND (?7 IS NULL OR approval_id = ?7) AND call_hash = ?8
                   AND (?9 IS NULL OR ocsf_class_uid = ?9) AND (?10 IS NULL OR provider = ?10)
                   AND (ts_ms, stream_id, seq) < (?11, ?12, ?13)
                 ORDER BY ts_ms DESC, stream_id DESC, seq DESC LIMIT ?14",
                b.stream,
                b.kind,
                b.from,
                b.to,
                b.from_seq,
                b.reason,
                b.approval,
                b.call,
                b.class,
                b.provider,
                b.a_ts,
                b.a_stream,
                b.a_seq,
                b.limit,
            )
            .fetch_all(&mut **tx)
            .await
        }
        (Index::Approval, false) => {
            sqlx::query_as!(
                Row,
                "SELECT ts_ms, stream_id, seq FROM entries
                 WHERE (?1 IS NULL OR stream_id = ?1) AND (?2 IS NULL OR kind = ?2)
                   AND ts_ms >= ?3 AND ts_ms < ?4
                   AND (?5 IS NULL OR seq >= ?5) AND (?6 IS NULL OR reason_code = ?6)
                   AND approval_id = ?7 AND (?8 IS NULL OR call_hash = ?8)
                   AND (?9 IS NULL OR ocsf_class_uid = ?9) AND (?10 IS NULL OR provider = ?10)
                   AND (ts_ms, stream_id, seq) > (?11, ?12, ?13)
                 ORDER BY ts_ms, stream_id, seq LIMIT ?14",
                b.stream,
                b.kind,
                b.from,
                b.to,
                b.from_seq,
                b.reason,
                b.approval,
                b.call,
                b.class,
                b.provider,
                b.a_ts,
                b.a_stream,
                b.a_seq,
                b.limit,
            )
            .fetch_all(&mut **tx)
            .await
        }
        (Index::Approval, true) => {
            sqlx::query_as!(
                Row,
                "SELECT ts_ms, stream_id, seq FROM entries
                 WHERE (?1 IS NULL OR stream_id = ?1) AND (?2 IS NULL OR kind = ?2)
                   AND ts_ms >= ?3 AND ts_ms < ?4
                   AND (?5 IS NULL OR seq >= ?5) AND (?6 IS NULL OR reason_code = ?6)
                   AND approval_id = ?7 AND (?8 IS NULL OR call_hash = ?8)
                   AND (?9 IS NULL OR ocsf_class_uid = ?9) AND (?10 IS NULL OR provider = ?10)
                   AND (ts_ms, stream_id, seq) < (?11, ?12, ?13)
                 ORDER BY ts_ms DESC, stream_id DESC, seq DESC LIMIT ?14",
                b.stream,
                b.kind,
                b.from,
                b.to,
                b.from_seq,
                b.reason,
                b.approval,
                b.call,
                b.class,
                b.provider,
                b.a_ts,
                b.a_stream,
                b.a_seq,
                b.limit,
            )
            .fetch_all(&mut **tx)
            .await
        }
        (Index::Stream, false) => {
            sqlx::query_as!(
                Row,
                "SELECT ts_ms, stream_id, seq FROM entries
                 WHERE stream_id = ?1 AND (?2 IS NULL OR kind = ?2)
                   AND ts_ms >= ?3 AND ts_ms < ?4
                   AND (?5 IS NULL OR seq >= ?5) AND (?6 IS NULL OR reason_code = ?6)
                   AND (?7 IS NULL OR approval_id = ?7) AND (?8 IS NULL OR call_hash = ?8)
                   AND (?9 IS NULL OR ocsf_class_uid = ?9) AND (?10 IS NULL OR provider = ?10)
                   AND (ts_ms, stream_id, seq) > (?11, ?12, ?13)
                 ORDER BY ts_ms, stream_id, seq LIMIT ?14",
                b.stream,
                b.kind,
                b.from,
                b.to,
                b.from_seq,
                b.reason,
                b.approval,
                b.call,
                b.class,
                b.provider,
                b.a_ts,
                b.a_stream,
                b.a_seq,
                b.limit,
            )
            .fetch_all(&mut **tx)
            .await
        }
        (Index::Stream, true) => {
            sqlx::query_as!(
                Row,
                "SELECT ts_ms, stream_id, seq FROM entries
                 WHERE stream_id = ?1 AND (?2 IS NULL OR kind = ?2)
                   AND ts_ms >= ?3 AND ts_ms < ?4
                   AND (?5 IS NULL OR seq >= ?5) AND (?6 IS NULL OR reason_code = ?6)
                   AND (?7 IS NULL OR approval_id = ?7) AND (?8 IS NULL OR call_hash = ?8)
                   AND (?9 IS NULL OR ocsf_class_uid = ?9) AND (?10 IS NULL OR provider = ?10)
                   AND (ts_ms, stream_id, seq) < (?11, ?12, ?13)
                 ORDER BY ts_ms DESC, stream_id DESC, seq DESC LIMIT ?14",
                b.stream,
                b.kind,
                b.from,
                b.to,
                b.from_seq,
                b.reason,
                b.approval,
                b.call,
                b.class,
                b.provider,
                b.a_ts,
                b.a_stream,
                b.a_seq,
                b.limit,
            )
            .fetch_all(&mut **tx)
            .await
        }
        (Index::Reason, false) => {
            sqlx::query_as!(
                Row,
                "SELECT ts_ms, stream_id, seq FROM entries
                 WHERE (?1 IS NULL OR stream_id = ?1) AND (?2 IS NULL OR kind = ?2)
                   AND ts_ms >= ?3 AND ts_ms < ?4
                   AND (?5 IS NULL OR seq >= ?5) AND reason_code = ?6
                   AND (?7 IS NULL OR approval_id = ?7) AND (?8 IS NULL OR call_hash = ?8)
                   AND (?9 IS NULL OR ocsf_class_uid = ?9) AND (?10 IS NULL OR provider = ?10)
                   AND (ts_ms, stream_id, seq) > (?11, ?12, ?13)
                 ORDER BY ts_ms, stream_id, seq LIMIT ?14",
                b.stream,
                b.kind,
                b.from,
                b.to,
                b.from_seq,
                b.reason,
                b.approval,
                b.call,
                b.class,
                b.provider,
                b.a_ts,
                b.a_stream,
                b.a_seq,
                b.limit,
            )
            .fetch_all(&mut **tx)
            .await
        }
        (Index::Reason, true) => {
            sqlx::query_as!(
                Row,
                "SELECT ts_ms, stream_id, seq FROM entries
                 WHERE (?1 IS NULL OR stream_id = ?1) AND (?2 IS NULL OR kind = ?2)
                   AND ts_ms >= ?3 AND ts_ms < ?4
                   AND (?5 IS NULL OR seq >= ?5) AND reason_code = ?6
                   AND (?7 IS NULL OR approval_id = ?7) AND (?8 IS NULL OR call_hash = ?8)
                   AND (?9 IS NULL OR ocsf_class_uid = ?9) AND (?10 IS NULL OR provider = ?10)
                   AND (ts_ms, stream_id, seq) < (?11, ?12, ?13)
                 ORDER BY ts_ms DESC, stream_id DESC, seq DESC LIMIT ?14",
                b.stream,
                b.kind,
                b.from,
                b.to,
                b.from_seq,
                b.reason,
                b.approval,
                b.call,
                b.class,
                b.provider,
                b.a_ts,
                b.a_stream,
                b.a_seq,
                b.limit,
            )
            .fetch_all(&mut **tx)
            .await
        }
        (Index::Class, false) => {
            sqlx::query_as!(
                Row,
                "SELECT ts_ms, stream_id, seq FROM entries
                 WHERE (?1 IS NULL OR stream_id = ?1) AND (?2 IS NULL OR kind = ?2)
                   AND ts_ms >= ?3 AND ts_ms < ?4
                   AND (?5 IS NULL OR seq >= ?5) AND (?6 IS NULL OR reason_code = ?6)
                   AND (?7 IS NULL OR approval_id = ?7) AND (?8 IS NULL OR call_hash = ?8)
                   AND ocsf_class_uid = ?9 AND (?10 IS NULL OR provider = ?10)
                   AND (ts_ms, stream_id, seq) > (?11, ?12, ?13)
                 ORDER BY ts_ms, stream_id, seq LIMIT ?14",
                b.stream,
                b.kind,
                b.from,
                b.to,
                b.from_seq,
                b.reason,
                b.approval,
                b.call,
                b.class,
                b.provider,
                b.a_ts,
                b.a_stream,
                b.a_seq,
                b.limit,
            )
            .fetch_all(&mut **tx)
            .await
        }
        (Index::Class, true) => {
            sqlx::query_as!(
                Row,
                "SELECT ts_ms, stream_id, seq FROM entries
                 WHERE (?1 IS NULL OR stream_id = ?1) AND (?2 IS NULL OR kind = ?2)
                   AND ts_ms >= ?3 AND ts_ms < ?4
                   AND (?5 IS NULL OR seq >= ?5) AND (?6 IS NULL OR reason_code = ?6)
                   AND (?7 IS NULL OR approval_id = ?7) AND (?8 IS NULL OR call_hash = ?8)
                   AND ocsf_class_uid = ?9 AND (?10 IS NULL OR provider = ?10)
                   AND (ts_ms, stream_id, seq) < (?11, ?12, ?13)
                 ORDER BY ts_ms DESC, stream_id DESC, seq DESC LIMIT ?14",
                b.stream,
                b.kind,
                b.from,
                b.to,
                b.from_seq,
                b.reason,
                b.approval,
                b.call,
                b.class,
                b.provider,
                b.a_ts,
                b.a_stream,
                b.a_seq,
                b.limit,
            )
            .fetch_all(&mut **tx)
            .await
        }
        (Index::Time, false) => {
            sqlx::query_as!(
                Row,
                "SELECT ts_ms, stream_id, seq FROM entries
                 WHERE (?1 IS NULL OR stream_id = ?1) AND (?2 IS NULL OR kind = ?2)
                   AND ts_ms >= ?3 AND ts_ms < ?4
                   AND (?5 IS NULL OR seq >= ?5) AND (?6 IS NULL OR reason_code = ?6)
                   AND (?7 IS NULL OR approval_id = ?7) AND (?8 IS NULL OR call_hash = ?8)
                   AND (?9 IS NULL OR ocsf_class_uid = ?9) AND (?10 IS NULL OR provider = ?10)
                   AND (ts_ms, stream_id, seq) > (?11, ?12, ?13)
                 ORDER BY ts_ms, stream_id, seq LIMIT ?14",
                b.stream,
                b.kind,
                b.from,
                b.to,
                b.from_seq,
                b.reason,
                b.approval,
                b.call,
                b.class,
                b.provider,
                b.a_ts,
                b.a_stream,
                b.a_seq,
                b.limit,
            )
            .fetch_all(&mut **tx)
            .await
        }
        (Index::Time, true) => {
            sqlx::query_as!(
                Row,
                "SELECT ts_ms, stream_id, seq FROM entries
                 WHERE (?1 IS NULL OR stream_id = ?1) AND (?2 IS NULL OR kind = ?2)
                   AND ts_ms >= ?3 AND ts_ms < ?4
                   AND (?5 IS NULL OR seq >= ?5) AND (?6 IS NULL OR reason_code = ?6)
                   AND (?7 IS NULL OR approval_id = ?7) AND (?8 IS NULL OR call_hash = ?8)
                   AND (?9 IS NULL OR ocsf_class_uid = ?9) AND (?10 IS NULL OR provider = ?10)
                   AND (ts_ms, stream_id, seq) < (?11, ?12, ?13)
                 ORDER BY ts_ms DESC, stream_id DESC, seq DESC LIMIT ?14",
                b.stream,
                b.kind,
                b.from,
                b.to,
                b.from_seq,
                b.reason,
                b.approval,
                b.call,
                b.class,
                b.provider,
                b.a_ts,
                b.a_stream,
                b.a_seq,
                b.limit,
            )
            .fetch_all(&mut **tx)
            .await
        }
    };
    rows.map_err(db_error)
}

#[cfg(test)]
#[path = "slice_tests.rs"]
mod tests;
