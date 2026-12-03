//! `LedgerRepo::query` (design/04 §2.9, §3.11). Repository SQL is static (ARC-010) and binds no
//! lists, so one keyset query runs per (stream × kind) of the request, each limited to the
//! page and seeking the index of its most selective filter ([`slice`]); positions merge in
//! `(ts, stream, seq)` order, then the kept rows' bodies are read, all in one read transaction.

use std::collections::BTreeSet;

use super::super::pool::SqliteDb;
use super::read;
use super::rows::{db_error, seq, stream_id};
use super::slice::{Row, slice};
use crate::error::StoreError;
use crate::types::{EntryPage, EntryQuery, MAX_ENTRY_PAGE, PageToken};

/// `EntryQuery::limit` when the caller leaves it 0.
const DEFAULT_ENTRY_PAGE: u32 = 100;

/// `<ts>.<seq>.<stream>`: the position after which the next page starts.
fn token(r: &Row) -> PageToken {
    PageToken::from_wire(format!("{}.{}.{}", r.ts_ms, r.seq, r.stream_id))
}

fn position(t: &PageToken) -> Result<(i64, String, i64), StoreError> {
    let bad = StoreError::Constraint("page_token");
    let mut parts = t.as_str().splitn(3, '.');
    let (Some(ts), Some(seq), Some(stream)) = (parts.next(), parts.next(), parts.next()) else {
        return Err(bad);
    };
    match (ts.parse(), seq.parse()) {
        (Ok(ts), Ok(seq)) if !stream.is_empty() => Ok((ts, stream.to_owned(), seq)),
        _ => Err(bad),
    }
}

pub(super) async fn query(db: &SqliteDb, q: &EntryQuery) -> Result<EntryPage, StoreError> {
    if q.from_seq.is_some() && q.streams.as_ref().is_none_or(|s| s.len() != 1) {
        return Err(StoreError::Constraint("from_seq"));
    }
    let after = q.after.as_ref().map(position).transpose()?;
    let limit = match q.limit {
        0 => DEFAULT_ENTRY_PAGE,
        n => n.min(MAX_ENTRY_PAGE),
    };
    let take = usize::try_from(limit).unwrap_or(usize::MAX);
    // Sets: a stream or kind listed twice is one filter (each entry is returned once).
    let streams: BTreeSet<Option<&str>> = match &q.streams {
        None => [None].into(),
        Some(s) => s.iter().map(|s| Some(s.as_str())).collect(),
    };
    let kinds: BTreeSet<Option<&str>> = if q.kinds.is_empty() {
        [None].into()
    } else {
        q.kinds.iter().map(|k| Some(k.as_str())).collect()
    };
    let mut tx = db.reader().begin().await.map_err(db_error)?;
    let mut rows = Vec::new();
    for s in &streams {
        for k in &kinds {
            rows.extend(slice(&mut tx, q, *s, *k, after.as_ref(), i64::from(limit) + 1).await?);
        }
    }
    rows.sort_by(|a, b| (a.ts_ms, &a.stream_id, a.seq).cmp(&(b.ts_ms, &b.stream_id, b.seq)));
    if q.descending {
        rows.reverse();
    }
    let next = (rows.len() > take)
        .then(|| rows.get(take - 1).map(token))
        .flatten();
    rows.truncate(take);
    let mut entries = Vec::with_capacity(rows.len());
    for r in &rows {
        let (s, n) = (stream_id(&r.stream_id)?, seq(r.seq)?);
        let mut one = read::range(&mut *tx, &s, n, n).await?;
        entries.push(one.pop().ok_or(StoreError::Corrupt)?);
    }
    Ok(EntryPage { entries, next })
}
