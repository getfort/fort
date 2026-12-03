//! Rows of `ledger.db` and the column conversions the ledger modules share. A stored value that
//! fails its `fort-core` validation is `StoreError::Corrupt`.

use fort_core::ledger::{EntryCore, Hash32, SealedEntry, Seq, StreamId, StreamRef};
use serde_json::Value;

use super::super::pool::driver_error;
use crate::error::StoreError;
use crate::types::TimestampMs;

/// A driver failure, logged without the statement's values (SEC-002).
#[allow(
    clippy::needless_pass_by_value,
    reason = "the `map_err` adapter of every statement"
)]
pub(super) fn db_error(err: sqlx::Error) -> StoreError {
    let mapped = driver_error(&err);
    tracing::warn!(error = ?mapped, "ledger.db statement failed");
    mapped
}

/// A write that a primary or unique key rejected is `Constraint(name)`; anything else (a CHECK
/// too) maps as [`db_error`].
pub(super) fn constraint(name: &'static str) -> impl Fn(sqlx::Error) -> StoreError {
    move |err| match &err {
        // SQLITE_CONSTRAINT_PRIMARYKEY, SQLITE_CONSTRAINT_UNIQUE
        sqlx::Error::Database(e) if e.code().is_some_and(|c| matches!(&*c, "1555" | "2067")) => {
            StoreError::Constraint(name)
        }
        _ => db_error(err),
    }
}

pub(super) fn hash32(bytes: &[u8]) -> Result<Hash32, StoreError> {
    <[u8; 32]>::try_from(bytes)
        .map(Hash32::from_bytes)
        .map_err(|_| StoreError::Corrupt)
}

pub(super) fn seq(n: i64) -> Result<Seq, StoreError> {
    u64::try_from(n)
        .ok()
        .and_then(|n| Seq::new(n).ok())
        .ok_or(StoreError::Corrupt)
}

/// A `Seq` as its column value (always within `2^53 - 1`).
pub(super) fn col(s: Seq) -> i64 {
    i64::try_from(s.get()).unwrap_or(i64::MAX)
}

pub(super) fn stream_id(s: &str) -> Result<StreamId, StoreError> {
    StreamId::new(s).map_err(|_| StoreError::Corrupt)
}

pub(super) const fn ts(ms: i64) -> TimestampMs {
    TimestampMs::from_millis(ms)
}

/// A stored entry: its bytes must still be a canonical, valid entry (LED-009).
pub(super) fn entry(jcs: Vec<u8>, hash: &[u8]) -> Result<SealedEntry, StoreError> {
    let core = EntryCore::from_jcs(&jcs).map_err(|_| StoreError::Corrupt)?;
    Ok(SealedEntry {
        core,
        jcs,
        hash: hash32(hash)?,
    })
}

/// `streams.kind` and `streams.entity_id` of a stream.
pub(super) fn stream_kind(s: &StreamId) -> (&'static str, Option<String>) {
    match StreamRef::from(s) {
        StreamRef::System => ("system", None),
        StreamRef::Gateway => ("gateway", None),
        StreamRef::Agent(id) => ("agent", Some(id.to_string())),
        StreamRef::Tools(id) => ("tools", Some(id.to_string())),
    }
}

/// The denormalised query columns of `entries`, derived from the entry's own bytes at insert
/// (design/15 §2.3; design/04 §2.3, R59).
#[derive(Debug, Default)]
pub(super) struct Derived {
    pub approval_id: Option<String>,
    pub reason_code: Option<String>,
    pub call_hash: Option<Vec<u8>>,
    pub ocsf_class_uid: Option<i64>,
    pub provider: Option<String>,
}

pub(super) fn derived(e: &SealedEntry) -> Derived {
    let Ok(v) = serde_json::from_slice::<Value>(&e.jcs) else {
        return Derived::default();
    };
    let text = |p: &str| v.pointer(p).and_then(Value::as_str).map(str::to_owned);
    // `decision.call_hash`, else the first `tools/call` item's (a batch is found by its first).
    let item_call = v
        .pointer("/payload/items")
        .and_then(Value::as_array)
        .and_then(|items| {
            items
                .iter()
                .find(|i| i.get("method").and_then(Value::as_str) == Some("tools/call"))
                .and_then(|i| i.get("call_hash")?.as_str())
        });
    let call = v
        .pointer("/decision/call_hash")
        .and_then(Value::as_str)
        .or(item_call)
        .and_then(|h| h.parse::<Hash32>().ok());
    let ocsf = v.get("kind").and_then(Value::as_str) == Some("ocsf");
    Derived {
        approval_id: text("/decision/approval_ids/0").or_else(|| text("/payload/approval_id")),
        reason_code: text("/decision/reason_code"),
        call_hash: call.map(|h| h.as_bytes().to_vec()),
        ocsf_class_uid: ocsf
            .then(|| v.pointer("/payload/class_uid").and_then(Value::as_i64))
            .flatten(),
        provider: ocsf.then(|| text("/payload/summary/provider")).flatten(),
    }
}
