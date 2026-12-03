//! The one-time backfill of `applies.authorised_by` (SPA-626, APR-003), run by
//! [`crate::sqlite::migrate`] on every start of `state.db` once its migrations are current,
//! before anything is served.
//!
//! Migration 0012 adds the column empty. Since the apply step-up landed, an apply's envelope
//! (`diff_json`, version 1) has carried the proof's evidence, `authorised_by`, from the moment it
//! was staged, and nothing rewrites `diff_json` afterwards. So every committed apply that a human
//! authorised already names its pre-approver. The backfill copies it into the column, so that
//! the APR-003 bars hold for applies committed before the upgrade too. JSON is read in Rust
//! (design/15 §2.1.4): SQL JSON functions are not portable.
//!
//! The rule, as fort-api's `Envelope::of` reads the same envelope (coordinator decision on #408,
//! ENF-011):
//! - an envelope of another version, or a version-1 envelope with no `authorised_by` key (or a
//!   JSON `null` there), recorded no pre-approver: the column stays NULL;
//! - a version-1 envelope that is not JSON, or whose `authorised_by` is present but does not
//!   read as one, is `Corrupt`. The error log names the apply id, never the envelope. Nothing is
//!   written and no marker either, so fortd does not start: a row that recorded a pre-approver
//!   is never read as naming none.
//!
//! One transaction reads the marker, fills the rows and writes the marker, so a crash or a
//! failure leaves neither and the next start does it all again. Applies committed later get the
//! column from their own commit, so once the marker exists nothing is read again.

use fort_core::PrincipalId;
use fort_core::ledger::payload::AuthorisedBy;

use super::super::approvals::rows::{Tx, begin, commit, constraint, db_error};
use super::super::pool::SqliteDb;
use crate::error::StoreError;
use crate::types::{MetaKey, TimestampMs};

/// The envelope version whose `authorised_by` this reads (fort-api's `Envelope::VERSION`).
const ENVELOPE_V1: i64 = 1;

/// Fills `applies.authorised_by` from each committed apply's envelope, once per database.
pub(in crate::sqlite) async fn authorised_by(
    db: &SqliteDb,
    now: TimestampMs,
) -> Result<(), StoreError> {
    let key = MetaKey::AppliesAuthorisedByBackfilled.as_str();
    let mut tx = begin(db).await?;
    let done = sqlx::query_scalar!("SELECT value FROM schema_meta WHERE key = ?1", key)
        .fetch_optional(&mut *tx)
        .await
        .map_err(db_error)?;
    if done.is_some() {
        return commit(tx).await;
    }
    let filled = fill(&mut tx).await?;
    let at = now.as_millis().to_string();
    sqlx::query!(
        "INSERT INTO schema_meta (key, value) VALUES (?1, ?2) ON CONFLICT (key) DO NOTHING",
        key,
        at
    )
    .execute(&mut *tx)
    .await
    .map_err(constraint("schema_meta"))?;
    commit(tx).await?;
    tracing::info!(filled, "applies.authorised_by backfilled");
    Ok(())
}

/// Fills the column of every committed apply whose envelope records a pre-approver; returns
/// how many. An unreadable one fails the whole transaction.
async fn fill(tx: &mut Tx) -> Result<usize, StoreError> {
    let rows = sqlx::query!(
        "SELECT id, diff_version, diff_json FROM applies
         WHERE state = 'committed' AND authorised_by IS NULL"
    )
    .fetch_all(&mut **tx)
    .await
    .map_err(db_error)?;
    let mut filled = 0_usize;
    for row in rows {
        let found = preapprover(row.diff_version, &row.diff_json).inspect_err(|_| {
            tracing::error!(
                apply_id = %row.id,
                "an apply's stored envelope names a pre-approver that cannot be read"
            );
        })?;
        let Some(by) = found.map(|p| p.to_string()) else {
            continue;
        };
        sqlx::query!(
            "UPDATE applies SET authorised_by = ?1 WHERE id = ?2 AND authorised_by IS NULL",
            by,
            row.id
        )
        .execute(&mut **tx)
        .await
        .map_err(db_error)?;
        filled += 1;
    }
    Ok(filled)
}

/// The pre-approver a stored envelope records, read as fort-api's `Envelope::of` reads it.
fn preapprover(version: i64, envelope: &str) -> Result<Option<PrincipalId>, StoreError> {
    if version != ENVELOPE_V1 {
        return Ok(None);
    }
    let mut v: serde_json::Value =
        serde_json::from_str(envelope).map_err(|_| StoreError::Corrupt)?;
    match v.get_mut("authorised_by").map(serde_json::Value::take) {
        None | Some(serde_json::Value::Null) => Ok(None),
        Some(value) => serde_json::from_value::<AuthorisedBy>(value)
            .map(|by| Some(by.principal))
            .map_err(|_| StoreError::Corrupt),
    }
}
