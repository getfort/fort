//! `ApiRequestRepo` (design/15): reads, reservations, completion and expiry of the records
//! writes leave in `api_requests` (owner decision 1 on #166), and [`insert_request`], which a
//! write calls to record itself in its own transaction.

use async_trait::async_trait;
use fort_core::OrgId;
use fort_core::runtime::OpId;

use super::approvals::rows::{Tx, begin, commit, constraint, db_error, parse, ts};
use super::shells::SqliteStore;
use crate::error::StoreError;
use crate::repos::ApiRequestRepo;
use crate::types::{ApiRequest, PENDING, RequestKey, Reserve, TimestampMs};

struct Row {
    request_id: String,
    method: String,
    fingerprint: Vec<u8>,
    key_id: String,
    result_json: String,
    created_at: i64,
}

impl TryFrom<Row> for ApiRequest {
    type Error = StoreError;

    fn try_from(r: Row) -> Result<Self, StoreError> {
        Ok(Self {
            request_id: parse(&r.request_id)?,
            method: r.method,
            fingerprint: r.fingerprint.try_into().map_err(|_| StoreError::Corrupt)?,
            key_id: r.key_id,
            result_json: r.result_json,
            created_at: ts(r.created_at),
        })
    }
}

/// Whether `row` is `key`'s own: the same method, fingerprint and key id.
fn own(row: &ApiRequest, key: &RequestKey) -> bool {
    row.method == key.method && row.fingerprint == key.fingerprint && row.key_id == key.key_id
}

/// Deletes the row of `key`'s id committed before `since`, inside `tx`.
async fn delete_expired(
    tx: &mut Tx,
    org: &OrgId,
    key: &RequestKey,
    since: TimestampMs,
) -> Result<(), StoreError> {
    let (org, id, since) = (org.as_str(), key.request_id.to_string(), since.as_millis());
    sqlx::query!(
        "DELETE FROM api_requests WHERE org_id = ?1 AND request_id = ?2 AND created_at < ?3",
        org,
        id,
        since,
    )
    .execute(&mut **tx)
    .await
    .map_err(db_error)?;
    Ok(())
}

/// The row of `key`'s id, read inside `tx`.
async fn fetch(
    tx: &mut Tx,
    org: &OrgId,
    key: &RequestKey,
) -> Result<Option<ApiRequest>, StoreError> {
    let (org, id) = (org.as_str(), key.request_id.to_string());
    let row = sqlx::query_as!(
        Row,
        "SELECT request_id, method, fingerprint, key_id, result_json, created_at
         FROM api_requests WHERE org_id = ?1 AND request_id = ?2",
        org,
        id,
    )
    .fetch_optional(&mut **tx)
    .await
    .map_err(db_error)?;
    row.map(ApiRequest::try_from).transpose()
}

/// Inserts `key`'s row inside `tx`; a row of the id is `Constraint("api_requests")`.
async fn insert(
    tx: &mut Tx,
    org: &OrgId,
    key: &RequestKey,
    result_json: &str,
    at: TimestampMs,
) -> Result<(), StoreError> {
    let (org, id, at) = (org.as_str(), key.request_id.to_string(), at.as_millis());
    let fingerprint = key.fingerprint.as_slice();
    sqlx::query!(
        "INSERT INTO api_requests
           (org_id, request_id, method, fingerprint, key_id, result_json, created_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
        org,
        id,
        key.method,
        fingerprint,
        key.key_id,
        result_json,
        at,
    )
    .execute(&mut **tx)
    .await
    .map_err(constraint("api_requests"))?;
    Ok(())
}

/// Records `key` with `result_json` in a write's own transaction: an expired row of the id
/// (committed before `since`) is replaced; an unexpired one is `Constraint("api_requests")`.
pub(super) async fn insert_request(
    tx: &mut Tx,
    org: &OrgId,
    key: &RequestKey,
    result_json: &str,
    at: TimestampMs,
    since: TimestampMs,
) -> Result<(), StoreError> {
    delete_expired(tx, org, key, since).await?;
    insert(tx, org, key, result_json, at).await
}

/// Completes `key`'s record with `result_json` inside `tx` (`ApiRequestRepo::finish`, and a
/// provider write's final transaction): an expired row of the id is dropped; no row inserts
/// one; our own row is updated; another request's row is `Constraint("api_requests")`.
pub(super) async fn finish_request(
    tx: &mut Tx,
    key: &RequestKey,
    result_json: &str,
    at: TimestampMs,
    since: TimestampMs,
) -> Result<(), StoreError> {
    let org = OrgId::default();
    delete_expired(tx, &org, key, since).await?;
    match fetch(tx, &org, key).await? {
        None => insert(tx, &org, key, result_json, at).await,
        Some(row) if own(&row, key) => {
            let (o, id) = (org.as_str(), key.request_id.to_string());
            sqlx::query!(
                "UPDATE api_requests SET result_json = ?3 WHERE org_id = ?1 AND request_id = ?2",
                o,
                id,
                result_json,
            )
            .execute(&mut **tx)
            .await
            .map_err(db_error)?;
            Ok(())
        }
        Some(_) => Err(StoreError::Constraint("api_requests")),
    }
}

#[async_trait]
impl ApiRequestRepo for SqliteStore {
    async fn get(&self, id: &OpId, since: TimestampMs) -> Result<Option<ApiRequest>, StoreError> {
        let (org, id, since) = (OrgId::default(), id.to_string(), since.as_millis());
        let org = org.as_str();
        let row = sqlx::query_as!(
            Row,
            "SELECT request_id, method, fingerprint, key_id, result_json, created_at
             FROM api_requests WHERE org_id = ?1 AND request_id = ?2 AND created_at >= ?3",
            org,
            id,
            since,
        )
        .fetch_optional(self.state.reader())
        .await
        .map_err(db_error)?;
        row.map(ApiRequest::try_from).transpose()
    }

    async fn purge_before(&self, before: TimestampMs, limit: u32) -> Result<u64, StoreError> {
        let (before, limit) = (before.as_millis(), i64::from(limit));
        let done = sqlx::query!(
            "DELETE FROM api_requests WHERE created_at < ?1 AND request_id IN
               (SELECT request_id FROM api_requests WHERE created_at < ?1
                ORDER BY created_at LIMIT ?2)",
            before,
            limit,
        )
        .execute(self.state.writer())
        .await
        .map_err(db_error)?;
        Ok(done.rows_affected())
    }

    async fn reserve(
        &self,
        key: &RequestKey,
        at: TimestampMs,
        since: TimestampMs,
    ) -> Result<Reserve, StoreError> {
        let org = OrgId::default();
        let mut tx = begin(&self.state).await?;
        delete_expired(&mut tx, &org, key, since).await?;
        if let Some(row) = fetch(&mut tx, &org, key).await? {
            return Ok(Reserve::Existing(row));
        }
        insert(&mut tx, &org, key, PENDING, at).await?;
        commit(tx).await?;
        Ok(Reserve::Reserved)
    }

    async fn finish(
        &self,
        key: &RequestKey,
        result_json: &str,
        at: TimestampMs,
        since: TimestampMs,
    ) -> Result<(), StoreError> {
        let mut tx = begin(&self.state).await?;
        finish_request(&mut tx, key, result_json, at, since).await?;
        commit(tx).await
    }

    async fn abandon(&self, key: &RequestKey) -> Result<(), StoreError> {
        let (org, id) = (OrgId::default(), key.request_id.to_string());
        let (org, fingerprint) = (org.as_str(), key.fingerprint.as_slice());
        sqlx::query!(
            "DELETE FROM api_requests
             WHERE org_id = ?1 AND request_id = ?2 AND method = ?3 AND fingerprint = ?4
               AND key_id = ?5 AND result_json = ?6",
            org,
            id,
            key.method,
            fingerprint,
            key.key_id,
            PENDING,
        )
        .execute(self.state.writer())
        .await
        .map_err(db_error)?;
        Ok(())
    }
}
