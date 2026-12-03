//! `api_requests` (design/15): read by the API before a write, written by the write itself.

use async_trait::async_trait;
use fort_core::runtime::OpId;

use crate::error::StoreError;
use crate::types::{ApiRequest, RequestKey, Reserve, TimestampMs};

/// The API request records. A write records itself in its own transaction (for example
/// `ToolSecretRepo::put_sealed`), or reserves its id first and finishes the row once its effect
/// is known (owner decision 1 on #166); this trait reads, reserves, finishes and expires them.
#[async_trait]
pub trait ApiRequestRepo: Send + Sync {
    /// The record of `id` committed at or after `since`, if any.
    async fn get(&self, id: &OpId, since: TimestampMs) -> Result<Option<ApiRequest>, StoreError>;
    /// Deletes up to `limit` records committed before `before`; returns how many.
    async fn purge_before(&self, before: TimestampMs, limit: u32) -> Result<u64, StoreError>;
    /// In one transaction, an expired row of the id (committed before `since`) is deleted and
    /// the id is reserved as [`PENDING`](crate::types::PENDING) at `at`. An unexpired row is
    /// returned as [`Reserve::Existing`] and never overwritten.
    async fn reserve(
        &self,
        key: &RequestKey,
        at: TimestampMs,
        since: TimestampMs,
    ) -> Result<Reserve, StoreError>;
    /// In one transaction, an expired row of the id is deleted; then our own row (same method,
    /// fingerprint and key id), pending or finished, gets `result_json` (a retry that re-engaged a
    /// lost stop records the replacement, M08h2 gate 3 round 4), and no row inserts one at `at`.
    /// Any other unexpired row is `Constraint("api_requests")` and is left alone.
    async fn finish(
        &self,
        key: &RequestKey,
        result_json: &str,
        at: TimestampMs,
        since: TimestampMs,
    ) -> Result<(), StoreError>;
    /// Deletes our own pending row (same method, fingerprint and key id), and only that; any
    /// other row, or none, is a no-op `Ok`.
    async fn abandon(&self, key: &RequestKey) -> Result<(), StoreError>;
}
