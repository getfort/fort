//! `ApiRequestRepo`: the request records writes leave (design/15), reserved, finished and
//! abandoned as in the SQLite store (owner decision 1 on #166).

use async_trait::async_trait;
use fort_core::runtime::OpId;
use fort_store::StoreError;
use fort_store::repos::ApiRequestRepo;
use fort_store::types::{ApiRequest, PENDING, RequestKey, Reserve, TimestampMs};

use super::{FakeStore, State};

/// How long a request record answers retries (API-007), as in the SQLite store.
const REQUEST_TTL_MS: i64 = 24 * 60 * 60 * 1000;

/// Records committed before this have expired at `at`.
pub(super) fn request_since(at: TimestampMs) -> TimestampMs {
    TimestampMs::from_millis(at.as_millis().saturating_sub(REQUEST_TTL_MS))
}

/// Whether `row` is `key`'s own: the same method, fingerprint and key id.
fn own(row: &ApiRequest, key: &RequestKey) -> bool {
    row.method == key.method && row.fingerprint == key.fingerprint && row.key_id == key.key_id
}

fn row(key: &RequestKey, result_json: String, at: TimestampMs) -> ApiRequest {
    ApiRequest {
        request_id: key.request_id,
        method: key.method.to_owned(),
        fingerprint: key.fingerprint,
        key_id: key.key_id.clone(),
        result_json,
        created_at: at,
    }
}

impl State {
    /// An unexpired record of `key`'s id, if any.
    fn live_request(&self, key: &RequestKey, since: TimestampMs) -> Option<&ApiRequest> {
        let row = self.api_requests.get(&key.request_id);
        row.filter(|r| r.created_at >= since)
    }

    /// Records `key` in the caller's write: an expired record of the id is replaced, an
    /// unexpired one is `Constraint("api_requests")`.
    pub(super) fn insert_request(
        &mut self,
        key: &RequestKey,
        result_json: String,
        at: TimestampMs,
        since: TimestampMs,
    ) -> Result<(), StoreError> {
        if self.live_request(key, since).is_some() {
            return Err(StoreError::Constraint("api_requests"));
        }
        self.api_requests
            .insert(key.request_id, row(key, result_json, at));
        Ok(())
    }

    /// Completes `key`'s record with `result_json` in the caller's write
    /// (`ApiRequestRepo::finish`'s rules): none is inserted, our own is updated, another's is
    /// `Constraint("api_requests")`.
    pub(super) fn finish_request(
        &mut self,
        key: &RequestKey,
        result_json: &str,
        at: TimestampMs,
        since: TimestampMs,
    ) -> Result<(), StoreError> {
        let ours = match self.live_request(key, since) {
            None => return self.insert_request(key, result_json.to_owned(), at, since),
            Some(r) => own(r, key),
        };
        if !ours {
            return Err(StoreError::Constraint("api_requests"));
        }
        if let Some(r) = self.api_requests.get_mut(&key.request_id) {
            result_json.clone_into(&mut r.result_json);
        }
        Ok(())
    }
}

#[async_trait]
impl ApiRequestRepo for FakeStore {
    async fn get(&self, id: &OpId, since: TimestampMs) -> Result<Option<ApiRequest>, StoreError> {
        self.read(|s| {
            let row = s.api_requests.get(id).filter(|r| r.created_at >= since);
            Ok(row.cloned())
        })
    }

    async fn purge_before(&self, before: TimestampMs, limit: u32) -> Result<u64, StoreError> {
        self.write(|s| {
            let n = usize::try_from(limit).unwrap_or(usize::MAX);
            let old: Vec<OpId> = s
                .api_requests
                .values()
                .filter(|r| r.created_at < before)
                .take(n)
                .map(|r| r.request_id)
                .collect();
            for id in &old {
                s.api_requests.remove(id);
            }
            Ok(u64::try_from(old.len()).unwrap_or(u64::MAX))
        })
    }

    async fn reserve(
        &self,
        key: &RequestKey,
        at: TimestampMs,
        since: TimestampMs,
    ) -> Result<Reserve, StoreError> {
        self.write(|s| {
            if let Some(r) = s.live_request(key, since) {
                return Ok(Reserve::Existing(r.clone()));
            }
            s.insert_request(key, PENDING.to_owned(), at, since)?;
            Ok(Reserve::Reserved)
        })
    }

    async fn finish(
        &self,
        key: &RequestKey,
        result_json: &str,
        at: TimestampMs,
        since: TimestampMs,
    ) -> Result<(), StoreError> {
        self.write(|s| s.finish_request(key, result_json, at, since))
    }

    async fn abandon(&self, key: &RequestKey) -> Result<(), StoreError> {
        self.write(|s| {
            let ours = s.api_requests.get(&key.request_id);
            if ours.is_some_and(|r| own(r, key) && r.is_pending()) {
                s.api_requests.remove(&key.request_id);
            }
            Ok(())
        })
    }
}
