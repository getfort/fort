//! The outage backlog (owner decisions 2, 4 and 5 on #166): the `api_requests` records of stops
//! that took effect while the store could not record them, kept in memory until written.
//!
//! [`RequestBacklog`] wraps the store's [`ApiRequestRepo`], so every reader of request records
//! (the agent controls and `PutToolSecret`) sees a held stop as if it were a row. fortd builds one
//! and passes the same `Arc` to both (M08i).

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use async_trait::async_trait;
use fort_core::runtime::OpId;
use fort_core::{Clock, TimestampMs};
use fort_store::StoreError;
use fort_store::repos::ApiRequestRepo;
use fort_store::types::{ApiRequest, RequestKey, Reserve};
use tokio::task::JoinHandle;

/// How long a record answers a retry (API-007).
pub(crate) const DAY_MS: i64 = 24 * 60 * 60 * 1000;

/// The owner's limit on held outage stops (decision 5: past it a stop still takes effect).
const CAP: usize = 10_000;

/// One outage stop's record, as it will be written.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Held {
    /// Its id, method and fingerprint.
    pub key: RequestKey,
    /// The answer the stop gave.
    pub result_json: String,
    /// When it took effect.
    pub created_at: TimestampMs,
}

impl Held {
    /// As a row, for readers.
    fn row(&self) -> ApiRequest {
        ApiRequest {
            request_id: self.key.request_id,
            method: self.key.method.to_owned(),
            fingerprint: self.key.fingerprint,
            key_id: self.key.key_id.clone(),
            result_json: self.result_json.clone(),
            created_at: self.created_at,
        }
    }
}

/// The store's request records, plus the outage stops not yet written.
pub struct RequestBacklog {
    inner: Arc<dyn ApiRequestRepo>,
    held: Mutex<BTreeMap<OpId, Held>>,
    /// One store write of a request record at a time, between the writer and [`Self::finish`],
    /// so a held answer and a newer finished one can't overwrite each other (gate 3, #166).
    writes: tokio::sync::Mutex<()>,
    cap: usize,
    clock: Arc<dyn Clock>,
}

impl std::fmt::Debug for RequestBacklog {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RequestBacklog")
            .field("held", &self.held().len())
            .field("cap", &self.cap)
            .finish_non_exhaustive()
    }
}

impl RequestBacklog {
    /// A backlog over `inner`, holding at most 10,000 outage stops.
    pub fn new(inner: Arc<dyn ApiRequestRepo>, clock: Arc<dyn Clock>) -> Self {
        Self::with_cap(inner, clock, CAP)
    }

    /// As [`Self::new`], with another limit (tests).
    pub fn with_cap(inner: Arc<dyn ApiRequestRepo>, clock: Arc<dyn Clock>, cap: usize) -> Self {
        Self {
            inner,
            held: Mutex::new(BTreeMap::new()),
            writes: tokio::sync::Mutex::new(()),
            cap,
            clock,
        }
    }

    fn held(&self) -> std::sync::MutexGuard<'_, BTreeMap<OpId, Held>> {
        self.held.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The start of the 24 h window at `now`.
    pub(crate) fn since(now: TimestampMs) -> TimestampMs {
        TimestampMs::from_millis(now.as_millis().saturating_sub(DAY_MS))
    }

    /// Keeps `r` until the writer records it; `false` at the limit, and then `r` is not kept.
    pub(crate) fn hold(&self, r: Held) -> bool {
        let mut held = self.held();
        if held.len() >= self.cap && !held.contains_key(&r.key.request_id) {
            return false;
        }
        held.insert(r.key.request_id, r);
        true
    }

    /// How many outage records are held.
    pub fn held_count(&self) -> usize {
        self.held().len()
    }

    /// Writes the held records every `every` until the backlog is dropped.
    pub fn spawn_writer(self: &Arc<Self>, every: Duration) -> JoinHandle<()> {
        let me = Arc::downgrade(self);
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(every).await;
                let Some(me) = me.upgrade() else { return };
                me.flush().await;
            }
        })
    }

    /// One pass of the writer: each held record, oldest first, leaves the backlog only once its
    /// write commits, or when another request's row already holds its id.
    pub(crate) async fn flush(&self) {
        let now = self.clock.now();
        let since = Self::since(now);
        let mut ids: Vec<(TimestampMs, OpId)> = self
            .held()
            .values()
            .map(|r| (r.created_at, r.key.request_id))
            .collect();
        ids.sort();
        for (_, id) in ids {
            let _writes = self.writes.lock().await;
            // The entry as it is now, not as the pass first saw it: a newer answer may have
            // replaced it, or a finish may have recorded one and retired it.
            let Some(r) = self.held().get(&id).cloned() else {
                continue;
            };
            if !self.write(r, since).await {
                return;
            }
        }
    }

    /// Writes one held record; `false` when the store still fails (the pass stops there).
    async fn write(&self, r: Held, since: TimestampMs) -> bool {
        let id = r.key.request_id;
        let outcome = if r.created_at < since {
            Written::Expired
        } else {
            match self
                .inner
                .finish(&r.key, &r.result_json, r.created_at, since)
                .await
            {
                Ok(()) => Written::Done,
                Err(StoreError::Constraint(_)) => Written::Taken,
                Err(e) => Written::Failed(e),
            }
        };
        let keep = matches!(outcome, Written::Failed(_));
        outcome.log(id);
        if !keep {
            let mut held = self.held();
            if held.get(&id) == Some(&r) {
                held.remove(&id);
            }
        }
        !keep
    }
}

/// What one write of a held record did.
enum Written {
    /// Recorded.
    Done,
    /// Past its 24 h before the store answered: dropped.
    Expired,
    /// Another request already holds the id: its row wins.
    Taken,
    /// The store still fails: kept for the next pass.
    Failed(StoreError),
}

impl Written {
    fn log(&self, id: OpId) {
        let what = match self {
            Self::Done => return,
            Self::Expired => "outage request record expired unwritten",
            Self::Taken => "outage request id already recorded by another request",
            Self::Failed(e) => {
                tracing::debug!(request = %id, error = %e, "outage request record not written yet");
                return;
            }
        };
        tracing::warn!(request = %id, "{what}");
    }
}

#[async_trait]
impl ApiRequestRepo for RequestBacklog {
    async fn get(&self, id: &OpId, since: TimestampMs) -> Result<Option<ApiRequest>, StoreError> {
        if let Some(r) = self.held().get(id).filter(|r| r.created_at >= since) {
            return Ok(Some(r.row()));
        }
        self.inner.get(id, since).await
    }

    async fn purge_before(&self, before: TimestampMs, limit: u32) -> Result<u64, StoreError> {
        self.inner.purge_before(before, limit).await
    }

    async fn reserve(
        &self,
        key: &RequestKey,
        at: TimestampMs,
        since: TimestampMs,
    ) -> Result<Reserve, StoreError> {
        let held = self
            .held()
            .get(&key.request_id)
            .filter(|r| r.created_at >= since)
            .map(Held::row);
        if let Some(r) = held {
            return Ok(Reserve::Existing(r));
        }
        self.inner.reserve(key, at, since).await
    }

    async fn finish(
        &self,
        key: &RequestKey,
        result_json: &str,
        at: TimestampMs,
        since: TimestampMs,
    ) -> Result<(), StoreError> {
        // A finished answer is newer than any held one for the id: once it is stored, the held
        // one is retired, so `get` and the writer can never restore it (gate 3, #166).
        let _writes = self.writes.lock().await;
        self.inner.finish(key, result_json, at, since).await?;
        self.held().remove(&key.request_id);
        Ok(())
    }

    async fn abandon(&self, key: &RequestKey) -> Result<(), StoreError> {
        self.inner.abandon(key).await
    }
}
