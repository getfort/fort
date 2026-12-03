//! `TwinRepo`: the `FakeStore`'s tool-server rows plus at most one extra row. It stands in for a
//! re-added name (design/15 S9: a new id for the same project and name) until the store can
//! complete a removal (M12d).

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use fort_store::StoreError;
use fort_store::repos::ToolServerRepo;
use fort_store::types::{
    Desired, PageOf, SealedBlob, SpecRefresh, TimestampMs, ToolServerQuery, ToolServerRecord,
};
use fort_testkit::FakeStore;
use fort_toolhost::{ToolServerId, ToolServerStatus};

pub struct TwinRepo {
    pub inner: Arc<FakeStore>,
    pub twin: Mutex<Option<ToolServerRecord>>,
    /// Fails the next `set_relay_token` only (a token-store fault, not a status write).
    pub fail_token: AtomicBool,
    /// `desired_all` fails while set: the store is down.
    pub rows_broken: AtomicBool,
    /// Rows a later apply removed: `desired_all` shows them `Absent` (not yet deleted).
    pub removed: Mutex<Vec<ToolServerId>>,
}

impl TwinRepo {
    fn is_twin(&self, id: &ToolServerId) -> bool {
        self.twin
            .lock()
            .unwrap()
            .as_ref()
            .is_some_and(|t| t.id == *id)
    }
}

#[async_trait]
impl ToolServerRepo for TwinRepo {
    async fn list(&self, q: ToolServerQuery) -> Result<PageOf<ToolServerRecord>, StoreError> {
        self.inner.list(q).await
    }

    async fn desired_all(&self) -> Result<Vec<ToolServerRecord>, StoreError> {
        if self.rows_broken.load(Ordering::SeqCst) {
            return Err(StoreError::Io);
        }
        let mut rows = self.inner.desired_all().await?;
        rows.extend(self.twin.lock().unwrap().clone());
        let removed = self.removed.lock().unwrap().clone();
        for r in rows.iter_mut().filter(|r| removed.contains(&r.id)) {
            r.desired = Desired::Absent;
        }
        Ok(rows)
    }

    async fn set_status(
        &self,
        id: &ToolServerId,
        s: &ToolServerStatus,
        now: TimestampMs,
    ) -> Result<(), StoreError> {
        if self.is_twin(id) {
            return Ok(());
        }
        self.inner.set_status(id, s, now).await
    }

    async fn set_rev(
        &self,
        id: &ToolServerId,
        rev: u32,
        container: &str,
        now: TimestampMs,
    ) -> Result<(), StoreError> {
        if self.is_twin(id) {
            return Ok(());
        }
        self.inner.set_rev(id, rev, container, now).await
    }

    async fn set_relay_token(
        &self,
        id: &ToolServerId,
        t: &SealedBlob,
        now: TimestampMs,
    ) -> Result<(), StoreError> {
        if self.fail_token.swap(false, Ordering::SeqCst) {
            return Err(StoreError::Io);
        }
        if self.is_twin(id) {
            return Ok(());
        }
        self.inner.set_relay_token(id, t, now).await
    }

    async fn refresh_spec_hashes(&self, rows: &[SpecRefresh]) -> Result<u32, StoreError> {
        let mut changed = 0u32;
        if let Some(t) = self.twin.lock().unwrap().as_mut() {
            let live = t.desired == Desired::Present && t.deleted_at.is_none();
            for r in rows.iter().filter(|r| live && r.id == t.id) {
                if (&t.spec_json, t.spec_version, t.spec_hash)
                    == (&r.spec_json, r.spec_version, r.spec_hash)
                {
                    continue;
                }
                t.spec_json.clone_from(&r.spec_json);
                t.spec_version = r.spec_version;
                t.spec_hash = r.spec_hash;
                changed = changed.saturating_add(1);
            }
        }
        let inner = self.inner.refresh_spec_hashes(rows).await?;
        Ok(changed.saturating_add(inner))
    }
}
