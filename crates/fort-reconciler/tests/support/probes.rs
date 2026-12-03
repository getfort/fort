//! Independently held probe inventory, with the production repository contract.
use super::faults::FlakyStore;
use super::reads::Read;
use async_trait::async_trait;
use fort_store::{
    StoreError,
    repos::ProbeRepo,
    types::{ProbeIds, ProbeRows, StoredBundle, TimestampMs},
};
use std::sync::Arc;

pub struct Probes {
    store: Arc<FlakyStore>,
    seeded: Option<Vec<ProbeIds>>,
}
impl Probes {
    pub fn new(store: Arc<FlakyStore>) -> Self {
        Self {
            store,
            seeded: None,
        }
    }
    pub fn seeded(store: Arc<FlakyStore>, runs: Vec<ProbeIds>) -> Self {
        Self {
            store,
            seeded: Some(runs),
        }
    }
}
#[async_trait]
impl ProbeRepo for Probes {
    async fn put_bundle(&self, b: &StoredBundle) -> Result<(), StoreError> {
        self.store.inner.put_bundle(b).await
    }
    async fn create_rows(&self, r: &ProbeRows, now: TimestampMs) -> Result<ProbeIds, StoreError> {
        self.store.inner.create_rows(r, now).await
    }
    async fn remove_rows(&self, p: &ProbeIds, now: TimestampMs) -> Result<(), StoreError> {
        self.store.inner.remove_rows(p, now).await
    }
    async fn leftovers(&self) -> Result<Vec<ProbeIds>, StoreError> {
        self.store.reads.wait(Read::Probes).await;
        if let Some(runs) = &self.seeded {
            return Ok(runs.clone());
        }
        self.store.inner.leftovers().await
    }
}
