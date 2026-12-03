//! `schema_meta`, `labels` and `ledger_outbox`.

use async_trait::async_trait;
use fort_core::ledger::{LedgerDraft, LedgerId};

use crate::error::StoreError;
use crate::types::{
    EntityKind, InstallId, Label, LabelSelector, MetaKey, OrgId, OutboxBacklog, OutboxId,
    OutboxItem, Page, PageOf, SchemaVersions, TimestampMs,
};

/// Install-scoped facts (design/15).
#[async_trait]
pub trait MetaRepo: Send + Sync {
    /// The value of one key.
    async fn get(&self, key: MetaKey) -> Result<Option<String>, StoreError>;
    /// First start: writes `install_id`, `created_at` and `created_by_version`. A second call
    /// is `Conflict` and changes nothing.
    async fn init(
        &self,
        install_id: InstallId,
        version: &str,
        now: TimestampMs,
    ) -> Result<(), StoreError>;
    /// The applied migration versions.
    async fn schema_versions(&self) -> Result<SchemaVersions, StoreError>;
    /// Every start: sets `last_opened_by_version` to `version` (before `init` too).
    async fn record_opened(&self, version: &str) -> Result<(), StoreError>;
    /// The ledger this `state.db` is bound to, if any; a stored value that does not parse is
    /// `Corrupt`.
    async fn ledger_id(&self) -> Result<Option<LedgerId>, StoreError> {
        match self.get(MetaKey::LedgerId).await? {
            None => Ok(None),
            Some(v) => v.parse().map(Some).map_err(|_| StoreError::Corrupt),
        }
    }
    /// Binds this `state.db` to ledger `id`, once: binding the same id again changes nothing;
    /// a different id is `Conflict` and changes nothing.
    async fn bind_ledger(&self, id: LedgerId) -> Result<(), StoreError>;
}

/// Label reads; bundle labels are written by `BundleRepo::commit_apply`.
#[async_trait]
pub trait LabelRepo: Send + Sync {
    /// The labels of one entity, by key.
    async fn for_entity(
        &self,
        org: &OrgId,
        kind: EntityKind,
        id: &str,
    ) -> Result<Vec<Label>, StoreError>;
    /// Ids of the entities of `kind` that match `sel`, by id.
    async fn select(
        &self,
        org: &OrgId,
        kind: EntityKind,
        sel: &LabelSelector,
        page: Page,
    ) -> Result<PageOf<String>, StoreError>;
}

/// The drain side of `ledger_outbox` (design/04 §2.8). Rows are inserted by the ✉ units of work,
/// and by [`Self::enqueue`].
#[async_trait]
pub trait LedgerOutboxRepo: Send + Sync {
    /// One fact the ledger refused, kept here in its own `state.db` transaction so the drainer
    /// lands it exactly once, after a restart too (the reconciler's drift detections, LED-017). A
    /// store that does not implement it answers `NotImplemented`: nothing is kept, and the caller
    /// fails its pass (fail closed).
    async fn enqueue(&self, draft: LedgerDraft) -> Result<(), StoreError> {
        let _ = draft;
        Err(StoreError::NotImplemented)
    }
    /// Up to `limit` undrained rows, by id.
    async fn pending(&self, limit: u32) -> Result<Vec<OutboxItem>, StoreError>;
    /// Removes drained rows; ids already removed are ignored, so a re-drain after a crash is
    /// harmless.
    async fn delete(&self, ids: &[OutboxId]) -> Result<(), StoreError>;
    /// Count and age of the undrained rows (design/05 §3.10).
    async fn backlog(&self) -> Result<OutboxBacklog, StoreError>;
}
