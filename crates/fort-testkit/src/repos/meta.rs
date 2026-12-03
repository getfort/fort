//! `MetaRepo`, `LabelRepo` and `LedgerOutboxRepo`.

use async_trait::async_trait;
use fort_core::ledger::LedgerDraft;
use fort_store::StoreError;
use fort_store::repos::{LabelRepo, LedgerOutboxRepo, MetaRepo};
use fort_store::types::{
    EntityKind, InstallId, Label, LabelSelector, MetaKey, OrgId, OutboxBacklog, OutboxId,
    OutboxItem, Page, PageOf, SchemaVersions, TimestampMs,
};

use super::{FakeStore, State, paged};

/// The migrations a fresh fake stands for: `state/0001` and `ledger/0001`.
const SCHEMA_VERSION: i64 = 1;

#[async_trait]
impl MetaRepo for FakeStore {
    async fn get(&self, key: MetaKey) -> Result<Option<String>, StoreError> {
        self.read(|s| Ok(s.meta.get(key.as_str()).cloned()))
    }

    async fn bind_ledger(&self, id: fort_core::ledger::LedgerId) -> Result<(), StoreError> {
        self.write(|s| {
            let key = MetaKey::LedgerId.as_str();
            match s.meta.get(key) {
                Some(bound) if *bound == id.to_string() => Ok(()),
                Some(_) => Err(StoreError::Conflict),
                None => {
                    s.meta.insert(key, id.to_string());
                    Ok(())
                }
            }
        })
    }

    async fn init(
        &self,
        install_id: InstallId,
        version: &str,
        now: TimestampMs,
    ) -> Result<(), StoreError> {
        self.write(|s| {
            if s.meta.contains_key(MetaKey::InstallId.as_str()) {
                return Err(StoreError::Conflict);
            }
            for (k, v) in [
                (MetaKey::InstallId, install_id.to_string()),
                (MetaKey::CreatedAt, now.as_millis().to_string()),
                (MetaKey::CreatedByVersion, version.to_owned()),
            ] {
                s.meta.insert(k.as_str(), v);
            }
            Ok(())
        })
    }

    async fn schema_versions(&self) -> Result<SchemaVersions, StoreError> {
        self.read(|_| {
            Ok(SchemaVersions {
                state: SCHEMA_VERSION,
                ledger: SCHEMA_VERSION,
                plugins: vec![],
            })
        })
    }

    async fn record_opened(&self, version: &str) -> Result<(), StoreError> {
        self.write(|s| {
            let key = MetaKey::LastOpenedByVersion.as_str();
            s.meta.insert(key, version.to_owned());
            Ok(())
        })
    }
}

impl State {
    /// Ids of the live entities of `kind` in `org`.
    fn entity_ids(&self, org: &OrgId, kind: EntityKind) -> Vec<String> {
        match kind {
            EntityKind::Project => self
                .projects
                .values()
                .filter(|p| &p.org_id == org && p.deleted_at.is_none())
                .map(|p| p.id.to_string())
                .collect(),
            EntityKind::Agent => self
                .agents
                .values()
                .filter(|a| &a.org_id == org && a.deleted_at.is_none())
                .map(|a| a.agent.id.to_string())
                .collect(),
            EntityKind::ToolServer => self
                .tool_servers
                .values()
                .filter(|t| &t.org_id == org && t.deleted_at.is_none())
                .map(|t| t.id.to_string())
                .collect(),
            EntityKind::Provider => self.providers.keys().map(ToString::to_string).collect(),
            EntityKind::Principal => self
                .principals
                .values()
                .filter(|p| &p.org_id == org)
                .map(|p| p.id.to_string())
                .collect(),
            EntityKind::Plugin => vec![],
        }
    }

    fn label(&self, org: &OrgId, kind: EntityKind, id: &str, key: &str) -> Option<&str> {
        self.labels
            .iter()
            .find(|l| &l.org == org && l.kind == kind && l.entity == id && l.label.key == key)
            .map(|l| l.label.value.as_str())
    }
}

#[async_trait]
impl LabelRepo for FakeStore {
    async fn for_entity(
        &self,
        org: &OrgId,
        kind: EntityKind,
        id: &str,
    ) -> Result<Vec<Label>, StoreError> {
        self.read(|s| {
            let mut out: Vec<Label> = s
                .labels
                .iter()
                .filter(|l| &l.org == org && l.kind == kind && l.entity == id)
                .map(|l| l.label.clone())
                .collect();
            out.sort_by(|a, b| a.key.cmp(&b.key));
            Ok(out)
        })
    }

    async fn select(
        &self,
        org: &OrgId,
        kind: EntityKind,
        sel: &LabelSelector,
        page: Page,
    ) -> Result<PageOf<String>, StoreError> {
        self.read(|s| {
            let mut ids: Vec<(String, String)> = s
                .entity_ids(org, kind)
                .into_iter()
                .filter(|id| {
                    sel.equals
                        .iter()
                        .all(|(k, v)| s.label(org, kind, id, k) == Some(v.as_str()))
                })
                .map(|id| (id.clone(), id))
                .collect();
            ids.sort();
            paged(ids, &page)
        })
    }
}

#[async_trait]
impl LedgerOutboxRepo for FakeStore {
    async fn enqueue(&self, draft: LedgerDraft) -> Result<(), StoreError> {
        self.write(|s| {
            s.outbox([draft]);
            Ok(())
        })
    }

    async fn pending(&self, limit: u32) -> Result<Vec<OutboxItem>, StoreError> {
        let n = usize::try_from(limit).unwrap_or(usize::MAX);
        self.read(|s| Ok(s.outbox.values().take(n).cloned().collect()))
    }

    async fn delete(&self, ids: &[OutboxId]) -> Result<(), StoreError> {
        self.write(|s| {
            for id in ids {
                s.outbox.remove(id);
            }
            Ok(())
        })
    }

    async fn backlog(&self) -> Result<OutboxBacklog, StoreError> {
        self.read(|s| {
            Ok(OutboxBacklog {
                count: u64::try_from(s.outbox.len()).unwrap_or(u64::MAX),
                oldest_at: s.outbox.values().next().map(|i| i.created_at),
            })
        })
    }
}

/// An outbox that delivers the reconciler's rows at once, as fortd's ledger writer does on its
/// poll: every `enqueue` and every `pending` read first drains the store's `drift_detected` and
/// `policy_updated` rows onto `ledger`, in order (other units' rows are left, as the reconciler's
/// tests expect). A row whose append fails stays, and the next drain tries it again.
pub struct DrainingOutbox {
    /// The store whose outbox rows it drains.
    pub store: std::sync::Arc<FakeStore>,
    /// Where they land (a fault there fails the drain, and the row stays).
    pub ledger: std::sync::Arc<dyn fort_core::ledger::DurableSink>,
}

impl DrainingOutbox {
    async fn drain(&self) {
        let Ok(rows) = self.store.pending(u32::MAX).await else {
            return;
        };
        let drift = |r: &OutboxItem| {
            matches!(
                r.draft.body(),
                fort_core::ledger::payload::EntryBody::DriftDetected(_)
                    | fort_core::ledger::payload::EntryBody::PolicyUpdated(_)
            )
        };
        for row in rows.into_iter().filter(drift) {
            let rec = row.draft.clone().into_record(None);
            let timeout = std::time::Duration::from_secs(1);
            if self.ledger.record_durable(rec, timeout).await.is_err() {
                return;
            }
            let _ = self.store.delete(&[row.id]).await;
        }
    }
}

#[async_trait]
impl LedgerOutboxRepo for DrainingOutbox {
    async fn enqueue(&self, draft: LedgerDraft) -> Result<(), StoreError> {
        self.store.enqueue(draft).await?;
        self.drain().await;
        Ok(())
    }
    async fn pending(&self, limit: u32) -> Result<Vec<OutboxItem>, StoreError> {
        self.drain().await;
        self.store.pending(limit).await
    }
    async fn delete(&self, ids: &[OutboxId]) -> Result<(), StoreError> {
        self.store.delete(ids).await
    }
    async fn backlog(&self) -> Result<OutboxBacklog, StoreError> {
        self.store.backlog().await
    }
}
