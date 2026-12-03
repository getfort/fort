//! `ProviderRepo`: unique names and profile ids, ✉ rows only with the change they record, and a
//! write's op and request record ended with the row (`settle`), as in SQLite.

use std::mem::discriminant;

use async_trait::async_trait;
use fort_core::ledger::SystemRecord;
use fort_core::provider::{ProviderId, ProviderName, ProviderRecord, ProviderStatus};
use fort_core::runtime::OpId;
use fort_core::{ActorRef, ProjectId};
use fort_store::StoreError;
use fort_store::repos::ProviderRepo;
use fort_store::types::{
    BeginRotation, ProviderMeta, ProviderQuery, ProviderRow, Settle, Settled, TimestampMs,
};

use super::{FakeStore, State};

impl State {
    fn insert_provider(&mut self, p: &ProviderRecord, m: &ProviderMeta) -> Result<(), StoreError> {
        if !self.projects.contains_key(&p.project_id) {
            return Err(StoreError::Constraint("providers_project"));
        }
        let rows = self.providers.values().map(|r| &r.record);
        if rows
            .clone()
            .any(|x| x.project_id == p.project_id && x.name == p.name)
        {
            return Err(StoreError::Constraint("providers_name"));
        }
        if rows.clone().any(|x| x.profile_id == p.profile_id) {
            return Err(StoreError::Constraint("providers_profile"));
        }
        if self.providers.contains_key(&p.id) {
            return Err(StoreError::Constraint("providers_pkey"));
        }
        let row = ProviderRow {
            record: p.clone(),
            op: m.op,
            created_at: m.at,
            created_by: m.created_by.clone(),
            rotated_at: None,
            rotated_by: None,
        };
        self.providers.insert(p.id, row);
        Ok(())
    }

    fn provider(&mut self, id: &ProviderId) -> Result<&mut ProviderRow, StoreError> {
        self.providers.get_mut(id).ok_or(StoreError::NotFound)
    }

    fn provider_rows(&self, q: &ProviderQuery) -> Vec<ProviderRow> {
        let in_org = |p: &ProjectId| self.projects.get(p).is_some_and(|x| x.org_id == q.org);
        let mut rows: Vec<ProviderRow> = self
            .providers
            .values()
            .filter(|r| {
                let p = &r.record;
                in_org(&p.project_id)
                    && q.project.is_none_or(|x| p.project_id == x)
                    && q.status
                        .as_ref()
                        .is_none_or(|x| discriminant(x) == discriminant(&p.status))
            })
            .cloned()
            .collect();
        let key = |r: &ProviderRow| {
            let project = self
                .projects
                .get(&r.record.project_id)
                .map_or("", |p| p.name.as_str());
            (project.to_owned(), r.record.name.as_str().to_owned())
        };
        rows.sort_by_key(key);
        rows
    }
}

#[async_trait]
impl ProviderRepo for FakeStore {
    async fn insert(&self, p: &ProviderRecord, rec: SystemRecord) -> Result<(), StoreError> {
        let m = ProviderMeta {
            op: OpId::from_random([0; 16]),
            created_by: ActorRef::system(),
            at: rec.ts(),
        };
        self.register(p, &m, Some(rec)).await
    }

    async fn register(
        &self,
        p: &ProviderRecord,
        m: &ProviderMeta,
        rec: Option<SystemRecord>,
    ) -> Result<(), StoreError> {
        self.write(|s| {
            s.insert_provider(p, m)?;
            s.outbox(rec);
            Ok(())
        })
    }

    async fn set_status(
        &self,
        id: &ProviderId,
        st: ProviderStatus,
        rec: Option<SystemRecord>,
    ) -> Result<(), StoreError> {
        self.write(|s| {
            s.provider(id)?.record.status = st;
            s.outbox(rec);
            Ok(())
        })
    }

    async fn mark_rotated(
        &self,
        id: &ProviderId,
        by: &ActorRef,
        rec: SystemRecord,
    ) -> Result<(), StoreError> {
        self.write(|s| {
            let row = s.provider(id)?;
            row.rotated_at = Some(rec.ts());
            row.rotated_by = Some(by.clone());
            s.outbox([rec]);
            Ok(())
        })
    }

    async fn delete(&self, id: &ProviderId, rec: SystemRecord) -> Result<(), StoreError> {
        self.write(|s| {
            s.providers.remove(id).ok_or(StoreError::NotFound)?;
            s.outbox([rec]);
            Ok(())
        })
    }

    async fn list(&self, q: ProviderQuery) -> Result<Vec<ProviderRecord>, StoreError> {
        self.read(|s| Ok(s.provider_rows(&q).into_iter().map(|r| r.record).collect()))
    }

    async fn get_by_name(
        &self,
        p: &ProjectId,
        name: &ProviderName,
    ) -> Result<Option<ProviderRow>, StoreError> {
        self.read(|s| {
            let row = s
                .providers
                .values()
                .find(|r| r.record.project_id == *p && r.record.name == *name);
            Ok(row.cloned())
        })
    }

    async fn rows(&self, q: ProviderQuery) -> Result<Vec<ProviderRow>, StoreError> {
        self.read(|s| Ok(s.provider_rows(&q)))
    }

    async fn set_op(&self, id: &ProviderId, op: OpId, _at: TimestampMs) -> Result<(), StoreError> {
        self.write(|s| {
            s.provider(id)?.op = op;
            Ok(())
        })
    }

    async fn begin_rotation(&self, b: BeginRotation) -> Result<(), StoreError> {
        self.write(|s| {
            s.provider(&b.id)?;
            let org = s.op_org(&b.op);
            let op = b.op.id;
            s.issue_op(b.op, org)?;
            let row = s.provider(&b.id)?;
            row.record.params = b.params;
            row.op = op;
            Ok(())
        })
    }

    async fn settle(&self, d: Settle) -> Result<(), StoreError> {
        self.write(|s| {
            s.provider(&d.id)?;
            match d.to {
                Settled::Status(st) => s.provider(&d.id)?.record.status = st,
                Settled::Rotated { by } => {
                    let row = s.provider(&d.id)?;
                    row.rotated_at = Some(d.at);
                    row.rotated_by = Some(by);
                    row.record.status = ProviderStatus::Ready {};
                }
                Settled::Deleted => {
                    s.providers.remove(&d.id);
                }
            }
            if let Some((op, outcome)) = d.op {
                s.finish_op(op, outcome, d.at)?;
            }
            s.outbox(d.rec);
            if let Some(r) = &d.request {
                s.finish_request(&r.key, &r.result_json, d.at, r.since)?;
            }
            Ok(())
        })
    }
}
