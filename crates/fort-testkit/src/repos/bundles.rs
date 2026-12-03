//! `ProjectRepo` and `BundleRepo` (`commit_apply`'s body is in `commit`).

use async_trait::async_trait;
use fort_core::gate::AgentIds;
use fort_core::ledger::payload::EntryBody;
use fort_core::ledger::{LedgerDraft, StreamRef};
use fort_core::runtime::{ApplyId, OpId, ProjectState, WorkspaceRef};
use fort_core::{AgentId, BundleHash, ProjectId};
use fort_store::StoreError;
use fort_store::repos::{BundleRepo, ProjectRepo};
use fort_store::types::{
    ActiveBundle, ApplyRecord, ApplyState, BundleSummary, CommitApply, Desired, NewProject, OrgId,
    Page, PageOf, Project, ProjectQuery, RequestKey, StageApply, StoredBundle, TimestampMs,
};

use super::requests::request_since;
use super::{FakeStore, paged, ts_key, ts_key_desc};

#[async_trait]
impl ProjectRepo for FakeStore {
    async fn list(&self, q: ProjectQuery) -> Result<PageOf<Project>, StoreError> {
        self.read(|s| {
            let mut rows: Vec<(String, Project)> = s
                .projects
                .values()
                .filter(|p| p.org_id == q.org && (q.include_deleted || p.deleted_at.is_none()))
                .map(|p| (format!("{}/{}", p.name.as_str(), p.id), p.clone()))
                .collect();
            rows.sort_by(|a, b| a.0.cmp(&b.0));
            paged(rows, &q.page)
        })
    }

    async fn resolve(&self, org: &OrgId, id_or_name: &str) -> Result<Option<Project>, StoreError> {
        self.read(|s| {
            Ok(s.projects
                .values()
                .find(|p| {
                    &p.org_id == org
                        && p.deleted_at.is_none()
                        && (p.name.as_str() == id_or_name || p.id.to_string() == id_or_name)
                })
                .cloned())
        })
    }

    async fn create(
        &self,
        p: NewProject,
        rec: LedgerDraft,
        req: Option<&RequestKey>,
    ) -> Result<Project, StoreError> {
        // As the SQLite store: the record must be `project_created` for this project on `system`.
        let named = matches!(
            rec.body(),
            EntryBody::ProjectCreated(c) if c.project_id == p.id && c.name == p.name
        );
        if !named || rec.stream_id() != &StreamRef::System.id() {
            return Err(StoreError::Constraint("project_record"));
        }
        self.write(|s| {
            let live = s
                .projects
                .values()
                .find(|x| x.org_id == p.org && x.deleted_at.is_none() && x.name == p.name);
            match live.map(|x| x.desired) {
                Some(Desired::Absent) => return Err(StoreError::Conflict),
                Some(Desired::Present) => return Err(StoreError::Constraint("projects")),
                None => {}
            }
            let project = Project {
                id: p.id,
                org_id: p.org.clone(),
                workspace: WorkspaceRef::new(p.name.as_str()).map_err(|_| StoreError::Corrupt)?,
                name: p.name.clone(),
                desired: Desired::Present,
                state: ProjectState::Pending,
                state_reason: String::new(),
                created_at: p.now,
                updated_at: p.now,
                deleted_at: None,
            };
            if let Some(req) = req {
                let result = serde_json::json!({ "project_id": p.id.to_string() }).to_string();
                s.insert_request(req, result, p.now, request_since(p.now))?;
            }
            s.projects.insert(p.id, project.clone());
            s.outbox([rec]);
            Ok(project)
        })
    }

    async fn set_state(
        &self,
        id: ProjectId,
        st: ProjectState,
        reason: &str,
        now: TimestampMs,
    ) -> Result<(), StoreError> {
        self.write(|s| {
            let p = s.projects.get_mut(&id).ok_or(StoreError::NotFound)?;
            p.state = st;
            reason.clone_into(&mut p.state_reason);
            p.updated_at = now;
            // `deleted` is the completion write of a removal: it soft-deletes the row once (S9).
            if st == ProjectState::Deleted && p.deleted_at.is_none() {
                p.deleted_at = Some(now);
            }
            Ok(())
        })
    }
}

#[async_trait]
impl BundleRepo for FakeStore {
    async fn get(&self, h: &BundleHash) -> Result<Option<StoredBundle>, StoreError> {
        self.read(|s| Ok(s.bundles.get(h).cloned()))
    }

    async fn active(&self, org: &OrgId) -> Result<Option<ActiveBundle>, StoreError> {
        self.read(|s| Ok(s.active.get(org).cloned()))
    }

    async fn list(&self, page: Page) -> Result<PageOf<BundleSummary>, StoreError> {
        self.read(|s| {
            let mut rows: Vec<(String, BundleSummary)> = s
                .bundles
                .values()
                .map(|b| {
                    let key = format!("{}/{}", ts_key_desc(b.created_at), b.hash);
                    let summary = BundleSummary {
                        hash: b.hash,
                        engine_id: b.engine_id.clone(),
                        compiler_version: b.compiler_version.clone(),
                        created_at: b.created_at,
                        created_by: b.created_by.clone(),
                    };
                    (key, summary)
                })
                .collect();
            rows.sort_by(|a, b| a.0.cmp(&b.0));
            paged(rows, &page)
        })
    }

    async fn get_apply(&self, id: ApplyId) -> Result<Option<ApplyRecord>, StoreError> {
        self.read(|s| Ok(s.applies.get(&id).cloned()))
    }

    async fn legacy_wideners(&self, agent: AgentId) -> Result<Vec<ApplyId>, StoreError> {
        self.read(|s| Ok(s.legacy_wideners.get(&agent).cloned().unwrap_or_default()))
    }

    async fn find_apply_by_request(
        &self,
        org: &OrgId,
        r: &OpId,
    ) -> Result<Option<ApplyRecord>, StoreError> {
        self.read(|s| {
            Ok(s.applies
                .values()
                .find(|a| &a.org_id == org && a.request_id.as_ref() == Some(r))
                .cloned())
        })
    }

    async fn stage_apply(&self, st: StageApply) -> Result<ApplyRecord, StoreError> {
        self.write(|s| {
            let active = s.active.get(&st.org_id).map(|a| a.bundle_hash);
            if active != st.expected_active {
                return Err(StoreError::Conflict);
            }
            if s.applies.contains_key(&st.apply_id) {
                return Err(StoreError::Constraint("applies_pkey"));
            }
            let taken = st.request_id.is_some()
                && s.applies
                    .values()
                    .any(|a| a.org_id == st.org_id && a.request_id == st.request_id);
            if taken {
                return Err(StoreError::Constraint("applies_request"));
            }
            // As the SQLite store: the proof is spent last, in the same write, and a refusal
            // anywhere leaves nothing behind.
            if let Some(u) = &st.step_up_use {
                let row = s
                    .apply_step_ups
                    .get(&u.challenge_id)
                    .ok_or(StoreError::Constraint("step_up_use"))?;
                let done = row
                    .consumed(&u.key, st.apply_id, st.now)
                    .map_err(|_| StoreError::Constraint("step_up_use"))?;
                s.apply_local_holds(row, StoreError::Constraint("step_up_use"))?;
                s.apply_step_ups.insert(u.challenge_id, done);
            }
            s.bundles
                .entry(st.bundle.hash)
                .or_insert_with(|| st.bundle.clone());
            let rec = ApplyRecord {
                id: st.apply_id,
                org_id: st.org_id,
                bundle_hash: st.bundle.hash,
                previous_hash: active,
                applied_by: st.applied_by,
                authorised_by: None,
                request_id: st.request_id,
                state: ApplyState::Staged,
                diff_json: st.diff_json,
                diff_version: st.diff_version,
                created_at: st.now,
                finished_at: None,
                abort_reason: String::new(),
            };
            s.applies.insert(rec.id, rec.clone());
            Ok(rec)
        })
    }

    async fn commit_apply(&self, c: CommitApply) -> Result<(ApplyRecord, AgentIds), StoreError> {
        self.write(|s| s.commit_apply(c))
    }

    async fn abort_apply(
        &self,
        id: ApplyId,
        reason: &str,
        now: TimestampMs,
    ) -> Result<(), StoreError> {
        self.write(|s| {
            let a = s.applies.get_mut(&id).ok_or(StoreError::NotFound)?;
            if a.state != ApplyState::Staged {
                return Err(StoreError::Conflict);
            }
            a.state = ApplyState::Aborted;
            a.finished_at = Some(now);
            reason.clone_into(&mut a.abort_reason);
            Ok(())
        })
    }

    async fn staged_applies(&self) -> Result<Vec<ApplyRecord>, StoreError> {
        self.read(|s| {
            let mut rows: Vec<ApplyRecord> = s
                .applies
                .values()
                .filter(|a| a.state == ApplyState::Staged)
                .cloned()
                .collect();
            rows.sort_by_key(|a| (ts_key(a.created_at), a.id));
            Ok(rows)
        })
    }
}
