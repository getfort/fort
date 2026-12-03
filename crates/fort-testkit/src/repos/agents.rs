//! `AgentRepo` and `RuntimeOpRepo` (the op journal, RTM-002, RTM-006).

use async_trait::async_trait;
use fort_core::runtime::{IntentHashes, OpId};
use fort_core::{AgentId, Generation};
use fort_store::StoreError;
use fort_store::repos::{AgentRepo, RuntimeOpRepo};
use fort_store::types::{
    AgentQuery, AgentRecord, AgentTransition, BeginGeneration, DeploymentRead, NewRuntimeOp,
    OpKind, OpOutcome, OpState, OrgId, PageOf, RestartWrite, RuntimeOp, TimestampMs,
};

use super::{FakeStore, PROBE_PROJECT, State, paged, ts_key};

fn sort_key(r: &AgentRecord) -> String {
    format!(
        "{}/{}/{}",
        r.agent.project_name.as_str(),
        r.agent.name.as_str(),
        r.agent.id
    )
}

impl State {
    /// The agent at `(status, generation)` (else `Conflict`; `NotFound` when absent).
    fn cas_agent(
        &mut self,
        id: AgentId,
        status: fort_store::types::AgentStatus,
        generation: Option<Generation>,
    ) -> Result<&mut AgentRecord, StoreError> {
        let rec = self.agents.get_mut(&id).ok_or(StoreError::NotFound)?;
        if rec.status != status || rec.generation != generation {
            return Err(StoreError::Conflict);
        }
        Ok(rec)
    }

    pub(crate) fn issue_op(
        &mut self,
        op: NewRuntimeOp,
        org: OrgId,
    ) -> Result<RuntimeOp, StoreError> {
        if op.agent_id.is_some_and(|a| !self.agents.contains_key(&a)) {
            return Err(StoreError::Constraint("runtime_ops_agent"));
        }
        if op
            .project_id
            .is_some_and(|p| !self.projects.contains_key(&p))
        {
            return Err(StoreError::Constraint("runtime_ops_project"));
        }
        if self.ops.contains_key(&op.id) {
            return Err(StoreError::Constraint("runtime_ops_pkey"));
        }
        let rec = RuntimeOp {
            id: op.id,
            org_id: org,
            kind: op.kind,
            agent_id: op.agent_id,
            project_id: op.project_id,
            generation: op.generation,
            target: op.target,
            payload_digest: op.payload_digest,
            state: OpState::Issued,
            attempts: 0,
            last_error: String::new(),
            created_at: op.now,
            updated_at: op.now,
        };
        self.ops.insert(rec.id, rec.clone());
        Ok(rec)
    }

    /// The org of a new op: its agent's, else its project's, else `default`, as in SQLite.
    pub(crate) fn op_org(&self, op: &NewRuntimeOp) -> OrgId {
        let agent = op
            .agent_id
            .and_then(|a| self.agents.get(&a))
            .map(|a| &a.org_id);
        let project = op
            .project_id
            .and_then(|p| self.projects.get(&p))
            .map(|p| &p.org_id);
        agent.or(project).cloned().unwrap_or_default()
    }

    /// Ends the `issued` op `id` (`Conflict` when it is final, `NotFound` when there is none).
    pub(crate) fn finish_op(
        &mut self,
        id: OpId,
        o: OpOutcome,
        now: TimestampMs,
    ) -> Result<(), StoreError> {
        if self.stop_legacy.contains_key(&id) {
            return Err(StoreError::Constraint("legacy_stop_finish"));
        }
        if self.stop_contexts.contains_key(&id) {
            return Err(StoreError::Constraint("owned_stop_finish"));
        }
        let op = self.ops.get_mut(&id).ok_or(StoreError::NotFound)?;
        if op.state != OpState::Issued {
            return Err(StoreError::Conflict);
        }
        op.state = match o {
            OpOutcome::Succeeded => OpState::Succeeded,
            OpOutcome::Failed(reason) => {
                op.last_error = reason;
                OpState::Failed
            }
            OpOutcome::Abandoned => OpState::Abandoned,
        };
        op.updated_at = now;
        Ok(())
    }
}

#[async_trait]
impl AgentRepo for FakeStore {
    async fn list(&self, q: AgentQuery) -> Result<PageOf<AgentRecord>, StoreError> {
        self.read(|s| {
            let mut rows: Vec<(String, AgentRecord)> = s
                .agents
                .values()
                .filter(|r| {
                    r.org_id == q.org
                        && q.project.is_none_or(|p| r.agent.project_id == p)
                        && q.status.is_none_or(|st| r.status == st)
                        && (q.include_deleted || r.deleted_at.is_none())
                })
                .map(|r| (sort_key(r), r.clone()))
                .collect();
            rows.sort_by(|a, b| a.0.cmp(&b.0));
            paged(rows, &q.page)
        })
    }

    async fn get(&self, id: AgentId) -> Result<Option<AgentRecord>, StoreError> {
        self.read(|s| Ok(s.agents.get(&id).cloned()))
    }

    async fn desired_all(&self) -> Result<Vec<AgentRecord>, StoreError> {
        self.read(|s| {
            let mut rows: Vec<AgentRecord> = s
                .agents
                .values()
                .filter(|r| {
                    r.deleted_at.is_none() && r.agent.project_name.as_str() != PROBE_PROJECT
                })
                .cloned()
                .collect();
            rows.sort_by_key(sort_key);
            Ok(rows)
        })
    }

    async fn transition(&self, t: AgentTransition) -> Result<AgentRecord, StoreError> {
        self.write(|s| {
            let rec = s.cas_agent(t.id, t.expected_status, t.expected_generation)?;
            if t.read_deployment
                .is_some_and(|d| d != DeploymentRead::of(rec))
            {
                return Err(StoreError::Conflict);
            }
            rec.status = t.status;
            rec.status_reason = t.status_reason;
            rec.failure_count = t.failure_count;
            rec.failure_window_start = t.failure_window_start;
            rec.next_attempt_at = t.next_attempt_at;
            // Owner decision 9 on #166: only the request the caller read is replaced.
            if rec.restart_request.as_ref().map(|r| r.request_id) == t.read_restart {
                rec.restart_request = t.restart_request;
            }
            rec.last_restart_count = t.last_restart_count;
            rec.stable_restart_count = t.stable_restart_count;
            rec.stable_since = t.stable_since;
            rec.updated_at = t.now;
            // The removal's completion write (design/06 §6): `deleted_at` once, then kept.
            if t.status == fort_store::types::AgentStatus::Deleted {
                rec.deleted_at.get_or_insert(t.now);
            }
            Ok(rec.clone())
        })
    }

    async fn begin_generation(
        &self,
        b: BeginGeneration,
    ) -> Result<(AgentRecord, RuntimeOp), StoreError> {
        self.write(|s| {
            let rec = s.cas_agent(b.id, b.expected_status, b.expected_generation)?;
            // A removed agent never gets a new sandbox.
            if rec.deleted_at.is_some() {
                return Err(StoreError::Conflict);
            }
            let next = match rec.generation {
                None => Generation::FIRST,
                Some(g) => g
                    .next()
                    .ok_or(StoreError::Constraint("agents_generation"))?,
            };
            rec.generation = Some(next);
            rec.last_restart_count = 0;
            rec.stable_restart_count = None;
            rec.stable_since = None;
            rec.status = fort_store::types::AgentStatus::Creating;
            rec.status_reason.clear();
            rec.updated_at = b.now;
            let rec = rec.clone();
            let op = NewRuntimeOp {
                id: b.op,
                kind: OpKind::CreateSandbox,
                agent_id: Some(rec.agent.id),
                project_id: Some(rec.agent.project_id),
                generation: Some(next),
                target: b.target.as_str().to_owned(),
                payload_digest: b.payload_digest,
                now: b.now,
            };
            let op = s.issue_op(op, rec.org_id.clone())?;
            Ok((rec, op))
        })
    }

    async fn refresh_intent_hashes(
        &self,
        updates: &[(AgentId, IntentHashes)],
    ) -> Result<u32, StoreError> {
        self.write(|s| {
            let mut n = 0u32;
            for (id, h) in updates {
                let Some(rec) = s.agents.get_mut(id) else {
                    continue;
                };
                let live =
                    rec.deleted_at.is_none() && rec.agent.project_name.as_str() != PROBE_PROJECT;
                if live && rec.hashes != *h {
                    rec.hashes = *h;
                    n = n.saturating_add(1);
                }
            }
            Ok(n)
        })
    }

    async fn request_restart(&self, r: RestartWrite) -> Result<(), StoreError> {
        self.write(|s| {
            let live = s
                .agents
                .get(&r.agent)
                .is_some_and(|a| a.deleted_at.is_none());
            if !live {
                return Err(StoreError::NotFound);
            }
            if let Some(key) = &r.key {
                s.insert_request(key, r.result_json, r.at, r.since)?;
            }
            let rec = s.agents.get_mut(&r.agent).ok_or(StoreError::NotFound)?;
            // A pending recreate is never replaced by an in-place request.
            let kept = rec
                .restart_request
                .as_ref()
                .is_some_and(|h| h.survives(&r.request));
            if !kept {
                rec.restart_request = Some(r.request);
            }
            Ok(())
        })
    }
}

#[async_trait]
impl RuntimeOpRepo for FakeStore {
    async fn observe_legacy_stop(
        &self,
        expected: RuntimeOp,
        o: fort_store::types::LegacyStopObservationV1,
        now: TimestampMs,
    ) -> Result<fort_store::types::StopJournal, StoreError> {
        self.write(|s| s.observe_legacy_stop(&expected, o, now))
    }
    async fn issue_stop(
        &self,
        op: NewRuntimeOp,
        c: fort_store::types::StopContextV1,
    ) -> Result<RuntimeOp, StoreError> {
        self.write(|s| s.issue_stop(op, c))
    }
    async fn issue_unnamed_stop(
        &self,
        op: NewRuntimeOp,
        c: fort_store::types::StopContextV2,
    ) -> Result<RuntimeOp, StoreError> {
        self.write(|s| s.issue_unnamed_stop(op, c))
    }
    async fn stop_journal(
        &self,
        id: OpId,
    ) -> Result<Option<fort_store::types::StopJournal>, StoreError> {
        self.read(|s| s.stop_journal(id))
    }
    async fn finish_stop(
        &self,
        id: OpId,
        expected: Option<fort_store::types::StopSettlementV1>,
        next: fort_store::types::StopSettlementV1,
        now: TimestampMs,
    ) -> Result<fort_store::types::StopJournal, StoreError> {
        self.write(|s| s.finish_stop(id, expected.as_ref(), next, now))
    }
    async fn abandon_unsent_stop(
        &self,
        expected: RuntimeOp,
        now: TimestampMs,
    ) -> Result<RuntimeOp, StoreError> {
        self.write(|s| s.abandon_stop(&expected, now))
    }
    async fn issue(&self, op: NewRuntimeOp) -> Result<RuntimeOp, StoreError> {
        self.write(|s| {
            let org = s.op_org(&op);
            s.issue_op(op, org)
        })
    }

    async fn open_ops(&self) -> Result<Vec<RuntimeOp>, StoreError> {
        self.read(|s| {
            let mut rows: Vec<RuntimeOp> = s
                .ops
                .values()
                .filter(|o| o.state == OpState::Issued)
                .cloned()
                .collect();
            rows.sort_by_key(|o| (ts_key(o.created_at), o.id));
            Ok(rows)
        })
    }

    async fn unsettled_writes(&self, since: TimestampMs) -> Result<Vec<RuntimeOp>, StoreError> {
        self.read(|s| {
            let mut rows: Vec<_> = s
                .ops
                .values()
                .filter(|o| {
                    if o.kind == OpKind::StopSandbox && s.stop_contexts.contains_key(&o.id) {
                        return o.updated_at >= since && s.stop_owed(o);
                    }
                    o.updated_at >= since
                        && o.attempts > 0
                        && (o.state == OpState::Abandoned
                            || (o.kind == OpKind::StopSandbox
                                && o.state == OpState::Failed
                                && !matches!(o.last_error.as_str(), "denied" | "not_found"))
                            || (o.state == OpState::Failed
                                && matches!(
                                    o.last_error.as_str(),
                                    "unavailable" | "timeout" | "answer_lost"
                                )))
                })
                .cloned()
                .collect();
            rows.sort_by_key(|o| (ts_key(o.updated_at), o.id));
            Ok(rows)
        })
    }

    async fn get(&self, id: OpId) -> Result<Option<RuntimeOp>, StoreError> {
        self.read(|s| Ok(s.ops.get(&id).cloned()))
    }

    async fn attempt(&self, id: OpId) -> Result<RuntimeOp, StoreError> {
        self.write(|s| {
            let op = s.ops.get_mut(&id).ok_or(StoreError::NotFound)?;
            if op.state != OpState::Issued {
                return Err(StoreError::Conflict);
            }
            op.attempts = op.attempts.saturating_add(1);
            Ok(op.clone())
        })
    }

    async fn finish(&self, id: OpId, o: OpOutcome, now: TimestampMs) -> Result<(), StoreError> {
        self.write(|s| s.finish_op(id, o, now))
    }

    async fn purge_final_before(&self, before: TimestampMs, limit: u32) -> Result<u64, StoreError> {
        self.write(|s| {
            let doomed: Vec<OpId> = s
                .ops
                .values()
                .filter(|o| {
                    o.state != OpState::Issued
                        && o.updated_at < before
                        && (o.kind != OpKind::StopSandbox || s.stop_purgeable(o))
                })
                .map(|o| o.id)
                .take(usize::try_from(limit).unwrap_or(usize::MAX))
                .collect();
            for id in &doomed {
                s.ops.remove(id);
                s.stop_legacy.remove(id);
                s.stop_contexts.remove(id);
                s.stop_settlements.remove(id);
            }
            Ok(u64::try_from(doomed.len()).unwrap_or(u64::MAX))
        })
    }
}
