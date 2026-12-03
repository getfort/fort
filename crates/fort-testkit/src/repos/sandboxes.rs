//! `SandboxMapRepo`: at most one live sandbox per agent (RTM-008).

use async_trait::async_trait;
use fort_core::runtime::{SandboxName, WorkspaceRef};
use fort_core::{AgentId, SandboxId};
use fort_store::StoreError;
use fort_store::repos::SandboxMapRepo;
use fort_store::types::{
    AgentStatus, LinkSandbox, OpKind, OpState, RecordPolicy, SandboxRecord, TimestampMs,
};

use super::{FakeStore, State};

impl State {
    fn link_sandbox(
        &mut self,
        l: LinkSandbox,
        expected: Option<AgentStatus>,
    ) -> Result<SandboxRecord, StoreError> {
        let agent = self.agents.get(&l.agent_id).ok_or(StoreError::NotFound)?;
        // A stale or foreign link: the agent moved on or was removed, or the op is not this
        // generation's `create_sandbox` (design/06 §3.10, §3.11); or its status changed since
        // it was read (`link_expecting`).
        let moved = expected.is_some_and(|e| agent.status != e);
        if agent.generation != Some(l.generation) || agent.deleted_at.is_some() || moved {
            return Err(StoreError::Conflict);
        }
        let org = agent.org_id.clone();
        let op = self.ops.get(&l.op).ok_or(StoreError::NotFound)?;
        if op.agent_id != Some(l.agent_id)
            || op.generation != Some(l.generation)
            || op.kind != OpKind::CreateSandbox
        {
            return Err(StoreError::Conflict);
        }
        if !self.bundles.contains_key(&l.bundle_hash) {
            return Err(StoreError::Constraint("sandboxes_bundle"));
        }
        let rows = self.sandboxes.values();
        let clash = |f: &dyn Fn(&SandboxRecord) -> bool| rows.clone().any(f);
        if self.sandboxes.contains_key(&l.sandbox_id) {
            return Err(StoreError::Constraint("sandboxes_pkey"));
        }
        if clash(&|r| r.agent_id == l.agent_id && r.ended_at.is_none()) {
            return Err(StoreError::Constraint("sandboxes_one_live"));
        }
        if clash(&|r| r.agent_id == l.agent_id && r.generation == l.generation) {
            return Err(StoreError::Constraint("sandboxes_agent_generation"));
        }
        if clash(&|r| r.workspace == l.workspace && r.name == l.name) {
            return Err(StoreError::Constraint("sandboxes_name"));
        }
        let rec = SandboxRecord {
            sandbox_id: l.sandbox_id,
            org_id: org,
            agent_id: l.agent_id,
            generation: l.generation,
            name: l.name,
            workspace: l.workspace,
            policy_version: 0,
            policy_hash: String::new(),
            bundle_hash: l.bundle_hash,
            hashes: l.hashes,
            last_op_id: l.op,
            adopted: l.adopted,
            created_at: l.now,
            ended_at: None,
        };
        // `op → succeeded` is conditional on the op being `issued`, like every journal move.
        let op = self.ops.get_mut(&l.op).ok_or(StoreError::NotFound)?;
        if op.state != OpState::Issued {
            return Err(StoreError::Conflict);
        }
        op.state = OpState::Succeeded;
        op.updated_at = l.now;
        self.sandboxes.insert(rec.sandbox_id.clone(), rec.clone());
        if let Some(agent) = self.agents.get_mut(&l.agent_id) {
            agent.status = l.agent_status;
            agent.updated_at = l.now;
        }
        Ok(rec)
    }

    /// The live sandbox `id` (`NotFound` when absent, `Conflict` when ended).
    fn live_sandbox(&mut self, id: &SandboxId) -> Result<&mut SandboxRecord, StoreError> {
        let rec = self.sandboxes.get_mut(id).ok_or(StoreError::NotFound)?;
        if rec.ended_at.is_some() {
            return Err(StoreError::Conflict);
        }
        Ok(rec)
    }
}

#[async_trait]
impl SandboxMapRepo for FakeStore {
    async fn live_for_agent(&self, a: AgentId) -> Result<Option<SandboxRecord>, StoreError> {
        self.read(|s| {
            Ok(s.sandboxes
                .values()
                .find(|r| r.agent_id == a && r.ended_at.is_none())
                .cloned())
        })
    }

    async fn by_sandbox_id(&self, id: &SandboxId) -> Result<Option<SandboxRecord>, StoreError> {
        self.read(|s| Ok(s.sandboxes.get(id).cloned()))
    }

    async fn by_name(
        &self,
        ws: &WorkspaceRef,
        n: &SandboxName,
    ) -> Result<Option<SandboxRecord>, StoreError> {
        self.read(|s| {
            Ok(s.sandboxes
                .values()
                .find(|r| &r.workspace == ws && &r.name == n)
                .cloned())
        })
    }

    async fn live_all(&self) -> Result<Vec<SandboxRecord>, StoreError> {
        self.read(|s| {
            Ok(s.sandboxes
                .values()
                .filter(|r| r.ended_at.is_none())
                .cloned()
                .collect())
        })
    }

    async fn link(&self, l: LinkSandbox) -> Result<SandboxRecord, StoreError> {
        self.write(|s| s.link_sandbox(l, None))
    }

    async fn link_expecting(
        &self,
        l: LinkSandbox,
        expected: AgentStatus,
    ) -> Result<SandboxRecord, StoreError> {
        self.write(|s| s.link_sandbox(l, Some(expected)))
    }

    async fn record_policy(&self, p: RecordPolicy) -> Result<(), StoreError> {
        self.write(|s| {
            let rec = s.live_sandbox(&p.sandbox_id)?;
            rec.policy_version = p.policy_version;
            rec.policy_hash = p.policy_hash;
            rec.bundle_hash = p.bundle_hash;
            rec.hashes = p.hashes;
            rec.last_op_id = p.op;
            Ok(())
        })
    }

    async fn end(&self, id: &SandboxId, at: TimestampMs) -> Result<(), StoreError> {
        self.write(|s| {
            s.live_sandbox(id)?.ended_at = Some(at);
            Ok(())
        })
    }
}
