//! A legacy stop whose abandonment committed but answered an error leaves recovery
//! inventory, so the enforcer retries it by id and its hold clears without a restart.

// Test helpers panic on failure; the no-panic rule covers production paths (engineering-standards §5).
#![allow(clippy::unwrap_used)]

mod support;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use async_trait::async_trait;
use fort_core::runtime::{AgentDeployment, ApplyId, OpId, RuntimeError};
use fort_core::{ActorRef, BundleHash, Generation, OrgId, TimestampMs};
use fort_store::StoreError;
use fort_store::repos::{ProjectRepo, RuntimeOpRepo};
use fort_store::types::{
    LegacyStopObservationV1, NewRuntimeOp, OpKind, OpOutcome, OpState, RuntimeOp, StopContextV1,
    StopJournal, StopSettlementV1,
};
use fort_testkit::FakeStore;
use support::exec::{FIVE_S, within};

/// Commits the first abandonment, then answers it with an error.
struct UncertainAbandon {
    inner: Arc<FakeStore>,
    armed: AtomicBool,
}

#[async_trait]
impl RuntimeOpRepo for UncertainAbandon {
    async fn issue(&self, op: NewRuntimeOp) -> Result<RuntimeOp, StoreError> {
        self.inner.issue(op).await
    }
    async fn observe_legacy_stop(
        &self,
        expected: RuntimeOp,
        o: LegacyStopObservationV1,
        now: TimestampMs,
    ) -> Result<StopJournal, StoreError> {
        self.inner.observe_legacy_stop(expected, o, now).await
    }
    async fn issue_stop(
        &self,
        op: NewRuntimeOp,
        context: StopContextV1,
    ) -> Result<RuntimeOp, StoreError> {
        self.inner.issue_stop(op, context).await
    }
    async fn stop_journal(&self, id: OpId) -> Result<Option<StopJournal>, StoreError> {
        self.inner.stop_journal(id).await
    }
    async fn finish_stop(
        &self,
        id: OpId,
        expected: Option<StopSettlementV1>,
        settlement: StopSettlementV1,
        now: TimestampMs,
    ) -> Result<StopJournal, StoreError> {
        self.inner.finish_stop(id, expected, settlement, now).await
    }
    async fn abandon_unsent_stop(
        &self,
        expected: RuntimeOp,
        now: TimestampMs,
    ) -> Result<RuntimeOp, StoreError> {
        let answer = self.inner.abandon_unsent_stop(expected, now).await?;
        if self.armed.swap(false, Ordering::AcqRel) {
            return Err(StoreError::Io);
        }
        Ok(answer)
    }
    async fn open_ops(&self) -> Result<Vec<RuntimeOp>, StoreError> {
        self.inner.open_ops().await
    }
    async fn unsettled_writes(&self, since: TimestampMs) -> Result<Vec<RuntimeOp>, StoreError> {
        self.inner.unsettled_writes(since).await
    }
    async fn get(&self, id: OpId) -> Result<Option<RuntimeOp>, StoreError> {
        self.inner.get(id).await
    }
    async fn attempt(&self, id: OpId) -> Result<RuntimeOp, StoreError> {
        self.inner.attempt(id).await
    }
    async fn finish(&self, id: OpId, o: OpOutcome, now: TimestampMs) -> Result<(), StoreError> {
        self.inner.finish(id, o, now).await
    }
    async fn purge_final_before(&self, before: TimestampMs, limit: u32) -> Result<u64, StoreError> {
        self.inner.purge_final_before(before, limit).await
    }
}

/// A legacy Stop row (no context) for the agent's first sandbox, never sent.
async fn legacy_stop(store: &FakeStore, agent: &fort_core::AgentRef) -> OpId {
    let name = fort_testkit::runtime::sandbox_name(agent.id, Generation::FIRST).unwrap();
    let op = OpId::from_random([62; 16]);
    store
        .issue(NewRuntimeOp {
            id: op,
            kind: OpKind::StopSandbox,
            agent_id: Some(agent.id),
            project_id: Some(agent.project_id),
            generation: Some(Generation::FIRST),
            target: name.as_str().to_owned(),
            payload_digest: [7; 32],
            now: support::at(1),
        })
        .await
        .unwrap();
    op
}

fn deployment(agent: &fort_core::AgentRef) -> AgentDeployment {
    AgentDeployment {
        agent: agent.clone(),
        generation: Generation::FIRST,
        bundle_hash: BundleHash::from_bytes([1; 32]),
        intent: support::intent(agent.project_name.as_str(), agent.name.as_str()),
        hashes: support::hashes(1, 1),
        applied_by: ActorRef::system(),
        apply_id: ApplyId::from_ulid(ulid::Ulid::from_parts(9, 1)),
    }
}

#[tokio::test]
async fn rtm_011_committed_legacy_abandonment_releases_its_hold() {
    // contract: RTM-011
    // contract: ENF-011
    let mut w = support::harness::World::new();
    // Nothing bootstraps the control on `main` yet; this test does it itself.
    w.deps.runtime = w.deps.control.wrap_runtime(w.runtime.clone());
    let agent = w.agent().await;
    let op = legacy_stop(&w.store, &agent).await;
    w.deps.ops = Arc::new(UncertainAbandon {
        inner: w.store.clone(),
        armed: AtomicBool::new(true),
    });
    let workspace = w
        .store
        .resolve(&OrgId::default(), &agent.project_id.to_string())
        .await
        .unwrap()
        .unwrap()
        .workspace;
    let d = deployment(&agent);
    w.deps.control.bootstrap(&w.deps).unwrap();
    within(FIVE_S, "the abandonment commits", async || {
        w.store
            .get(op)
            .await
            .unwrap()
            .is_some_and(|o| o.state == OpState::Abandoned)
    })
    .await;
    assert!(
        !w.store.open_ops().await.unwrap().iter().any(|o| o.id == op),
        "the committed abandonment has left recovery inventory"
    );
    let runtime = w.deps.runtime.clone();
    within(
        FIVE_S,
        "a create for the released name is admitted",
        async || {
            let attempt = runtime.create_agent(&d, &workspace, OpId::from_random([63; 16]));
            !matches!(attempt.await, Err(RuntimeError::Unavailable { .. }))
        },
    )
    .await;
    w.deps.cancel.cancel();
    w.deps.tasks.close();
    tokio::time::timeout(FIVE_S, w.deps.tasks.wait())
        .await
        .unwrap();
}
