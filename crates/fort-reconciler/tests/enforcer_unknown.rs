//! Unsupported interfaces are unknown restrictions, never empty successful inventory.
mod support;
use async_trait::async_trait;
use fort_core::runtime::{OpId, RuntimeError};
use fort_reconciler::QueueKey;
use fort_store::types::AgentStatus;
use fort_store::{
    StoreError,
    repos::RuntimeOpRepo,
    types::{NewRuntimeOp, OpOutcome, RuntimeOp, TimestampMs},
};
use fort_testkit::{FakeStore, RuntimeMethod as M};
use std::sync::Arc;
use std::time::Duration;
use support::exec::{ExecWorld, FIVE_S, within};

/// Deliberately omits `unsettled_writes` to exercise the actual trait default.
struct LegacyOps(Arc<FakeStore>);
#[async_trait]
impl RuntimeOpRepo for LegacyOps {
    async fn issue(&self, op: NewRuntimeOp) -> Result<RuntimeOp, StoreError> {
        self.0.issue(op).await
    }
    async fn open_ops(&self) -> Result<Vec<RuntimeOp>, StoreError> {
        self.0.open_ops().await
    }
    async fn get(&self, id: OpId) -> Result<Option<RuntimeOp>, StoreError> {
        RuntimeOpRepo::get(&*self.0, id).await
    }
    async fn attempt(&self, id: OpId) -> Result<RuntimeOp, StoreError> {
        self.0.attempt(id).await
    }
    async fn finish(
        &self,
        id: OpId,
        outcome: OpOutcome,
        now: TimestampMs,
    ) -> Result<(), StoreError> {
        self.0.finish(id, outcome, now).await
    }
    async fn purge_final_before(&self, before: TimestampMs, limit: u32) -> Result<u64, StoreError> {
        self.0.purge_final_before(before, limit).await
    }
}

#[tokio::test]
async fn enf_011_default_unsettled_inventory_refuses_readiness() {
    // contract: ENF-011
    let mut w = support::harness::World::new();
    let legacy = Arc::new(LegacyOps(w.store.clone()));
    assert!(matches!(
        legacy.unsettled_writes(support::at(0)).await,
        Err(StoreError::NotImplemented)
    ));
    w.deps.ops = legacy;
    w.deps.control.bootstrap(&w.deps).unwrap();
    within(FIVE_S, "other runtime observations complete", async || {
        let s = w.deps.control.snapshot();
        s.connected && s.governed && s.global_policy_active == Some(false)
    })
    .await;
    assert!(!w.deps.control.snapshot().inventory_ready);
    assert!(
        tokio::time::timeout(std::time::Duration::from_millis(20), w.deps.control.ready())
            .await
            .is_err()
    );
    w.deps.cancel.cancel();
    w.deps.tasks.close();
    tokio::time::timeout(FIVE_S, w.deps.tasks.wait())
        .await
        .unwrap();
}

#[tokio::test]
async fn enf_011_not_implemented_global_policy_keeps_runtime_unknown() {
    // contract: ENF-011
    let w = support::harness::World::new();
    w.runtime.fail_next(
        M::GlobalPolicyActive,
        RuntimeError::NotImplemented {
            what: "Runtime::global_policy_active",
        },
        u32::MAX,
    );
    w.deps.control.bootstrap(&w.deps).unwrap();
    within(FIVE_S, "global method actually queried", async || {
        w.runtime.calls().methods().contains(&M::GlobalPolicyActive)
    })
    .await;
    assert_eq!(w.deps.control.snapshot().global_policy_active, None);
    assert!(
        tokio::time::timeout(std::time::Duration::from_millis(20), w.deps.control.ready())
            .await
            .is_err()
    );
    w.deps.cancel.cancel();
    w.deps.tasks.close();
    tokio::time::timeout(FIVE_S, w.deps.tasks.wait())
        .await
        .unwrap();
}

/// Enqueues `agent` a few times while restrictions are unknown and returns every
/// runtime write that reached the underlying runtime after the first `setup` calls
/// (the fixture's own project and provider setup).
async fn writes_while_held(
    x: &ExecWorld,
    h: &fort_reconciler::Handle,
    agent: fort_core::AgentId,
    setup: usize,
) -> Vec<M> {
    for _ in 0..5 {
        h.enqueue(QueueKey::Agent(agent));
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    x.runtime
        .inner
        .calls()
        .methods()
        .into_iter()
        .skip(setup)
        .filter(|m| m.is_write())
        .collect()
}

async fn shut_down(x: &ExecWorld, h: fort_reconciler::Handle) {
    drop(h);
    x.w.deps.cancel.cancel();
    x.w.deps.tasks.close();
    let drained = tokio::time::timeout(FIVE_S, x.w.deps.tasks.wait()).await;
    assert!(drained.is_ok(), "the reconciler's tasks end at shutdown");
}

#[tokio::test]
async fn enf_011_spawned_worker_writes_nothing_until_restrictions_are_known() {
    // contract: ENF-011
    // Unknown global policy: real workers through Reconciler::spawn reach no write.
    let x = ExecWorld::new();
    x.runtime.block(M::GlobalPolicyActive, None);
    let agent = x.agent().await;
    let setup = x.runtime.inner.calls().methods().len();
    let h = x.spawn();
    within(FIVE_S, "the global-policy poll is held", async || {
        x.runtime.waiting(M::GlobalPolicyActive) > 0
    })
    .await;
    let writes = writes_while_held(&x, &h, agent.id, setup).await;
    assert!(
        writes.is_empty(),
        "no write while global policy is unknown: {writes:?}"
    );
    assert_ne!(x.status(agent.id).await, AgentStatus::Running);
    // The authoritative "no global policy" answer lets the same deploy go ahead.
    x.runtime.release(M::GlobalPolicyActive, None);
    x.status_is(&h, agent.id, AgentStatus::Running).await;
    assert!(
        !x.runtime.entered(M::CreateAgent).is_empty(),
        "the create goes out once restrictions are known"
    );
    shut_down(&x, h).await;
}

#[tokio::test]
async fn enf_011_spawned_worker_writes_nothing_with_unknown_inventory() {
    // contract: ENF-011
    // The trait-default `unsettled_writes` keeps inventory unknown, so no worker writes.
    let mut x = ExecWorld::new();
    x.w.deps.ops = Arc::new(LegacyOps(x.w.store.clone()));
    let agent = x.agent().await;
    let setup = x.runtime.inner.calls().methods().len();
    let h = x.spawn();
    within(
        FIVE_S,
        "the other runtime observations complete",
        async || {
            let s = x.w.deps.control.snapshot();
            s.connected && s.governed && s.global_policy_active == Some(false)
        },
    )
    .await;
    let writes = writes_while_held(&x, &h, agent.id, setup).await;
    assert!(
        writes.is_empty(),
        "no write while inventory is unknown: {writes:?}"
    );
    assert!(!x.w.deps.control.snapshot().inventory_ready);
    shut_down(&x, h).await;
}
