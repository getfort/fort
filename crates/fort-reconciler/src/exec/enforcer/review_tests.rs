//! Opus A regressions: real actor/invoker, with observation-only private access.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use crate::support;
#[path = "review_completion_tests.rs"]
mod completion;
#[path = "review_lifecycle_tests.rs"]
mod lifecycle;
#[path = "review_offer_tests.rs"]
mod offer;
#[path = "review_periodic_tests.rs"]
mod periodic;
#[path = "review_retry_tests.rs"]
mod retry;

use super::*;
use fort_core::approval::StopScope;
use fort_core::ledger::{StreamRef, payload::EntryBody};
use fort_core::runtime::{AgentDeployment, ApplyId, Runtime, SandboxPhase};
use fort_store::types::{OpState, StopSettlementBasis};
use fort_testkit::RuntimeMethod as M;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use support::exec::{ExecWorld, FIVE_S};
use support::faults::{ids, sref};
use tokio::sync::oneshot;

type Barrier = (oneshot::Sender<()>, oneshot::Receiver<()>);
#[derive(Default)]
pub(super) struct ClaimHook {
    refuse: AtomicBool,
    claims: AtomicUsize,
    barrier: Mutex<Option<Barrier>>,
}
impl ClaimHook {
    // A per-actor fault at the actual last claim; never a fabricated RPC result.
    pub(super) fn refuses(&self) -> bool {
        self.claims.fetch_add(1, Ordering::SeqCst);
        self.refuse.load(Ordering::SeqCst)
    }
    fn hold_next(&self) -> (oneshot::Receiver<()>, oneshot::Sender<()>) {
        let (arrived, observed) = oneshot::channel();
        let (release, wait) = oneshot::channel();
        *lock(&self.barrier) = Some((arrived, wait));
        (observed, release)
    }
    pub(super) async fn boundary(&self) {
        let barrier = lock(&self.barrier).take();
        if let Some((arrived, wait)) = barrier {
            let _ = arrived.send(());
            let _ = wait.await;
        }
    }
}

async fn ticks(n: usize) {
    for _ in 0..n {
        tokio::time::advance(Duration::from_millis(10)).await;
        for _ in 0..8 {
            tokio::task::yield_now().await;
        }
    }
}
async fn until(mut check: impl FnMut() -> bool) -> bool {
    for _ in 0..200 {
        if check() {
            return true;
        }
        ticks(1).await;
    }
    check()
}
async fn drain(x: &ExecWorld) {
    x.runtime.hold_stop_answers(false);
    x.runtime.release(M::GetAgent, None);
    x.w.deps.cancel.cancel();
    x.w.deps.tasks.close();
    tokio::time::timeout(FIVE_S, x.w.deps.tasks.wait())
        .await
        .unwrap();
}
async fn mapped(names: &[&str]) -> (ExecWorld, Vec<SandboxRecord>) {
    let mut x = ExecWorld::flaky();
    let (agents, handle) = x.running(names).await;
    let mut rows = Vec::new();
    for agent in agents {
        rows.push(x.live(agent.id).await);
    }
    x.prepare_restart(handle).await;
    x.w.deps.control.bootstrap(&x.w.deps).unwrap();
    tokio::time::timeout(FIVE_S, x.w.deps.control.ready())
        .await
        .unwrap()
        .unwrap();
    (x, rows)
}
fn actor(x: &ExecWorld) -> Arc<Enforcer> {
    x.w.deps.control.enforcer().unwrap()
}
fn reads(x: &ExecWorld, key: &str) -> usize {
    x.runtime
        .entered(M::GetAgent)
        .iter()
        .filter(|k| *k == key)
        .count()
}
fn stopped(x: &ExecWorld, row: &SandboxRecord) -> usize {
    x.bodies(StreamRef::Agent(row.agent_id))
        .iter()
        .filter(|b| matches!(b, EntryBody::AgentStopped(_)))
        .count()
}
fn clean(e: &Enforcer) -> bool {
    lock(&e.jobs).is_empty() && lock(&e.debt).is_empty() && lock(&e.recovering).is_empty()
}
async fn end(x: &ExecWorld, row: &SandboxRecord) {
    x.w.deps
        .sandboxes
        .end(&row.sandbox_id, support::at(1))
        .await
        .unwrap();
}
fn deployment(agent: &fort_core::AgentRef) -> AgentDeployment {
    AgentDeployment {
        agent: agent.clone(),
        generation: fort_core::Generation::FIRST,
        bundle_hash: fort_core::BundleHash::from_bytes([1; 32]),
        intent: support::intent(agent.project_name.as_str(), agent.name.as_str()),
        hashes: support::hashes(1, 1),
        applied_by: fort_core::ActorRef::system(),
        apply_id: ApplyId::from_ulid(ulid::Ulid::from_parts(9, 1)),
    }
}
async fn rowless() -> ExecWorld {
    let x = ExecWorld::flaky();
    let a = x.agent().await;
    x.runtime
        .create_agent(
            &deployment(&a),
            &WorkspaceRef::new("proj").unwrap(),
            OpId::from_random([41; 16]),
        )
        .await
        .unwrap();
    x.runtime.inner.tick();
    x.w.deps.control.bootstrap(&x.w.deps).unwrap();
    tokio::time::timeout(FIVE_S, x.w.deps.control.ready())
        .await
        .unwrap()
        .unwrap();
    x
}
