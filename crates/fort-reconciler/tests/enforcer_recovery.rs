//! Identity safety through the spawned reconciler: a readable replacement is never stopped.
mod support;

use std::sync::Arc;

use fort_core::SandboxId;
use fort_core::approval::StopScope;
use fort_core::ledger::payload::EntryBody;
use fort_core::runtime::{Runtime, SandboxPhase};
use fort_reconciler::QueueKey;
use fort_store::repos::RuntimeOpRepo;
use fort_store::types::OpState;
use fort_testkit::RuntimeMethod as M;

use support::exec::{ExecWorld, FIVE_S, within};
use support::faults::{ids, sref};
use support::ledger_fault::LedgerFault;
use support::reads::Read;

async fn drain(x: &ExecWorld) {
    x.w.deps.cancel.cancel();
    x.w.deps.tasks.close();
    let drained = tokio::time::timeout(FIVE_S, x.w.deps.tasks.wait()).await;
    assert!(
        drained.is_ok(),
        "the original service lifetime drains: {drained:?}"
    );
}

#[tokio::test]
async fn rtm_003_worker_cannot_send_an_actors_unsent_stop_against_a_replacement() {
    // contract: RTM-003
    // contract: RTM-011
    let mut x = ExecWorld::flaky();
    x.w.deps.config.workers = 1;
    let ledger = Arc::new(LedgerFault::new(x.ledger.clone(), "agent_stop_requested"));
    x.w.deps.ledger = ledger.clone();
    let (agents, h) = x.running(&["worker"]).await;
    tokio::time::timeout(FIVE_S, x.w.deps.control.ready())
        .await
        .unwrap()
        .unwrap();
    let agent = agents[0].id;
    let mapped = x.live(agent).await;
    let target = sref(&mapped);
    x.faults().reads.hold(Read::AgentId(agent), true);
    ledger.hold(true);
    x.stop(StopScope::Agent(agent), 121);
    within(FIVE_S, "actor intent entered its held append", async || {
        !ledger.attempts().is_empty()
    })
    .await;
    let EntryBody::AgentStopRequested(intent) = ledger.attempts()[0].body().clone() else {
        panic!("the held evidence must identify the actor's exact Stop");
    };
    let original = RuntimeOpRepo::get(&*x.w.store, intent.op_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(original.attempts, 0);
    assert_eq!(original.state, OpState::Issued);
    assert!(ids(&x, M::Stop).is_empty());

    let mut foreign = x.runtime.inner.get_agent(&target).await.unwrap().unwrap();
    foreign.sandbox.id = Some(SandboxId::new("foreign-same-name").unwrap());
    foreign.labels.remove("fort.io/managed-by");
    foreign.phase = SandboxPhase::Ready;
    x.runtime.inner.oob_add(foreign.clone());

    h.enqueue(QueueKey::Agent(agent));
    within(FIVE_S, "the sole worker has a held lease", async || {
        x.faults().reads.waiting(Read::AgentId(agent)) > 0 && h.beat().oldest_idle().is_some()
    })
    .await;
    x.faults().reads.hold(Read::AgentId(agent), false);
    // Completion of the actual sole worker lease, rather than a read-entry count,
    // proves settlement/delegation reached its boundary before the assertion.
    within(FIVE_S, "the worker settlement pass completed", async || {
        h.beat().oldest_idle().is_none()
    })
    .await;
    let sent = ids(&x, M::Stop);
    let observed = x.runtime.inner.get_agent(&target).await.unwrap().unwrap();
    drain(&x).await;
    assert!(
        sent.is_empty(),
        "no actor or generic worker may Stop the readable replacement"
    );
    assert_eq!(observed.sandbox.id, foreign.sandbox.id);
    assert_eq!(observed.phase, SandboxPhase::Ready);
}
