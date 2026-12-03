//! An older journal read cannot hide a later running create after restart.
#![cfg(test)]
use super::*;
use fort_core::AgentRef;
use fort_core::ledger::payload::RuntimeWrite;
use fort_core::runtime::{SandboxPhase, SandboxRef};
use fort_store::repos::{AgentRepo, SandboxMapRepo};
use fort_store::types::{
    AgentStatus, BeginGeneration, OpState, StopJournal, StopOrigin, StopOwner,
};
use std::time::Duration;
use support::gated::Event;
use support::ledger_fault::LedgerFault;
use tokio::time::Instant;
use tokio_util::{sync::CancellationToken, task::TaskTracker};

struct Late {
    agent: AgentRef,
    sandbox: SandboxRef,
    create: OpId,
}

#[tokio::test]
async fn stp_006_older_stop_journal_cannot_hide_a_later_create() {
    // contract: STP-006
    // contract: RTM-003
    // contract: RTM-011
    let (x, old, agents) = interrupted_stop().await;
    x.advance(Duration::from_millis(1));
    let late = create(&x, agents[1].clone(), 191).await;
    let unproven = create(&x, agents[2].clone(), 192).await;
    x.runtime.inner.tick();
    let mut bad = x
        .runtime
        .get_agent(&unproven.sandbox)
        .await
        .unwrap()
        .unwrap();
    bad.labels.remove("fort.io/managed-by");
    x.runtime.inner.oob_add(bad);
    assert_ready_unlinked(&x, &late).await;
    assert_ready_unlinked(&x, &unproven).await;
    let open = x.w.store.open_ops().await.unwrap();
    let position = |id| open.iter().position(|op| op.id == id).unwrap();
    assert!(position(old.op.id) < position(late.create));
    let read = Read::StopJournal(old.op.id);
    x.faults().reads.hold(read, true);
    x.runtime.block(M::Adopt, None);
    let previous_lookups = lookups(&x, &unproven);
    let deadline = Instant::now() + FIVE_S;
    x.stop(StopScope::All, 193);
    x.w.deps.control.bootstrap(&x.w.deps).unwrap();
    let stopped = until(deadline, || stop_id(&x, &late).is_some()).await;
    let mismatch_read = if stopped {
        until(Instant::now() + FIVE_S, || {
            lookups(&x, &unproven) >= previous_lookups + 2
        })
        .await
    } else {
        false
    };
    let inventory_ready = x.w.deps.control.snapshot().inventory_ready;
    let old_after = x.w.store.stop_journal(old.op.id).await.unwrap().unwrap();
    x.w.deps.cancel.cancel();
    x.w.deps.tasks.close();
    tokio::time::timeout(FIVE_S, x.w.deps.tasks.wait())
        .await
        .unwrap();
    assert_retained(&x, read, &old, &old_after, inventory_ready);
    assert!(
        stopped,
        "SEMANTIC: later Ready create received no Stop within five seconds; raw={:?}",
        x.log.writes()
    );
    assert!(
        mismatch_read,
        "unproven peer completed its first verification"
    );
    assert!(
        stop_id(&x, &unproven).is_none(),
        "unproven peer is never stopped"
    );
    assert_intent(&x, &late, &old).await;
}

fn assert_retained(
    x: &ExecWorld,
    read: Read,
    old: &StopJournal,
    after: &StopJournal,
    inventory_ready: bool,
) {
    assert_eq!(x.faults().reads.waiting(read), 0, "owned read drained");
    assert!(
        x.faults().reads.count(read) > 0,
        "older journal read entered"
    );
    assert!(!inventory_ready, "unknown inventory cannot become ready");
    assert_eq!(after, old, "original unsent Stop remains immutable");
}

async fn interrupted_stop() -> (ExecWorld, StopJournal, Vec<AgentRef>) {
    let mut x = ExecWorld::flaky();
    let ledger = Arc::new(LedgerFault::new(x.ledger.clone(), "agent_stop_requested"));
    x.w.deps.ledger = ledger.clone();
    let agents = x.agents(&["worker", "late", "unproven"]).await;
    x.w.deploy(&agents[0]).await;
    x.w.deps.control.bootstrap(&x.w.deps).unwrap();
    tokio::time::timeout(FIVE_S, x.w.deps.control.ready())
        .await
        .unwrap()
        .unwrap();
    ledger.hold(true);
    x.stop(StopScope::Agent(agents[0].id), 190);
    let issued = tokio::time::timeout(FIVE_S, async {
        loop {
            if let Some(op) = ledger
                .attempts()
                .iter()
                .find_map(|record| match record.body() {
                    EntryBody::AgentStopRequested(intent) => Some(intent.op_id),
                    _ => None,
                })
            {
                break op;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await;
    reset_lifetime(&mut x).await;
    ledger.hold(false);
    let old =
        x.w.store
            .stop_journal(issued.expect("SETUP: actual held Stop intent"))
            .await
            .unwrap()
            .unwrap();
    assert_eq!(old.op.state, OpState::Issued);
    assert_eq!(old.op.attempts, 0);
    assert!(old.context.is_some() && old.settlement.is_none());
    assert!(x.runtime.entered(M::Stop).is_empty());
    x.release(StopScope::Agent(agents[0].id));
    (x, old, agents)
}

async fn reset_lifetime(x: &mut ExecWorld) {
    x.w.deps.cancel.cancel();
    x.w.deps.tasks.close();
    tokio::time::timeout(FIVE_S, x.w.deps.tasks.wait())
        .await
        .unwrap();
    x.w.deps.cancel = CancellationToken::new();
    x.w.deps.control = fort_reconciler::control::RestrictionControl::new(x.w.deps.cancel.clone());
    x.w.deps.runtime = x.w.deps.control.wrap_runtime(x.runtime.clone());
    x.w.deps.status =
        fort_reconciler::RuntimeStatus::new(x.w.deps.clock.clone(), x.w.deps.control.clone());
    x.w.deps.tasks = TaskTracker::new();
}

async fn create(x: &ExecWorld, agent: AgentRef, seed: u8) -> Late {
    let create = OpId::from_random([seed; 16]);
    let deployment = support::enforcer::deployment(&agent);
    let sandbox = x
        .runtime
        .create_agent(&deployment, &WorkspaceRef::new("proj").unwrap(), create)
        .await
        .unwrap()
        .sandbox;
    x.w.store
        .begin_generation(BeginGeneration {
            id: agent.id,
            expected_status: AgentStatus::Pending,
            expected_generation: None,
            op: create,
            target: sandbox.name.clone(),
            payload_digest: [seed; 32],
            now: x.w.deps.clock.now(),
        })
        .await
        .unwrap();
    x.w.store.attempt(create).await.unwrap();
    Late {
        agent,
        sandbox,
        create,
    }
}

async fn assert_ready_unlinked(x: &ExecWorld, late: &Late) {
    assert!(
        x.w.store
            .live_for_agent(late.agent.id)
            .await
            .unwrap()
            .is_none()
    );
    let observed = x.runtime.get_agent(&late.sandbox).await.unwrap().unwrap();
    assert_eq!(observed.phase, SandboxPhase::Ready);
    assert_eq!(observed.sandbox, late.sandbox);
    let row = AgentRepo::get(&*x.w.store, late.agent.id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(row.status, AgentStatus::Creating);
    let op = RuntimeOpRepo::get(&*x.w.store, late.create)
        .await
        .unwrap()
        .unwrap();
    assert_eq!((op.state, op.attempts), (OpState::Issued, 1));
}

fn key(late: &Late) -> String {
    format!(
        "{}/{}",
        late.sandbox.workspace.as_str(),
        late.sandbox.name.as_str()
    )
}
fn stop_id(x: &ExecWorld, late: &Late) -> Option<OpId> {
    x.log.all().into_iter().find_map(|event| match event {
        Event::Runtime {
            method: M::Stop,
            target,
            op,
        } if target == key(late) => op,
        _ => None,
    })
}
fn lookups(x: &ExecWorld, late: &Late) -> usize {
    x.runtime
        .entered(M::GetAgent)
        .iter()
        .filter(|target| **target == key(late))
        .count()
}
async fn until(deadline: Instant, done: impl Fn() -> bool) -> bool {
    tokio::time::timeout_at(deadline, async {
        while !done() {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .is_ok()
}
async fn assert_intent(x: &ExecWorld, late: &Late, old: &StopJournal) {
    let op = stop_id(x, late).unwrap();
    assert_ne!(op, old.op.id);
    assert!(
        x.bodies(StreamRef::Agent(late.agent.id))
            .iter()
            .any(|body| matches!(body,
        EntryBody::RuntimeWriteRequested(r) if r.op_id == op && r.write == RuntimeWrite::Stop
            && r.target == late.sandbox.name.as_str()
            && matches!(r.cause.as_str(), "stop_switch" | "stop_violation")))
    );
    let journal = x.w.store.stop_journal(op).await.unwrap().unwrap();
    let context = journal.context.unwrap();
    assert_eq!(context.target.sandbox, late.sandbox);
    assert_eq!(context.target.agent, late.agent.id);
    assert_eq!(
        context.target.origin,
        StopOrigin::Creating {
            create_op: late.create
        }
    );
    assert!(matches!(context.owner, StopOwner::Restriction { .. }));
    assert_ne!(context.lifetime, old.context.as_ref().unwrap().lifetime);
}
