//! RTM-011 for the writes M08e2 adds: an orphan's Delete, a policy correction's update and a
//! drift recreate's Delete and Create, and the re-link's store write. Each has an intent that
//! must be durable before the call, a result whose failure keeps the op open, and an op that a
//! cancelled pass leaves for the next one.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::too_many_lines,
    reason = "tests: a failed setup or assertion should panic"
)]

use std::sync::Arc;
use std::time::Duration;

use fort_core::AgentId;
use fort_core::runtime::SandboxPhase;
use fort_reconciler::QueueKey;
use fort_store::repos::{RuntimeOpRepo, SandboxMapRepo as _};
use fort_store::types::{OpKind, OpState};
use fort_testkit::RuntimeMethod as M;

mod support;

use support::adopt_world::{RESYNC, restored, sandbox};
use support::exec::{ExecWorld, within};
use support::faults::{Step, ids, unavailable};
use support::ledger_fault::LedgerFault;

fn stray(n: u128) -> AgentId {
    AgentId::from_ulid(ulid::Ulid::from_parts(7, n))
}

/// An orphan that is down already, so only its Delete is left to send.
fn stopped_orphan(n: u128) -> fort_core::runtime::SandboxObservation {
    let mut s = sandbox(stray(n), &[]);
    s.phase = SandboxPhase::Stopped;
    s
}

fn gone(x: &ExecWorld) -> bool {
    let all = x.runtime.inner.sandboxes();
    all.iter().all(|s| s.sandbox.name.as_str() != "orphan1")
}

async fn open_deletes(x: &ExecWorld) -> usize {
    let open = x.open_ops().await;
    open.iter()
        .filter(|o| o.kind == OpKind::DeleteSandbox && o.agent_id.is_none())
        .count()
}

// contract: RTM-011 (an orphan's Delete leaves only after its `runtime_write_requested` is
// durable; a failed intent leaves no op open and no call, and the next pass sends it once)
#[tokio::test(start_paused = true)]
async fn rtm_011_orphan_delete_intent_failure_sends_no_delete() {
    let mut x = ExecWorld::new();
    let ledger = Arc::new(LedgerFault::new(
        x.ledger.clone(),
        "runtime_write_requested",
    ));
    x.w.deps.ledger = ledger.clone();
    x.agent().await;
    x.runtime.inner.oob_add(stopped_orphan(1));
    ledger.fail(true);
    let _h = x.spawn();
    within(RESYNC, "the intent is tried", async || {
        !ledger.attempts().is_empty()
    })
    .await;
    tokio::time::sleep(Duration::from_secs(3)).await;
    assert!(
        ids(&x, M::Delete).is_empty(),
        "no Delete without its intent"
    );
    assert_eq!(open_deletes(&x).await, 0, "the unsent op is not left open");
    ledger.fail(false);
    within(RESYNC, "deleted once the intent is durable", async || {
        gone(&x)
    })
    .await;
    assert_eq!(ids(&x, M::Delete).len(), 1);
}

// contract: RTM-011 (the orphan Delete's op is finished after its call: when that write fails the
// op stays open, and the next pass over the sandbox ends it before a fresh op is sent)
#[tokio::test(start_paused = true)]
async fn rtm_011_orphan_delete_result_failure_keeps_op_open() {
    let mut x = ExecWorld::flaky();
    x.agent().await;
    x.runtime.inner.oob_add(stopped_orphan(1));
    // The Delete's accepted answer is lost: the op cannot be finished, so it stays open.
    x.runtime
        .inner
        .fail_after_apply(M::Delete, support::faults::unavailable(), 1);
    x.flaky.as_ref().unwrap().fail_at(Step::Finish, 1);
    let h = x.spawn();
    within(RESYNC, "the Delete is sent", async || {
        !ids(&x, M::Delete).is_empty()
    })
    .await;
    within(RESYNC, "the orphan is gone", async || gone(&x)).await;
    assert_eq!(open_deletes(&x).await, 1, "the unfinished op stays open");
    let h = x.restart(h).await;
    within(RESYNC, "settled after a restart", async || {
        open_deletes(&x).await == 0
    })
    .await;
    assert_eq!(ids(&x, M::Delete).len(), 1, "no second Delete");
    drop(h);
}

/// A labelled sandbox of a present agent whose row is lost, and the op id its annotations name.
async fn lost_sandbox(x: &ExecWorld) -> (AgentId, fort_core::runtime::OpId) {
    let a = x.w.agent().await;
    let annotations = restored(&x.w, a.id).await;
    let op: fort_core::runtime::OpId = annotations[0].1.parse().unwrap();
    x.runtime.inner.oob_add(sandbox(a.id, &annotations));
    (a.id, op)
}

fn stops_of_orphan(x: &ExecWorld) -> usize {
    let writes = x.runtime.inner.calls().writes();
    writes
        .iter()
        .filter(|c| c.target.ends_with("orphan1") && c.method == M::Stop)
        .count()
}

// contract: RTM-011 (the re-link's first write is its create op: when that fails nothing is
// linked, the sandbox is never stopped as an orphan, and the next try links it)
#[tokio::test(start_paused = true)]
async fn rtm_011_relink_intent_failure_sends_no_link() {
    let x = ExecWorld::flaky();
    let (agent, _op) = lost_sandbox(&x).await;
    x.faults().fail_at(Step::Issue, u32::MAX);
    let _h = x.spawn();
    tokio::time::sleep(Duration::from_secs(3)).await;
    assert!(x.w.store.live_for_agent(agent).await.unwrap().is_none());
    assert_eq!(stops_of_orphan(&x), 0, "never an orphan");
    x.faults().fail_at(Step::Issue, 0);
    within(RESYNC, "linked once the op can be issued", async || {
        x.w.store.live_for_agent(agent).await.unwrap().is_some()
    })
    .await;
    assert_eq!(stops_of_orphan(&x), 0);
}

// contract: RTM-011 (a link that fails leaves its create op open for the settlement that links
// the sandbox by that op id: never abandoned, never an orphan)
#[tokio::test(start_paused = true)]
async fn rtm_011_relink_result_failure_keeps_op_open() {
    let x = ExecWorld::flaky();
    let (agent, op) = lost_sandbox(&x).await;
    x.faults().fail_at(Step::Link, u32::MAX);
    let _h = x.spawn();
    tokio::time::sleep(Duration::from_secs(3)).await;
    let open = x.open_ops().await;
    assert!(
        open.iter()
            .any(|o| o.id == op && o.kind == OpKind::CreateSandbox),
        "the create op stays open: {open:?}"
    );
    assert_eq!(stops_of_orphan(&x), 0, "never an orphan");
    x.faults().fail_at(Step::Link, 0);
    within(RESYNC, "linked after the failure", async || {
        x.w.store.live_for_agent(agent).await.unwrap().is_some()
    })
    .await;
    let spent = RuntimeOpRepo::get(&*x.w.store, op).await.unwrap().unwrap();
    assert_ne!(spent.state, OpState::Abandoned);
}

// contract: RTM-011 (a pass cut after its link was written leaves the op open and the row
// linked: the restart finishes the bookkeeping, and never abandons the op or stops the sandbox)
#[tokio::test(start_paused = true)]
async fn rtm_011_cancelled_relink_keeps_its_op() {
    let mut x = ExecWorld::flaky();
    let (agent, op) = lost_sandbox(&x).await;
    x.faults().stall_after_link();
    let h = x.spawn();
    within(RESYNC, "the link is written", async || {
        x.w.store.live_for_agent(agent).await.unwrap().is_some()
    })
    .await;
    let h = x.restart(h).await;
    within(RESYNC, "the adoption is finished", async || {
        x.w.store
            .live_for_agent(agent)
            .await
            .unwrap()
            .is_some_and(|r| r.policy_version > 0)
    })
    .await;
    let spent = RuntimeOpRepo::get(&*x.w.store, op).await.unwrap().unwrap();
    assert_ne!(spent.state, OpState::Abandoned);
    assert_eq!(stops_of_orphan(&x), 0, "never an orphan");
    drop(h);
}

// contract: RTM-014 (an orphan's Stop whose answer is lost, the sandbox then up again: after a
// restart a new Stop op goes out once, from a fresh read that shows that exact sandbox up)
#[tokio::test(start_paused = true)]
async fn rtm_014_lost_quarantine_answer_restops_after_restart() {
    use fort_core::runtime::SandboxRef;
    let mut x = ExecWorld::new();
    x.runtime.inner.oob_add(sandbox(stray(1), &[]));
    x.runtime
        .inner
        .fail_after_apply(M::Stop, support::faults::unavailable(), 1);
    let h = x.spawn();
    within(RESYNC, "the first Stop applied", async || {
        !ids(&x, M::Stop).is_empty() && orphan_phase(&x) == Some(SandboxPhase::Stopped)
    })
    .await;
    let first = ids(&x, M::Stop)[0];
    let target: SandboxRef = x.runtime.inner.sandboxes()[0].sandbox.clone();
    x.runtime.inner.oob_start(&target).unwrap();
    let h = x.restart(h).await;
    within(RESYNC, "stopped again by a new op", async || {
        ids(&x, M::Stop).len() >= 2 && orphan_phase(&x) == Some(SandboxPhase::Stopped)
    })
    .await;
    let second = ids(&x, M::Stop)[1];
    assert_ne!(first, second);
    assert_eq!(ids(&x, M::Stop).len(), 2, "one fresh Stop, not a loop");
    drop(h);
}

fn orphan_phase(x: &ExecWorld) -> Option<SandboxPhase> {
    let all = x.runtime.inner.sandboxes();
    all.iter()
        .find(|s| s.sandbox.name.as_str() == "orphan1")
        .map(|s| s.phase)
}

// contract: ENF-011 (a relink is a permissive write: while the restriction state is unknown it
// waits, its discovery unacknowledged and the agent held; once the state is known it goes)
#[tokio::test(start_paused = true)]
async fn enf_011_relink_waits_while_control_is_unknown() {
    let x = ExecWorld::flaky();
    let (agent, _op) = lost_sandbox(&x).await;
    x.runtime
        .inner
        .fail_next(M::GlobalPolicyActive, unavailable(), u32::MAX);
    let _h = x.spawn();
    tokio::time::sleep(Duration::from_secs(3)).await;
    assert!(
        x.w.store.live_for_agent(agent).await.unwrap().is_none(),
        "not relinked while the restriction state is unknown"
    );
    assert_eq!(stops_of_orphan(&x), 0, "nor taken for an orphan");
    x.runtime
        .inner
        .fail_next(M::GlobalPolicyActive, unavailable(), 1);
    within(RESYNC, "relinked once known", async || {
        x.w.store.live_for_agent(agent).await.unwrap().is_some()
    })
    .await;
}

// contract: RTM-003 (a relink whose link keeps failing keeps the agent's creates held: no second
// sandbox is created beside the lost one)
#[tokio::test(start_paused = true)]
async fn rtm_003_failed_relink_keeps_the_collision_hold() {
    let x = ExecWorld::flaky();
    let (agent, _op) = lost_sandbox(&x).await;
    x.faults().fail_at(Step::Link, u32::MAX);
    let h = x.spawn();
    for _ in 0..10 {
        h.enqueue(QueueKey::Agent(agent));
        tokio::time::sleep(Duration::from_millis(300)).await;
    }
    assert!(
        x.runtime.entered(M::CreateAgent).is_empty(),
        "held: nothing is created beside it"
    );
    assert_eq!(stops_of_orphan(&x), 0, "never an orphan");
}
