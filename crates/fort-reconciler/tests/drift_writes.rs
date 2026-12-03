//! RTM-011 for the writes a drift correction makes: the policy update, and the recreate (Stop,
//! Delete, Create) that keeps its precedence over the correction. The detection is durable
//! before either; the intent is durable before the call; a failed result keeps its op open for
//! settlement; a pass cut in the middle leaves the same ops for the next lifetime.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::too_many_lines,
    reason = "tests: a failed setup or assertion should panic"
)]

use std::sync::Arc;

use fort_core::AgentId;
use fort_core::ledger::payload::{AgentChange, AgentSection};
use fort_reconciler::QueueKey;
use fort_store::types::OpKind;
use fort_testkit::RuntimeMethod as M;

mod support;

use support::exec::{ExecWorld, FIVE_S, within};
use support::faults::{ids, sref, unavailable};
use support::ledger_fault::LedgerFault;

/// A running agent under a fault on ledger kind `kind` (initially off), its sandbox's policy
/// replaced out of band.
async fn drifted(
    kind: &'static str,
) -> (
    ExecWorld,
    Arc<LedgerFault>,
    fort_reconciler::Handle,
    AgentId,
) {
    let mut x = ExecWorld::new();
    let ledger = Arc::new(LedgerFault::new(x.ledger.clone(), kind));
    x.w.deps.ledger = ledger.clone();
    // The drainer appends through the same fault: a refused `policy_updated` stays kept.
    x.w.deps.outbox = Arc::new(fort_testkit::repos::DrainingOutbox {
        store: x.w.store.clone(),
        ledger: ledger.clone(),
    });
    let (agents, h) = x.running(&["worker"]).await;
    let a = agents[0].id;
    (x, ledger, h, a)
}

async fn drift(x: &ExecWorld, a: AgentId) {
    let s = sref(&x.live(a).await);
    x.runtime.inner.oob_update_policy(&s, "sha256:oob").unwrap();
}

async fn open_of(x: &ExecWorld, kind: OpKind) -> usize {
    let open = x.open_ops().await;
    open.iter().filter(|o| o.kind == kind).count()
}

// contract: RTM-011 (the correction's `policy_update_requested` is durable before its
// UpdateConfig: when it fails the detection stays recorded, nothing is sent, and the next try
// sends one update)
#[tokio::test]
async fn rtm_011_drift_update_intent_failure_sends_no_update() {
    let (x, ledger, h, a) = drifted("policy_update_requested").await;
    ledger.fail(true);
    drift(&x, a).await;
    within(FIVE_S, "the intent is tried", async || {
        h.enqueue(QueueKey::Agent(a));
        !ledger.attempts().is_empty()
    })
    .await;
    assert!(ids(&x, M::UpdatePolicy).is_empty(), "no update without it");
    assert!(x.kinds(a).iter().any(|k| k == "drift_detected"));
    ledger.fail(false);
    x.until(&h, QueueKey::Agent(a), "corrected", async || {
        x.runtime.inner.tick();
        x.kinds(a).iter().any(|k| k == "drift_corrected")
    })
    .await;
    assert_eq!(ids(&x, M::UpdatePolicy).len(), 1);
}

// contract: RTM-011 (an update whose result record fails keeps its op open: it is settled by
// observation, never sent a second time, and `drift_corrected` waits for it)
#[tokio::test]
async fn rtm_011_drift_update_result_failure_keeps_op_open() {
    let (x, ledger, h, a) = drifted("policy_updated").await;
    ledger.fail(true);
    drift(&x, a).await;
    within(FIVE_S, "the result is tried", async || {
        x.runtime.inner.tick();
        h.enqueue(QueueKey::Agent(a));
        !ledger.attempts().is_empty()
    })
    .await;
    assert_eq!(open_of(&x, OpKind::UpdatePolicy).await, 1, "kept open");
    assert!(!x.kinds(a).iter().any(|k| k == "drift_corrected"));
    ledger.fail(false);
    x.until(&h, QueueKey::Agent(a), "corrected", async || {
        x.runtime.inner.tick();
        x.kinds(a).iter().any(|k| k == "drift_corrected")
    })
    .await;
    assert_eq!(ids(&x, M::UpdatePolicy).len(), 1, "never sent twice");
    assert_eq!(open_of(&x, OpKind::UpdatePolicy).await, 0);
}

// contract: RTM-011 (a restart between an update and its result keeps the op: the next
// lifetime settles that op and records the correction once)
#[tokio::test]
async fn rtm_011_cancelled_drift_update_keeps_its_op() {
    let (mut x, ledger, h, a) = drifted("policy_updated").await;
    ledger.fail(true);
    drift(&x, a).await;
    within(FIVE_S, "the result is tried", async || {
        x.runtime.inner.tick();
        h.enqueue(QueueKey::Agent(a));
        !ledger.attempts().is_empty()
    })
    .await;
    let op = ids(&x, M::UpdatePolicy)[0];
    let h = x.restart(h).await;
    ledger.fail(false);
    x.until(&h, QueueKey::Agent(a), "corrected", async || {
        x.runtime.inner.tick();
        let n = x
            .kinds(a)
            .iter()
            .filter(|k| *k == "drift_corrected")
            .count();
        n == 1
    })
    .await;
    assert_eq!(ids(&x, M::UpdatePolicy), [op], "the same op, sent once");
}

/// A running agent whose sandbox's policy was replaced out of band and whose bundle then
/// changes statically: the recreate keeps its precedence over the correction.
async fn recreating(
    kind: &'static str,
) -> (
    ExecWorld,
    Arc<LedgerFault>,
    fort_reconciler::Handle,
    AgentId,
) {
    let (x, ledger, h, a) = drifted(kind).await;
    ledger.fail(true);
    drift(&x, a).await;
    x.apply(
        2,
        support::hashes(2, 1),
        AgentChange::Changed,
        vec![AgentSection::Static],
    )
    .await;
    (x, ledger, h, a)
}

// contract: RTM-011 (a recreate under drift: the Delete and the Create each wait for their own
// intent, the detection is recorded first, and neither is sent while its intent fails)
#[tokio::test]
async fn rtm_011_drift_recreate_intent_failure_sends_no_write() {
    let (x, ledger, h, a) = recreating("runtime_write_requested").await;
    within(FIVE_S, "the intent is tried", async || {
        h.enqueue(QueueKey::Agent(a));
        !ledger.attempts().is_empty()
    })
    .await;
    let sent = x.log.write_methods();
    // The Stop's intent is the `redeploy_requested` row, which is durable; the Delete's own
    // intent is not, so it and the Create wait.
    assert_eq!(sent, [M::CreateAgent, M::Stop], "{sent:?}");
    assert!(x.kinds(a).iter().any(|k| k == "drift_detected"));
    ledger.fail(false);
    x.until(&h, QueueKey::Agent(a), "recreated", async || {
        ids(&x, M::CreateAgent).len() == 2
    })
    .await;
    let sent = x.log.write_methods();
    let delete = sent.iter().position(|m| *m == M::Delete).unwrap();
    assert!(delete < sent.iter().rposition(|m| *m == M::CreateAgent).unwrap());
}

// contract: RTM-011 (a recreate's Delete whose answer is lost keeps its op open: it is settled by
// observation, sent once, and the Create follows it)
#[tokio::test]
async fn rtm_011_drift_recreate_result_failure_keeps_op_open() {
    let (x, ledger, h, a) = recreating("runtime_write_requested").await;
    ledger.fail(false);
    x.runtime
        .inner
        .fail_after_apply(M::Delete, unavailable(), 1);
    x.until(&h, QueueKey::Agent(a), "recreated", async || {
        ids(&x, M::CreateAgent).len() == 2
    })
    .await;
    assert_eq!(
        ids(&x, M::Delete).len(),
        1,
        "the lost answer is not re-sent"
    );
    assert_eq!(
        open_of(&x, OpKind::DeleteSandbox).await,
        0,
        "and it settled"
    );
}

// contract: RTM-011 (a restart in the middle of a recreate keeps its ops: the same Delete is
// settled, never sent again, and one Create follows)
#[tokio::test]
async fn rtm_011_cancelled_drift_recreate_keeps_its_ops() {
    let (mut x, ledger, h, a) = recreating("runtime_write_requested").await;
    ledger.fail(false);
    x.runtime
        .inner
        .fail_after_apply(M::Delete, unavailable(), 1);
    within(FIVE_S, "the Delete is sent", async || {
        h.enqueue(QueueKey::Agent(a));
        !ids(&x, M::Delete).is_empty()
    })
    .await;
    let delete = ids(&x, M::Delete)[0];
    let h = x.restart(h).await;
    x.until(&h, QueueKey::Agent(a), "recreated", async || {
        ids(&x, M::CreateAgent).len() == 2
    })
    .await;
    assert_eq!(ids(&x, M::Delete), [delete], "the same op, sent once");
}

// contract: RTM-010
// contract: LED-017 (an update seen Loaded keeps its completion in the outbox before its result
// can fail: the append is refused, a newer revision replaces its own and fortd restarts, and the
// update still ends succeeded with its correction, never abandoned as lost)
#[tokio::test]
async fn rtm_010_completion_survives_a_failed_result_a_newer_revision_and_a_restart() {
    let (mut x, ledger, h, a) = drifted("policy_updated").await;
    ledger.fail(true);
    drift(&x, a).await;
    within(FIVE_S, "the result is tried", async || {
        x.runtime.inner.tick();
        h.enqueue(QueueKey::Agent(a));
        !ledger.attempts().is_empty()
    })
    .await;
    let op = ids(&x, M::UpdatePolicy)[0];
    let sandbox = sref(&x.live(a).await);
    x.runtime
        .inner
        .oob_update_policy(&sandbox, "sha256:later")
        .unwrap();
    x.runtime.inner.tick();
    let h = x.restart(h).await;
    ledger.fail(false);
    let corrected = |x: &ExecWorld| {
        x.ledger.records().iter().any(|r| {
            matches!(r.body(), fort_core::ledger::payload::EntryBody::DriftCorrected(c) if c.op_id == op)
        })
    };
    x.until(
        &h,
        QueueKey::Agent(a),
        "its correction recorded",
        async || {
            x.runtime.inner.tick();
            corrected(&x)
        },
    )
    .await;
    assert_eq!(
        support::faults::state(&x, op).await,
        fort_store::types::OpState::Succeeded,
        "never abandoned as lost"
    );
}
