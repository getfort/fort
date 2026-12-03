//! Tests the M08e2 plan keeps from the old branch, ported onto this world (impl-plan §4, §9.9),
//! and the removal of a drift-held agent (§9.10.2).
#![allow(
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::many_single_char_names,
    reason = "tests: a failed setup or assertion should panic"
)]

mod support;

use std::collections::HashSet;
use std::sync::Arc;
use std::time::Duration;

use fort_core::approval::StopScope;
use fort_core::ledger::StreamRef;
use fort_core::ledger::payload::{AgentChange, EntryBody};
use fort_core::runtime::{OpId, Runtime};
use fort_reconciler::QueueKey;
use fort_store::repos::RuntimeOpRepo;
use fort_store::types::{AgentStatus, StopOwner, WorkerStopPurpose};
use fort_testkit::RuntimeMethod as M;
use support::exec::{ExecWorld, within};
use support::faults::{Step, ids, sref, unavailable};
use support::ledger_fault::LedgerFault;

// contract: RTM-007 (V20: with the runtime not governed, no create is sent, the agent never
// becomes `creating`, and `runtime_not_governed` is recorded)
#[tokio::test]
async fn rtm_007_ungoverned_no_create() {
    let x = ExecWorld::new();
    let mut info = x.runtime.inner.info().await.unwrap();
    info.governed = false;
    info.missing = vec!["fort-audit".to_owned()];
    x.runtime.inner.set_info(info);
    let a = x.agent().await;
    let h = x.spawn();
    for _ in 0..5 {
        h.enqueue(QueueKey::Agent(a.id));
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    within(support::exec::FIVE_S, "runtime_not_governed", async || {
        x.bodies(StreamRef::System)
            .iter()
            .any(|b| matches!(b, EntryBody::RuntimeNotGoverned(_)))
    })
    .await;
    assert!(x.runtime.entered(M::CreateAgent).is_empty(), "no create");
    assert_ne!(x.status(a.id).await, AgentStatus::Creating);
}

// contract: RTM-009 (an out-of-band start of a stopped agent is stopped again at once, ahead of
// the agent's own backoff: the enforcer reads every target itself, whatever its worker's queue)
#[tokio::test]
async fn rtm_009_violation_stopped_ahead_of_backoff() {
    let x = ExecWorld::flaky();
    let (agents, h) = x.running(&["worker"]).await;
    let a = agents[0].id;
    x.stop(StopScope::Agent(a), 1);
    x.status_is(&h, a, AgentStatus::Stopped).await;
    // The agent's passes now fail at their first store write, so its key backs off.
    x.faults().fail_at(Step::Transition, u32::MAX);
    for _ in 0..5 {
        h.enqueue(QueueKey::Agent(a));
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let stops = ids(&x, M::Stop).len();
    x.runtime.inner.oob_start(&sref(&x.live(a).await)).unwrap();
    within(support::exec::FIVE_S, "stopped again", async || {
        ids(&x, M::Stop).len() > stops
    })
    .await;
}

/// A stopped agent whose `drift_detected` appends fail, then started out of band.
async fn violated_with_detection_failing() -> (
    ExecWorld,
    fort_reconciler::Handle,
    Arc<LedgerFault>,
    fort_core::AgentId,
    usize,
) {
    let mut x = ExecWorld::new();
    let ledger = Arc::new(LedgerFault::new(x.ledger.clone(), "drift_detected"));
    x.w.deps.ledger = ledger.clone();
    let (agents, h) = x.running(&["worker"]).await;
    let a = agents[0].id;
    x.stop(StopScope::Agent(a), 1);
    x.status_is(&h, a, AgentStatus::Stopped).await;
    let stops = ids(&x, M::Stop).len();
    ledger.fail(true);
    x.runtime.inner.oob_start(&sref(&x.live(a).await)).unwrap();
    (x, h, ledger, a, stops)
}

// contract: RTM-009 (a violation's detection is durable before its Stop's intent: the record of
// what was seen comes first in the agent's stream, retried until it lands)
#[tokio::test]
async fn rtm_009_violation_detection_before_its_stop_intent() {
    let (x, h, ledger, a, stops) = violated_with_detection_failing().await;
    within(support::exec::FIVE_S, "the detection tried", async || {
        !ledger.attempts().is_empty()
    })
    .await;
    ledger.fail(false);
    x.until(&h, QueueKey::Agent(a), "stopped again", async || {
        ids(&x, M::Stop).len() > stops
    })
    .await;
    let kinds = x.kinds(a);
    let detected = kinds.iter().position(|k| k == "drift_detected").unwrap();
    let intent = kinds
        .iter()
        .rposition(|k| k == "runtime_write_requested" || k == "agent_stop_requested")
        .unwrap();
    assert!(detected < intent, "{kinds:?}");
}

// contract: RTM-010 (a violation whose detection cannot be recorded is not stopped on that
// evidence: only the original Stop exists until the detection is durable, and it lands once)
#[tokio::test]
async fn rtm_010_failed_detection_precedes_its_stop() {
    let (x, h, ledger, a, stops) = violated_with_detection_failing().await;
    within(support::exec::FIVE_S, "the detection tried", async || {
        !ledger.attempts().is_empty()
    })
    .await;
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert_eq!(
        ids(&x, M::Stop).len(),
        stops,
        "no Stop before its detection"
    );
    ledger.fail(false);
    x.until(&h, QueueKey::Agent(a), "stopped again", async || {
        ids(&x, M::Stop).len() > stops
    })
    .await;
    let detections = x
        .bodies(StreamRef::Agent(a))
        .iter()
        .filter(|b| matches!(b, EntryBody::DriftDetected(_)))
        .count();
    assert_eq!(detections, 1, "recorded once");
}

// contract: RTM-010 (impl-plan §9.10.2: the removal of a drift-held agent issues its Stop with
// the removal's purpose, never the hold's: removal goes ahead of the hold)
#[tokio::test]
async fn rtm_010_removal_of_a_drift_held_agent_issues_a_removal_stop() {
    let mut x = ExecWorld::new();
    x.w.deps.config.drift_action = fort_reconciler::config::DriftAction::Stop;
    let (agents, h) = x.running(&["worker"]).await;
    let a = agents[0].id;
    let s = sref(&x.live(a).await);
    // The hold's Stop keeps failing, so the sandbox stays up and needs a Stop.
    x.runtime.inner.fail_next(M::Stop, unavailable(), u32::MAX);
    x.runtime.inner.oob_update_policy(&s, "sha256:oob").unwrap();
    x.until(&h, QueueKey::Agent(a), "held", async || {
        x.runtime.inner.tick();
        let r = x.row(a).await;
        r.status == AgentStatus::Failed && r.status_reason == "drift_stopped"
    })
    .await;
    let before: HashSet<OpId> = ids(&x, M::Stop).into_iter().collect();
    x.apply(2, support::hashes(1, 1), AgentChange::Removed, vec![])
        .await;
    let removal = async || {
        for op in ids(&x, M::Stop) {
            if before.contains(&op) {
                continue;
            }
            let row = RuntimeOpRepo::stop_journal(&*x.w.store, op).await.unwrap();
            if row.and_then(|r| r.context).is_some_and(|c| {
                matches!(
                    c.owner,
                    StopOwner::Worker {
                        purpose: WorkerStopPurpose::Removal,
                        ..
                    }
                )
            }) {
                return true;
            }
        }
        false
    };
    x.until(
        &h,
        QueueKey::Agent(a),
        "a Stop with the removal's purpose",
        async || {
            x.advance(Duration::from_secs(1));
            removal().await
        },
    )
    .await;
}
