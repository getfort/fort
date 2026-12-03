//! Drift cases from the gate-3 sweeps that the corrections of M08e2 must keep: what is recorded
//! while stopped, what waits on unknown readiness, what never corrects in place, and whose
//! revision is never taken for Fort's own.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    reason = "tests: a failed setup or assertion should panic"
)]

use std::time::Duration;

use fort_core::ledger::payload::{AgentChange, AgentSection, DriftAction, EntryBody};
use fort_core::runtime::SandboxPhase;
use fort_reconciler::QueueKey;
use fort_reconciler::config::DriftAction as Configured;
use fort_testkit::RuntimeMethod as M;

mod support;

use support::exec::{ExecWorld, FIVE_S, network_change, within};
use support::faults::{ids, sref};

fn update_corrections(x: &ExecWorld) -> usize {
    x.ledger
        .records()
        .iter()
        .filter(|r| {
            matches!(r.body(), EntryBody::DriftCorrected(c) if c.action == DriftAction::UpdatePolicy)
        })
        .count()
}

// contract: RTM-010 (a foreign image or policy on a sandbox that is stopped is recorded, not
// missed because nothing is running)
#[tokio::test]
async fn rtm_010_spec_drift_recorded_while_stopped() {
    let mut x = ExecWorld::new();
    x.w.deps.config.drift_action = Configured::Stop;
    let (agents, h) = x.running(&["worker"]).await;
    let a = agents[0].id;
    let s = sref(&x.live(a).await);
    x.runtime
        .inner
        .script_phases(&s, vec![(SandboxPhase::Stopped, 1)])
        .unwrap();
    x.runtime.inner.tick();
    x.runtime
        .inner
        .oob_set_image(&s, "registry.example/other@sha256:ee")
        .unwrap();
    x.until(
        &h,
        QueueKey::Agent(a),
        "the drift is recorded",
        async || {
            x.runtime.inner.tick();
            x.kinds(a).iter().any(|k| k == "drift_detected")
        },
    )
    .await;
}

// contract: RTM-010 (a correction is never sent while the sandbox's readiness is unknown: the
// update waits for a known phase)
#[tokio::test]
async fn rtm_010_correction_waits_on_unknown_readiness() {
    let x = ExecWorld::new();
    let (agents, h) = x.running(&["worker"]).await;
    let a = agents[0].id;
    let s = sref(&x.live(a).await);
    x.runtime
        .inner
        .fail_next(M::GetAgent, support::faults::unavailable(), 5);
    x.runtime.inner.oob_update_policy(&s, "sha256:oob").unwrap();
    for _ in 0..5 {
        h.enqueue(QueueKey::Agent(a));
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(
        ids(&x, M::UpdatePolicy).is_empty(),
        "no update while unknown"
    );
    x.until(&h, QueueKey::Agent(a), "corrected once known", async || {
        x.runtime.inner.tick();
        x.kinds(a).iter().any(|k| k == "drift_corrected")
    })
    .await;
}

// contract: RTM-013 (a static change under drift recreates the sandbox: the policy is never
// corrected in place on one that is about to be replaced)
#[tokio::test]
async fn rtm_013_creating_static_change_never_corrected_in_place() {
    let x = ExecWorld::new();
    let (agents, h) = x.running(&["worker"]).await;
    let a = agents[0].id;
    let s = sref(&x.live(a).await);
    x.runtime.inner.oob_update_policy(&s, "sha256:oob").unwrap();
    x.apply(
        2,
        support::hashes(2, 1),
        AgentChange::Changed,
        vec![AgentSection::Static],
    )
    .await;
    x.until(&h, QueueKey::Agent(a), "recreated", async || {
        x.runtime.inner.tick();
        ids(&x, M::CreateAgent).len() == 2
    })
    .await;
    assert!(
        ids(&x, M::UpdatePolicy).is_empty(),
        "never corrected in place"
    );
}

// contract: RTM-010 (a revision another op loaded is never recorded as the sandbox's own: the
// stored policy stays the one Fort loaded)
#[tokio::test]
async fn rtm_010_foreign_op_revision_never_recorded() {
    let mut x = ExecWorld::new();
    x.w.deps.config.drift_action = Configured::Stop;
    let (agents, h) = x.running(&["worker"]).await;
    let a = agents[0].id;
    let before = x.live(a).await;
    let s = sref(&before);
    x.runtime.inner.oob_update_policy(&s, "sha256:oob").unwrap();
    x.until(&h, QueueKey::Agent(a), "held", async || {
        x.runtime.inner.tick();
        x.row(a).await.status_reason == "drift_stopped"
    })
    .await;
    let after = x.live(a).await;
    assert_eq!(
        (after.policy_version, after.policy_hash),
        (before.policy_version, before.policy_hash),
        "the foreign revision is not recorded"
    );
}

// contract: RTM-010 (a planned network update on a drifted sandbox records the correction once,
// from the planner's own update)
#[tokio::test]
async fn rtm_010_planned_update_correction_recorded() {
    let x = ExecWorld::new();
    let (agents, h) = x.running(&["worker"]).await;
    let a = agents[0].id;
    let s = sref(&x.live(a).await);
    x.runtime.inner.oob_update_policy(&s, "sha256:oob").unwrap();
    x.apply_many(2, vec![network_change("worker")]).await;
    within(FIVE_S, "the planned update ends", async || {
        h.enqueue(QueueKey::Agent(a));
        x.runtime.inner.tick();
        update_corrections(&x) == 1
    })
    .await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(update_corrections(&x), 1, "once");
}
