//! Drift detection and correction through the workers (design/06 §3.9; RTM-009, RTM-010; V21–V23).

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::many_single_char_names,
    reason = "tests: a failed setup or assertion should panic"
)]

use fort_core::runtime::{RuntimeError, SandboxPhase};
use fort_reconciler::QueueKey;
use fort_store::types::AgentStatus;
use fort_testkit::RuntimeMethod as M;

mod support;

use support::exec::ExecWorld;
use support::faults::{ids, sref};

fn pos(kinds: &[String], k: &str) -> usize {
    kinds
        .iter()
        .position(|x| x == k)
        .unwrap_or_else(|| panic!("{k} in {kinds:?}"))
}

// contract: RTM-010 (V21: an out-of-band policy is recorded, then corrected by `UpdateConfig`;
// `drift_corrected` once the corrective revision is loaded)
#[tokio::test]
async fn rtm_010_policy_drift_corrected() {
    let x = ExecWorld::new();
    let (agents, h) = x.running(&["worker"]).await;
    let a = agents[0].id;
    let s = sref(&x.live(a).await);
    let updates = ids(&x, M::UpdatePolicy).len();
    x.runtime.inner.oob_update_policy(&s, "sha256:oob").unwrap();
    x.until(&h, QueueKey::Agent(a), "the drift corrected", async || {
        x.runtime.inner.tick();
        x.kinds(a).iter().any(|k| k == "drift_corrected")
    })
    .await;
    let kinds = x.kinds(a);
    assert!(pos(&kinds, "drift_detected") < pos(&kinds, "policy_update_requested"));
    assert!(pos(&kinds, "policy_update_requested") < pos(&kinds, "drift_corrected"));
    assert_eq!(
        ids(&x, M::UpdatePolicy).len(),
        updates + 1,
        "one corrective update"
    );
    let detected = kinds.iter().filter(|k| *k == "drift_detected").count();
    assert_eq!(detected, 1, "recorded once per episode: {kinds:?}");
}

// contract: RTM-010 (`drift_action = stop`: a durable hold that re-sends its Stop until the
// sandbox is down, and never starts it again)
#[tokio::test]
async fn rtm_010_drift_stop_holds() {
    let mut x = ExecWorld::new();
    x.w.deps.config.drift_action = fort_reconciler::config::DriftAction::Stop;
    let (agents, h) = x.running(&["worker"]).await;
    let a = agents[0].id;
    let s = sref(&x.live(a).await);
    let unavailable = RuntimeError::Unavailable {
        retry_after: std::time::Duration::ZERO,
    };
    x.runtime.inner.fail_next(M::Stop, unavailable, 1);
    x.runtime.inner.oob_update_policy(&s, "sha256:oob").unwrap();
    x.until(&h, QueueKey::Agent(a), "held and stopped", async || {
        x.runtime.inner.tick();
        let phase = x.runtime.inner.sandboxes().first().map(|o| o.phase);
        ids(&x, M::Stop).len() >= 2 && phase == Some(SandboxPhase::Stopped)
    })
    .await;
    // Its completion evidence once the sandbox is down (gate 3 round 3).
    x.until(
        &h,
        QueueKey::Agent(a),
        "drift_corrected {stop}",
        async || {
            x.bodies(fort_core::ledger::StreamRef::Agent(a))
                .iter()
                .any(|b| {
                    matches!(b, fort_core::ledger::payload::EntryBody::DriftCorrected(c)
                if c.action == fort_core::ledger::payload::DriftAction::Stop)
                })
        },
    )
    .await;
    let r = x.row(a).await;
    assert_eq!(
        (r.status, r.status_reason.as_str()),
        (AgentStatus::Failed, "drift_stopped")
    );
    let h = x.restart(h).await;
    for _ in 0..3 {
        h.enqueue(QueueKey::Agent(a));
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    assert!(ids(&x, M::Start).is_empty(), "never started again");
}

// contract: RTM-010 (gate 3 sweep: a correction that fails leaves no foreign policy running
// under last-known-good; the agent is held, `failed/drift_stopped`, and its sandbox stopped)
#[tokio::test]
async fn rtm_010_failed_correction_holds() {
    let x = ExecWorld::new();
    let (agents, h) = x.running(&["worker"]).await;
    let a = agents[0].id;
    let s = sref(&x.live(a).await);
    let rejected = RuntimeError::Rejected {
        reason: fort_core::runtime::RejectReason {
            code: "INVALID_ARGUMENT".to_owned(),
            message: "refused".to_owned(),
        },
    };
    x.runtime.inner.fail_next(M::UpdatePolicy, rejected, 1);
    x.runtime.inner.oob_update_policy(&s, "sha256:oob").unwrap();
    x.until(&h, QueueKey::Agent(a), "held and stopped", async || {
        x.runtime.inner.tick();
        let r = x.row(a).await;
        let phase = x.runtime.inner.sandboxes().first().map(|o| o.phase);
        r.status_reason == "drift_stopped" && phase == Some(SandboxPhase::Stopped)
    })
    .await;
    assert!(
        x.kinds(a).iter().any(|k| k == "policy_update_failed"),
        "{:?}",
        x.kinds(a)
    );
}

// contract: RTM-010 (gate 3 round 8: a sandbox stopped out of band under a foreign policy is not
// started again; with `drift_action = stop` the hold replaces the planner's Start)
#[tokio::test]
async fn rtm_010_no_start_into_policy_drift() {
    let mut x = ExecWorld::new();
    x.w.deps.config.drift_action = fort_reconciler::config::DriftAction::Stop;
    let (agents, h) = x.running(&["worker"]).await;
    let a = agents[0].id;
    let s = sref(&x.live(a).await);
    let starts = ids(&x, M::Start).len();
    // Both before any pass sees either: a foreign policy, then the sandbox stopped.
    x.runtime.inner.oob_update_policy(&s, "sha256:oob").unwrap();
    x.runtime
        .inner
        .script_phases(&s, vec![(SandboxPhase::Stopped, 1)])
        .unwrap();
    x.runtime.inner.tick();
    x.until(&h, QueueKey::Agent(a), "held", async || {
        x.row(a).await.status_reason == "drift_stopped"
    })
    .await;
    assert_eq!(
        ids(&x, M::Start).len(),
        starts,
        "never started into the drift"
    );
}

async fn held(x: &ExecWorld, h: &fort_reconciler::Handle, a: fort_core::AgentId) {
    x.until(h, QueueKey::Agent(a), "held", async || {
        x.runtime.inner.tick();
        let r = x.w.deps.agents.get(a).await.unwrap().unwrap();
        r.status == AgentStatus::Failed && r.status_reason == "drift_stopped"
    })
    .await;
}

// contract: RTM-009 (V23: a stopped agent started out of band is stopped again and recorded)
#[tokio::test]
async fn rtm_009_oob_start_stopped_again() {
    let x = ExecWorld::new();
    let (agents, h) = x.running(&["worker"]).await;
    let a = agents[0].id;
    x.stop(fort_core::approval::StopScope::Agent(a), 1);
    x.status_is(&h, a, AgentStatus::Stopped).await;
    let stops = ids(&x, M::Stop).len();
    x.runtime.inner.oob_start(&sref(&x.live(a).await)).unwrap();
    x.until(&h, QueueKey::Agent(a), "stopped again", async || {
        ids(&x, M::Stop).len() > stops
    })
    .await;
    let kinds = x.kinds(a);
    assert!(
        kinds.iter().any(|k| k == "stop_violation_corrected"),
        "{kinds:?}"
    );
    assert!(pos(&kinds, "drift_detected") < kinds.len());
}

// contract: RTM-010 (gate 3 rounds 9 and 30, coordinator decision option 1: a stopped sandbox
// whose policy changed is never started under it when the stop is released; its correction
// cannot load until a start, so it is held at once, never left `updating`)
#[tokio::test]
async fn rtm_010_release_under_foreign_policy_holds() {
    let x = ExecWorld::new();
    let (agents, h) = x.running(&["worker"]).await;
    let a = agents[0].id;
    let s = sref(&x.live(a).await);
    x.stop(fort_core::approval::StopScope::Agent(a), 1);
    x.status_is(&h, a, AgentStatus::Stopped).await;
    x.runtime.inner.oob_update_policy(&s, "sha256:oob").unwrap();
    x.runtime.inner.defer_loads_while_stopped(true);
    let before = x.log.write_methods().len();
    x.release(fort_core::approval::StopScope::Agent(a));
    held(&x, &h, a).await;
    let after = x.log.write_methods()[before..].to_vec();
    assert!(!after.contains(&M::Start), "never started: {after:?}");
}

/// The agent lands in the drift hold.
// contract: RTM-010 (gate 3 rounds 10 and 30: a Start recovered after a restart is not sent under
// another's policy: settlement leaves it to the pass's drift check, which holds the stopped
// sandbox)
#[tokio::test]
async fn rtm_010_recovered_start_held_under_foreign_policy() {
    let mut x = ExecWorld::new();
    let (agents, h) = x.running(&["worker"]).await;
    let a = agents[0].id;
    let s = sref(&x.live(a).await);
    x.stop(fort_core::approval::StopScope::Agent(a), 1);
    x.status_is(&h, a, AgentStatus::Stopped).await;
    // The release's Start is sent, then the process stops before its answer.
    x.runtime.block(M::Start, None);
    x.release(fort_core::approval::StopScope::Agent(a));
    let limit = std::time::Instant::now() + std::time::Duration::from_secs(5);
    while x.runtime.waiting(M::Start) == 0 {
        assert!(std::time::Instant::now() < limit, "the Start was sent");
        h.enqueue(QueueKey::Agent(a));
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    x.runtime.inner.oob_update_policy(&s, "sha256:oob").unwrap();
    x.runtime.inner.defer_loads_while_stopped(true);
    let h = x.restart(h).await;
    let before = x.log.write_methods().len();
    x.runtime.release(M::Start, None);
    held(&x, &h, a).await;
    let after = x.log.write_methods()[before..].to_vec();
    assert!(!after.contains(&M::Start), "never started: {after:?}");
}

// contract: RTM-010 (gate 3 round 11: with `drift_action = stop`, a foreign policy that lands
// while the agent is updating holds it; the hold is never dropped for another update)
#[tokio::test]
async fn rtm_010_drift_stop_holds_while_updating() {
    let mut x = ExecWorld::new();
    x.w.deps.config.drift_action = fort_reconciler::config::DriftAction::Stop;
    let (agents, h) = x.running(&["worker"]).await;
    let a = agents[0].id;
    let s = sref(&x.live(a).await);
    let unavailable = RuntimeError::Unavailable {
        retry_after: std::time::Duration::ZERO,
    };
    x.runtime
        .inner
        .fail_next(M::UpdatePolicy, unavailable, 1_000);
    x.apply_many(2, vec![support::exec::network_change("worker")])
        .await;
    h.enqueue(QueueKey::Agent(a));
    x.until(&h, QueueKey::Agent(a), "updating", async || {
        x.status(a).await == AgentStatus::Updating
    })
    .await;
    x.runtime.inner.oob_update_policy(&s, "sha256:oob").unwrap();
    x.until(&h, QueueKey::Agent(a), "held and stopped", async || {
        x.runtime.inner.tick();
        let r = x.row(a).await;
        let phase = x.runtime.inner.sandboxes().first().map(|o| o.phase);
        r.status_reason == "drift_stopped" && phase == Some(SandboxPhase::Stopped)
    })
    .await;
}

// contract: RTM-010 (gate 3 round 15: drift is checked while a sent Start is still open; with
// `drift_action = stop` its hold stops the sandbox then, never only at `ready_timeout`)
#[tokio::test]
async fn rtm_010_drift_checked_beside_open_start() {
    let mut x = ExecWorld::new();
    x.w.deps.config.drift_action = fort_reconciler::config::DriftAction::Stop;
    let (agents, h) = x.running(&["worker"]).await;
    let (a, key) = (agents[0].id, QueueKey::Agent(agents[0].id));
    let s = sref(&x.live(a).await);
    x.stop(fort_core::approval::StopScope::Agent(a), 1);
    x.status_is(&h, a, AgentStatus::Stopped).await;
    // The release's Start answer is lost and the sandbox stays Starting: the Start stays open.
    let lost = support::faults::unavailable();
    x.runtime.inner.fail_next(M::Start, lost, 1);
    x.release(fort_core::approval::StopScope::Agent(a));
    h.enqueue(key);
    let five = std::time::Duration::from_secs(5);
    support::exec::within(five, "the Start", async || !ids(&x, M::Start).is_empty()).await;
    let starting = vec![(SandboxPhase::Starting, 1)];
    x.runtime.inner.script_phases(&s, starting).unwrap();
    x.runtime.inner.tick();
    x.passes(&h, key, 3).await;
    let open = x.open_ops().await;
    assert!(
        open.iter()
            .any(|o| o.kind == fort_store::types::OpKind::StartSandbox)
    );
    let stops = ids(&x, M::Stop).len();
    x.runtime.inner.oob_update_policy(&s, "sha256:oob").unwrap();
    x.passes(&h, key, 3).await;
    assert!(x.kinds(a).iter().any(|k| k == "drift_detected"));
    assert!(
        ids(&x, M::Stop).len() > stops,
        "the hold's Stop beside the open Start"
    );
    let r = x.row(a).await;
    assert_eq!(
        (r.status, r.status_reason.as_str()),
        (AgentStatus::Failed, "drift_stopped")
    );
}

// contract: RTM-010 (gate 3 round 17: a kept `failed` sandbox runs no planner row 13, so its
// image drift is held: the sandbox is stopped, never left running or restarted)
#[tokio::test]
async fn rtm_010_failed_kept_image_drift_held() {
    let x = ExecWorld::new();
    let (agents, h) = x.running(&["worker"]).await;
    let a = agents[0].id;
    let s = sref(&x.live(a).await);
    x.force(a, AgentStatus::Failed, "policy_update_failed", None)
        .await;
    x.runtime
        .inner
        .oob_set_image(&s, "registry.example/other@sha256:ee")
        .unwrap();
    x.until(&h, QueueKey::Agent(a), "held and stopped", async || {
        x.runtime.inner.tick();
        let r = x.row(a).await;
        let phase = x.runtime.inner.sandboxes().first().map(|o| o.phase);
        r.status_reason == "drift_stopped" && phase == Some(SandboxPhase::Stopped)
    })
    .await;
    assert!(x.kinds(a).iter().any(|k| k == "drift_detected"));
}
