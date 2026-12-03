//! The runtime status over a live control: write results feed the `gateway_extension_auth`
//! state through the write-result hook, and the follower stamps reconnects.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    reason = "tests: a failed setup or assertion should panic"
)]

mod support;

use std::time::Duration;

use fort_core::ledger::payload::EntryBody;
use fort_core::runtime::{OpId, RuntimeError, SandboxName, SandboxRef, WorkspaceRef};
use fort_reconciler::model::ObservedAgent;
use fort_testkit::RuntimeMethod as M;
use support::exec::{ExecWorld, FIVE_S, within};

fn auth_denied() -> RuntimeError {
    RuntimeError::Denied {
        reason: "gateway_extension_auth".to_owned(),
    }
}

fn ghost() -> SandboxRef {
    SandboxRef {
        workspace: WorkspaceRef::new("proj").unwrap(),
        name: SandboxName::new("ghost").unwrap(),
        id: None,
    }
}

fn kinds(x: &ExecWorld) -> Vec<&'static str> {
    x.ledger
        .records()
        .iter()
        .map(|r| r.body().kind().as_str())
        .filter(|k| k.starts_with("runtime_"))
        .collect()
}

#[tokio::test]
async fn v32_write_hook_counts_admitted_calls_only_and_passes_results_through() {
    // contract: V32
    let x = ExecWorld::new();
    let a = x.agent().await;
    let d = support::enforcer::deployment(&a);
    // Not attached yet: every create is refused before it reaches the runtime, so none counts.
    x.runtime.inner.fail_next(M::CreateAgent, auth_denied(), 3);
    let w = WorkspaceRef::new("proj").unwrap();
    for n in 0..3_u8 {
        let refused =
            x.w.deps
                .runtime
                .create_agent(&d, &w, OpId::from_random([n; 16]))
                .await;
        assert!(matches!(refused, Err(RuntimeError::Unavailable { .. })));
    }
    assert!(!x.w.deps.status.snapshot().degraded);
    x.connected_durable().await;
    x.runtime.inner.fail_next(M::Delete, auth_denied(), 3);
    for n in 0..3_u8 {
        let answer =
            x.w.deps
                .runtime
                .delete(&ghost(), OpId::from_random([n; 16]))
                .await;
        assert_eq!(answer, Err(auth_denied()), "the answer passes through");
    }
    assert!(x.w.deps.status.snapshot().degraded);
    within(FIVE_S, "runtime_degraded is durable", async || {
        kinds(&x).contains(&"runtime_degraded")
    })
    .await;
    assert_eq!(
        kinds(&x)
            .iter()
            .filter(|k| **k == "runtime_degraded")
            .count(),
        1
    );
}

#[tokio::test]
async fn v32_start_results_never_reset_or_confirm_the_auth_state() {
    // contract: V32
    let x = ExecWorld::new();
    let (agents, _h) = x.running(&["worker"]).await;
    let sbx = support::faults::sref(&x.live(agents[0].id).await);
    let rt = &x.w.deps.runtime;
    let gone = ghost();
    // A Start the control admits; one refused while it re-learns the runtime is retried.
    let start_ok = async |n: u8| {
        within(FIVE_S, "Start admitted", async || {
            rt.start(&sbx, OpId::from_random([n; 16])).await.is_ok()
        })
        .await;
    };
    let del = |n: u8| rt.delete(&gone, OpId::from_random([n; 16]));
    x.runtime.inner.fail_next(M::Delete, auth_denied(), 3);
    assert!(del(1).await.is_err());
    // A Start `Denied{auth}` is not a denial the streak counts.
    x.runtime.inner.fail_next(M::Start, auth_denied(), 1);
    assert!(rt.start(&sbx, OpId::from_random([9; 16])).await.is_err());
    // Its restriction handling still applies: the control is unknown until the next poll.
    within(FIVE_S, "the control knows the runtime again", async || {
        let c = x.w.deps.control.snapshot();
        c.connected && c.governed && c.global_policy_active == Some(false)
    })
    .await;
    assert!(del(2).await.is_err());
    // A successful Start is not a validated result: it does not reset the streak.
    start_ok(10).await;
    assert!(!x.w.deps.status.snapshot().degraded, "two denials so far");
    assert!(del(3).await.is_err());
    assert!(x.w.deps.status.snapshot().degraded, "the third enters");
    // Nor does one confirm a recovery.
    start_ok(11).await;
    assert!(x.w.deps.status.snapshot().degraded);
    // A validated interceptor-bound write does (the interceptor ran and refused it).
    let refused = RuntimeError::Denied {
        reason: "interceptor".to_owned(),
    };
    x.runtime.inner.fail_next(M::Delete, refused, 1);
    assert!(del(4).await.is_err());
    assert!(!x.w.deps.status.snapshot().degraded);
    within(FIVE_S, "runtime_recovered is durable", async || {
        kinds(&x).contains(&"runtime_recovered")
    })
    .await;
}

#[tokio::test]
async fn status_follower_stamps_a_reconnect_after_a_failed_poll() {
    // contract: RTM-007
    let x = ExecWorld::new();
    let (agents, _h) = x.running(&["worker"]).await;
    let id = agents[0].id;
    let stamp = || {
        let mut o = ObservedAgent::default();
        x.w.deps.status.fill(id, &mut o);
        o.gateway.reconnected_at
    };
    assert_eq!(stamp(), None, "the first connect is not one");
    x.runtime.inner.fail_next(
        M::Info,
        RuntimeError::Unavailable {
            retry_after: Duration::ZERO,
        },
        1,
    );
    within(FIVE_S, "the reconnect is stamped", async || {
        stamp().is_some()
    })
    .await;
    let kinds = kinds(&x);
    assert_eq!(
        kinds.iter().filter(|k| **k == "runtime_connected").count(),
        2,
        "{kinds:?}"
    );
    assert!(x.w.deps.status.last_contact().is_some());
}

#[tokio::test]
async fn status_projects_global_policy_and_blocks_creates() {
    // contract: RTM-007
    let x = ExecWorld::new();
    let (_agents, _h) = x.running(&["worker"]).await;
    assert!(!x.w.deps.status.snapshot().creates_blocked);
    x.runtime.inner.oob_set_global_policy(true);
    assert!(x.w.deps.runtime.global_policy_active().await.unwrap());
    let s = x.w.deps.status.snapshot();
    assert!(s.global_policy_active && s.creates_blocked);
    within(FIVE_S, "the sighting is durable", async || {
        x.ledger
            .records()
            .iter()
            .any(|r| matches!(r.body(), EntryBody::GlobalPolicyDetected(_)))
    })
    .await;
}

#[tokio::test]
async fn rtm_010_enforcer_detections_are_counted_once() {
    // contract: RTM-010
    let x = ExecWorld::new();
    let (_agents, _h) = x.running(&["worker"]).await;
    x.runtime.inner.oob_set_global_policy(true);
    within(FIVE_S, "the detection is durable and counted", async || {
        x.w.deps
            .status
            .render_metrics()
            .contains("fort_runtime_drift_total{kind=\"global_policy_active\"} 1")
    })
    .await;
    // The Stop's retries and later passes do not count it again.
    tokio::time::sleep(Duration::from_millis(1_500)).await;
    let detected = x
        .ledger
        .records()
        .iter()
        .filter(|r| matches!(r.body(), EntryBody::DriftDetected(_)))
        .count();
    assert_eq!(detected, 1);
    assert!(
        x.w.deps
            .status
            .render_metrics()
            .contains("fort_runtime_drift_total{kind=\"global_policy_active\"} 1\n")
    );
}
