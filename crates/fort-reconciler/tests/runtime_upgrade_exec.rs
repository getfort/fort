//! M26a's upgrade rule through the real reconciler and wrapped fakes: an old-runtime sandbox's
//! Stop really reaches the runtime with the agent's status unchanged, and a Start journalled
//! before the upgrade is never sent again (design/11 §3.15.2, no mixed versions).

// Test helpers panic on failure; the no-panic rule covers production paths (engineering-standards §5).
#![allow(
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::many_single_char_names
)]

mod support;

use std::time::Duration;

use fort_core::ledger::StreamRef;
use fort_core::ledger::payload::{EntryBody, RedeployCause};
use fort_core::runtime::{Condition, RuntimeError};
use fort_reconciler::QueueKey;
use fort_store::types::{AgentStatus, OpKind};
use fort_testkit::RuntimeMethod as M;
use support::exec::{ExecWorld, FIVE_S, within};
use support::faults::{ids, sref};

#[tokio::test]
async fn runtime_upgrade_stop_dispatched_failed_last_known_good() {
    // contract: STP-006 (the Stop is dispatched: the enforcer accepts the RuntimeUpgrade purpose)
    let x = ExecWorld::new();
    let (agents, h) = x.running(&["worker"]).await;
    let a = agents[0].id;
    let key = x.sandbox_key(a).await;
    let s = sref(&x.live(a).await);
    // The upgrade: the sandbox was created under OpenShell v0.1.5 (no version label), and the
    // agent is `failed` with its last-known-good sandbox still running.
    x.runtime.inner.oob_set_openshell_version(&s, None).unwrap();
    x.force(a, AgentStatus::Failed, "policy_update_failed", None)
        .await;
    h.enqueue(QueueKey::Agent(a));
    within(
        FIVE_S,
        "the old sandbox's Stop reached the runtime",
        async || x.runtime.entered(M::Stop).iter().any(|t| t == &key),
    )
    .await;
    x.passes(&h, QueueKey::Agent(a), 5).await;
    assert_eq!(x.status(a).await, AgentStatus::Failed, "status unchanged");
    assert!(!x.log.write_methods().contains(&M::Start), "never started");
    assert!(
        !x.log.write_methods().contains(&M::Delete),
        "kept for inspection"
    );
}

#[tokio::test]
async fn runtime_upgrade_stop_dispatched_running_readiness_unknown() {
    // contract: STP-006 (no read but the sandbox's own is needed to stop an old sandbox: here
    // `Runtime.info` fails, so governance is unknown and only restrictive rows run)
    let x = ExecWorld::new();
    let (agents, h) = x.running(&["worker"]).await;
    let a = agents[0].id;
    let key = x.sandbox_key(a).await;
    let s = sref(&x.live(a).await);
    x.runtime.inner.oob_set_openshell_version(&s, None).unwrap();
    x.runtime.inner.fail_next(
        M::Info,
        RuntimeError::Unavailable {
            retry_after: Duration::from_secs(1),
        },
        u32::MAX,
    );
    h.enqueue(QueueKey::Agent(a));
    within(
        FIVE_S,
        "the old sandbox's Stop reached the runtime",
        async || x.runtime.entered(M::Stop).iter().any(|t| t == &key),
    )
    .await;
    assert!(
        !x.log.write_methods().contains(&M::Delete),
        "no delete while unknown"
    );
    assert_eq!(ids(&x, M::CreateAgent).len(), 1, "no create while unknown");
}

/// The condition a sandbox shows after the gateway restarted under it (row 17a, L-A8).
fn start_failed() -> Condition {
    Condition {
        kind: "Ready".into(),
        status: "False".into(),
        reason: "StartFailed".into(),
        message: String::new(),
    }
}

#[tokio::test]
async fn runtime_upgrade_journalled_start_abandoned_not_sent() {
    // A Start journalled before the upgrade (row 17a's restart after a gateway restart, its
    // answer lost) survives it: settlement ends it, it is never sent or retried, and the agent
    // comes back as a new generation on the pinned OpenShell instead.
    let x = ExecWorld::new();
    let (agents, h) = x.running(&["worker"]).await;
    let a = agents[0].id;
    let s = sref(&x.live(a).await);
    tokio::time::sleep(Duration::from_millis(50)).await; // the watcher subscribed
    x.runtime
        .inner
        .fail_next(M::Start, RuntimeError::Timeout, 1);
    x.runtime.inner.inject_lagged(&s).unwrap();
    x.runtime.inner.oob_error(&s, start_failed()).unwrap();
    x.until(
        &h,
        QueueKey::Agent(a),
        "the restart's Start was sent",
        async || !ids(&x, M::Start).is_empty(),
    )
    .await;
    let sent = ids(&x, M::Start).len();
    // The upgrade lands with that Start's outcome unknown.
    x.runtime.inner.oob_set_openshell_version(&s, None).unwrap();
    x.until(
        &h,
        QueueKey::Agent(a),
        "recreated on the pinned OpenShell",
        async || {
            x.advance(Duration::from_secs(1));
            ids(&x, M::CreateAgent).len() == 2
        },
    )
    .await;
    for _ in 0..3 {
        x.advance(Duration::from_secs(61));
        x.passes(&h, QueueKey::Agent(a), 10).await;
    }
    assert_eq!(
        ids(&x, M::Start).len(),
        sent,
        "the journalled Start never goes out again"
    );
    // The recreate is recorded with its cause.
    let causes: Vec<RedeployCause> = x
        .bodies(StreamRef::Agent(a))
        .into_iter()
        .filter_map(|b| match b {
            EntryBody::RedeployRequested(i) => Some(i.cause),
            _ => None,
        })
        .collect();
    assert_eq!(causes, [RedeployCause::RuntimeUpgraded]);
    let open = x.open_ops().await;
    assert!(
        !open
            .iter()
            .any(|op| op.kind == OpKind::StartSandbox && op.agent_id == Some(a)),
        "no Start op left open: {open:?}"
    );
}

#[tokio::test]
async fn runtime_upgrade_label_cases() {
    // Coordinator decision on #442 (comment 7193278865): a sandbox with no label, a stale value or
    // a garbage value is recreated; one with the pinned value is not. Only Fort sets the label
    // (the adapter, at create); `UpdateSandbox`, the one RPC that could change it, is always
    // denied (ICP-002).
    for (label, recreated) in [
        (None, true),
        (Some("0.1.5"), true),
        (Some("garbage value"), true),
        (Some(""), true),
        (Some("0.1.9 "), true),
        (Some("0.1.9"), false),
    ] {
        let x = ExecWorld::new();
        let (agents, h) = x.running(&["worker"]).await;
        let a = agents[0].id;
        let s = sref(&x.live(a).await);
        x.runtime
            .inner
            .oob_set_openshell_version(&s, label)
            .unwrap();
        if recreated {
            x.until(&h, QueueKey::Agent(a), "recreated", async || {
                ids(&x, M::CreateAgent).len() == 2
            })
            .await;
        } else {
            x.passes(&h, QueueKey::Agent(a), 5).await;
            assert_eq!(ids(&x, M::CreateAgent).len(), 1, "{label:?}: not recreated");
            assert!(!x.log.write_methods().contains(&M::Delete), "{label:?}");
            assert_eq!(x.status(a).await, AgentStatus::Running);
        }
    }
}
