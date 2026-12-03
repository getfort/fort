//! What a watcher sees, through the workers (design/06 §3.9, §3.16): a lag is a reconnect that
//! row 17a acts on, and row 17b's restart after an extension-auth outage survives a fence.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    reason = "tests: a failed setup or assertion should panic"
)]

mod support;

use std::collections::BTreeMap;
use std::time::Duration;

use fort_core::policy_ir::EnvName;
use fort_core::provider::{ProviderName, ProviderRotation, SecretString};
use fort_core::runtime::{Condition, OpId, RuntimeError, WorkspaceRef};
use fort_reconciler::QueueKey;
use fort_testkit::RuntimeMethod as M;
use support::exec::ExecWorld;
use support::faults::{ids, sref, unavailable};

fn rotation(n: u8) -> ProviderRotation {
    ProviderRotation::Static {
        name: ProviderName::new("anthropic").unwrap(),
        credentials: BTreeMap::from([(
            EnvName::new("ANTHROPIC_API_KEY").unwrap(),
            SecretString::new("k".to_owned()),
        )]),
        request_id: OpId::from_random([n; 16]),
    }
}

fn failed(kind: &str, reason: &str) -> Condition {
    Condition {
        kind: kind.into(),
        status: "False".into(),
        reason: reason.into(),
        message: String::new(),
    }
}

// Row 17a after a gateway restart that no `info()` poll saw: the watch's lag stamps the reconnect,
// and a `StartFailed` sandbox gets one Stop+Start in place.
#[tokio::test]
async fn gateway_restart_seen_by_watch() {
    // contract: RTM-007
    let x = ExecWorld::new();
    let (agents, h) = x.running(&["worker"]).await;
    let a = agents[0].id;
    let s = sref(&x.live(a).await);
    tokio::time::sleep(Duration::from_millis(50)).await; // the watcher subscribed
    x.runtime.inner.inject_lagged(&s).unwrap();
    x.runtime
        .inner
        .oob_error(&s, failed("Ready", "StartFailed"))
        .unwrap();
    x.until(
        &h,
        QueueKey::Agent(a),
        "the restart after the gateway",
        async || {
            x.kinds(a)
                .iter()
                .any(|k| k == "sandbox_restart_after_gateway")
        },
    )
    .await;
    assert!(!ids(&x, M::Start).is_empty(), "started again in place");
    assert!(ids(&x, M::CreateAgent).len() == 1, "not recreated");
    let metrics = x.w.deps.status.render_metrics();
    assert!(
        metrics.contains("fort_runtime_watch_reconnects_total 1"),
        "{metrics}"
    );
}

// Row 17b: a restart after the extension-auth outage that a fence holds is not counted as done;
// once the fence lifts, the sandbox gets its Stop+Start.
#[tokio::test]
async fn restart_after_auth_outage_survives_fence() {
    // contract: V32
    let x = ExecWorld::new();
    let (agents, h) = x.running(&["worker"]).await;
    let a = agents[0].id;
    let s = sref(&x.live(a).await);
    let (rt, ws) = (x.w.deps.runtime.clone(), WorkspaceRef::new("proj").unwrap());
    let denied = RuntimeError::Denied {
        reason: "gateway_extension_auth".to_owned(),
    };
    x.runtime.inner.fail_next(M::RotateProvider, denied, 3);
    for n in 1..=3 {
        let _ = rt
            .rotate_provider(&ws, rotation(n), OpId::from_random([n; 16]))
            .await;
    }
    assert!(x.w.deps.status.snapshot().degraded);
    x.runtime
        .inner
        .oob_error(&s, failed("ConfigurationReady", "ConfigurationPending"))
        .unwrap();
    x.gate.set_active(None);
    // The confirmed exit: the next write is answered past validate.
    let _ = rt
        .rotate_provider(&ws, rotation(9), OpId::from_random([9; 16]))
        .await;
    assert!(!x.w.deps.status.snapshot().degraded);
    for _ in 0..3 {
        h.enqueue(QueueKey::Agent(a));
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(ids(&x, M::Start).is_empty(), "held by the fence");
    x.gate.set_active(Some(support::exec::B1));
    x.until(
        &h,
        QueueKey::Agent(a),
        "the restart after the outage",
        async || !ids(&x, M::Start).is_empty(),
    )
    .await;
}

// ENF-011 through a watcher: an out-of-band policy change pushes a pass past the key's backoff
// floor, but while the restriction state is unknown (the global-policy read fails) it sends no
// Create, Update or Start. Once the state is known again, the correction goes out.
#[tokio::test]
async fn enf_011_watcher_dispatch_refuses_unknown_control() {
    // contract: ENF-011
    let x = ExecWorld::new();
    let (agents, h) = x.running(&["worker"]).await;
    let a = agents[0].id;
    let s = sref(&x.live(a).await);
    tokio::time::sleep(Duration::from_millis(50)).await; // the watcher subscribed
    x.runtime
        .inner
        .fail_next(M::GlobalPolicyActive, unavailable(), u32::MAX);
    tokio::time::sleep(Duration::from_secs(2)).await; // a failed poll: unknown
    let before = x.log.write_methods().len();
    x.runtime
        .inner
        .oob_update_policy(&s, "out-of-band")
        .unwrap();
    tokio::time::sleep(Duration::from_secs(2)).await; // the watcher's pass, refused
    let permissive: Vec<M> = x.log.write_methods()[before..]
        .iter()
        .copied()
        .filter(|m| matches!(m, M::CreateAgent | M::UpdatePolicy | M::Start))
        .collect();
    assert!(
        permissive.is_empty(),
        "no permissive write while unknown: {permissive:?}"
    );
    // Known again: the same drift is corrected.
    x.runtime
        .inner
        .fail_next(M::GlobalPolicyActive, unavailable(), 1);
    x.until(&h, QueueKey::Agent(a), "the correction", async || {
        x.log.write_methods()[before..].contains(&M::UpdatePolicy)
    })
    .await;
}

// A watch the gateway keeps refusing is started again after a growing wait (2 s, doubling, at most
// five minutes), not every 2 s with a full relist each time.
#[tokio::test(start_paused = true)]
async fn rtm_007_a_refused_watch_restarts_after_a_growing_wait() {
    // contract: RTM-007
    let x = ExecWorld::new();
    let (agents, _h) = x.running(&["worker"]).await;
    let s = sref(&x.live(agents[0].id).await);
    tokio::time::sleep(Duration::from_millis(50)).await; // the watcher subscribed
    let denied = RuntimeError::Denied {
        reason: "refused".to_owned(),
    };
    let watches = || {
        x.runtime
            .inner
            .calls()
            .methods()
            .iter()
            .filter(|m| **m == M::Watch)
            .count()
    };
    let first = watches();
    // Every watch is refused as soon as it starts, for two minutes.
    let start = tokio::time::Instant::now();
    while start.elapsed() < Duration::from_mins(2) {
        let _ = x.runtime.inner.end_watch(&s, Some(denied.clone()));
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    // 2 + 4 + 8 + 16 + 32 + 64 s of waits: about six restarts in two minutes, never sixty.
    let restarts = watches() - first;
    assert!((1..=9).contains(&restarts), "{restarts} watches in 120 s");
}
