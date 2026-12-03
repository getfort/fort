//! An in-place restart whose Stop answer was uncertain is never stuck past `ready_timeout`:
//! its owed Stop keeps fresh restrictive recovery, so the restart still settles.

// Test helpers panic on failure; the no-panic rule covers production paths (engineering-standards §5).
#![allow(clippy::unwrap_used, clippy::panic)]

mod support;

use std::time::Duration;

use fort_core::runtime::OpId;
use fort_reconciler::QueueKey;
use fort_store::types::{AgentStatus, OpKind, RestartMode, RestartRequest};
use fort_testkit::RuntimeMethod as M;
use support::exec::{ExecWorld, FIVE_S, within};
use support::faults::{ids, unavailable};

#[tokio::test]
async fn rtm_006_uncertain_restart_stop_past_ready_timeout_still_settles() {
    // contract: RTM-006
    // contract: RTM-011
    let x = ExecWorld::new();
    let (agents, h) = x.running(&["worker"]).await;
    let (a, key) = (agents[0].id, QueueKey::Agent(agents[0].id));
    // The restart's Stop is answered UNAVAILABLE and the sandbox stays Ready.
    x.runtime.inner.fail_next(M::Stop, unavailable(), 1);
    let restart = RestartRequest {
        mode: RestartMode::InPlace,
        request_id: OpId::from_random([5; 16]),
    };
    x.force(a, AgentStatus::Running, "", Some(restart)).await;
    h.enqueue(key);
    within(FIVE_S, "the first Stop was answered", async || {
        !ids(&x, M::Stop).is_empty()
    })
    .await;
    // The restart window passes before any fresh Stop could go out.
    x.advance(x.w.deps.config.ready_timeout.get() + Duration::from_secs(1));
    x.until(&h, key, "the restart settles", async || {
        let open = x.open_ops().await;
        !open
            .iter()
            .any(|o| matches!(o.kind, OpKind::StartSandbox | OpKind::StopSandbox))
    })
    .await;
    assert!(
        ids(&x, M::Stop).len() >= 2,
        "a fresh restrictive Stop followed the uncertain one"
    );
    x.until(&h, key, "the agent leaves Restarting", async || {
        x.status(a).await != AgentStatus::Restarting
    })
    .await;
    let writes = x.log.write_methods();
    assert_eq!(
        writes.get(..3),
        Some(&[M::CreateAgent, M::Stop, M::Stop][..]),
        "the owed Stop goes out again before the expired restart gives way: {writes:?}"
    );
    assert!(
        !writes.contains(&M::Start),
        "no Start onto a sandbox never seen Stopped"
    );
    drop(h);
}
