//! A reconnect asks for a fresh listing (A8): a sandbox whose listing never changed is
//! published to the retained inbox again, and not before.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::sync::Arc;
use std::time::Duration;

use fort_core::runtime::{AgentDeployment, ApplyId, OpId, Runtime as _, WorkspaceRef};
use fort_core::{ActorRef, AgentRef, BundleHash, Generation};
use fort_testkit::RuntimeMethod as M;

use crate::beat::ReconcilerBeat;
use crate::queue::KeyedQueue;
use crate::support::exec::{ExecWorld, FIVE_S, within};

fn deployment(agent: &AgentRef) -> AgentDeployment {
    AgentDeployment {
        agent: agent.clone(),
        generation: Generation::FIRST,
        bundle_hash: BundleHash::from_bytes([1; 32]),
        intent: crate::support::intent(agent.project_name.as_str(), agent.name.as_str()),
        hashes: crate::support::hashes(1, 1),
        applied_by: ActorRef::system(),
        apply_id: ApplyId::from_ulid(ulid::Ulid::from_parts(9, 1)),
    }
}

#[tokio::test]
async fn rtm_014_reconnect_requests_a_fresh_relist() {
    // contract: RTM-014
    let x = ExecWorld::new();
    let a = x.agent().await;
    let deployment = deployment(&a);
    x.runtime
        .create_agent(
            &deployment,
            &WorkspaceRef::new("proj").unwrap(),
            OpId::from_random([42; 16]),
        )
        .await
        .unwrap();
    x.runtime.inner.tick();
    x.w.deps.control.bootstrap(&x.w.deps).unwrap();
    tokio::time::timeout(FIVE_S, x.w.deps.control.ready())
        .await
        .unwrap()
        .unwrap();
    let e = x.w.deps.control.enforcer().unwrap();
    let queue = Arc::new(KeyedQueue::default());
    crate::runtime_status::follow::start(&x.w.deps, &queue, &ReconcilerBeat::new(x.clock.clone()));
    let first = e.peek_discoveries();
    assert!(!first.is_empty(), "the sandbox is discovered");
    for (item, _) in &first {
        e.ack_discovery(*item);
    }
    tokio::time::sleep(Duration::from_millis(1_300)).await;
    assert!(
        e.peek_discoveries().is_empty(),
        "an unchanged listing is not published again"
    );
    x.runtime.inner.fail_next(
        M::Info,
        fort_core::runtime::RuntimeError::Unavailable {
            retry_after: Duration::ZERO,
        },
        1,
    );
    within(FIVE_S, "published again after the reconnect", async || {
        !e.peek_discoveries().is_empty()
    })
    .await;
}

#[tokio::test]
async fn rtm_014_ended_watch_requests_a_fresh_relist() {
    // contract: RTM-014
    let x = ExecWorld::new();
    let a = x.agent().await;
    x.runtime
        .create_agent(
            &deployment(&a),
            &WorkspaceRef::new("proj").unwrap(),
            OpId::from_random([43; 16]),
        )
        .await
        .unwrap();
    x.runtime.inner.tick();
    x.w.deps.control.bootstrap(&x.w.deps).unwrap();
    tokio::time::timeout(FIVE_S, x.w.deps.control.ready())
        .await
        .unwrap()
        .unwrap();
    let e = x.w.deps.control.enforcer().unwrap();
    for (item, _) in e.peek_discoveries() {
        e.ack_discovery(item);
    }
    tokio::time::sleep(Duration::from_millis(1_300)).await;
    assert!(
        e.peek_discoveries().is_empty(),
        "unchanged: not published again"
    );
    // A watcher of that sandbox sees its stream end (healthy `info()` polls, no lag).
    let obs = x.runtime.inner.sandboxes().remove(0);
    let rec = fort_store::repos::AgentRepo::get(&*x.w.store, a.id)
        .await
        .unwrap()
        .unwrap();
    let mut row = crate::support::sandbox_row(&rec, crate::support::hashes(1, 1));
    row.sandbox_id = obs.sandbox.id.clone().unwrap();
    row.name = obs.sandbox.name.clone();
    row.workspace = obs.sandbox.workspace.clone();
    let queue = Arc::new(KeyedQueue::default());
    let watchers = Arc::new(crate::watchers::Watchers::default());
    watchers.ensure(&x.w.deps, &queue, a.id, Some(&row));
    tokio::time::sleep(Duration::from_millis(50)).await; // the watcher subscribed
    let unavailable = fort_core::runtime::RuntimeError::Unavailable {
        retry_after: Duration::ZERO,
    };
    x.runtime
        .inner
        .end_watch(&obs.sandbox, Some(unavailable))
        .unwrap();
    within(
        FIVE_S,
        "published again after the watch ended",
        async || !e.peek_discoveries().is_empty(),
    )
    .await;
}
