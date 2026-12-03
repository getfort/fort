//! SPA-686 guard test (no reconciler code changed): after a gateway restart, row 17a's
//! Stop+Start may get an unknown outcome on its
//! Start (`Timeout`, OpenShell's `REQUEST_OUTCOME_UNCERTAIN`: the gateway's own start-up was
//! still starting sandboxes, so the call outlasted its deadline). The op is never replayed
//! under its id (SPA-620). It is settled by what the sandbox shows: a Start that took effect
//! ends with the agent running, and one that did not is sent again under a new op. Real
//! reconciler, wrapped fakes.

// Test helpers panic on failure; the no-panic rule covers production paths (engineering-standards §5).
#![allow(clippy::unwrap_used, clippy::panic, clippy::indexing_slicing)]

mod support;

use std::collections::BTreeSet;
use std::time::Duration;

use fort_core::runtime::{Condition, OpId, RuntimeError};
use fort_reconciler::QueueKey;
use fort_store::repos::RuntimeOpRepo;
use fort_store::types::{AgentStatus, OpKind, OpState};
use fort_testkit::RuntimeMethod as M;
use support::exec::ExecWorld;
use support::faults::{ids, sref};

/// The condition a sandbox shows after the gateway restarted under it (row 17a, L-A8).
fn start_failed() -> Condition {
    Condition {
        kind: "Ready".into(),
        status: "False".into(),
        reason: "StartFailed".into(),
        message: String::new(),
    }
}

/// A running agent whose sandbox fails to start after a gateway restart, with the next Start
/// call answered `Timeout` before (`applied: false`) or after (`true`) it takes effect.
async fn restart_with_uncertain_start(
    applied: bool,
) -> (ExecWorld, fort_reconciler::Handle, fort_core::AgentId) {
    let x = ExecWorld::new();
    let (agents, h) = x.running(&["worker"]).await;
    let a = agents[0].id;
    let s = sref(&x.live(a).await);
    tokio::time::sleep(Duration::from_millis(50)).await; // the watcher subscribed
    if applied {
        x.runtime
            .inner
            .fail_after_apply(M::Start, RuntimeError::Timeout, 1);
    } else {
        x.runtime
            .inner
            .fail_next(M::Start, RuntimeError::Timeout, 1);
    }
    x.runtime.inner.inject_lagged(&s).unwrap();
    x.runtime.inner.oob_error(&s, start_failed()).unwrap();
    x.until(
        &h,
        QueueKey::Agent(a),
        "the restart after the gateway",
        async || {
            let restarted = x
                .kinds(a)
                .iter()
                .any(|k| k == "sandbox_restart_after_gateway");
            restarted && !ids(&x, M::Start).is_empty()
        },
    )
    .await;
    x.until(&h, QueueKey::Agent(a), "running again", async || {
        x.advance(Duration::from_secs(1));
        x.status(a).await == AgentStatus::Running
    })
    .await;
    (x, h, a)
}

/// After the agent runs again, the clock moves past the uncertain window (60 s) and the key
/// gets more passes, so a late second Start or a same-id replay would be seen; then no Start
/// op of the agent is left open.
async fn quiet(x: &ExecWorld, h: &fort_reconciler::Handle, a: fort_core::AgentId) {
    for _ in 0..3 {
        x.advance(Duration::from_secs(61));
        x.passes(h, QueueKey::Agent(a), 10).await;
    }
    let open = x.open_ops().await;
    let starts = open
        .iter()
        .filter(|op| op.kind == OpKind::StartSandbox && op.agent_id == Some(a));
    assert_eq!(starts.count(), 0, "every Start op is closed: {open:?}");
    assert_eq!(x.status(a).await, AgentStatus::Running, "still running");
}

/// The Start ids sent, and whether any id went out twice.
fn starts(x: &ExecWorld) -> (usize, bool) {
    let sent = ids(x, M::Start);
    let unique: BTreeSet<_> = sent.iter().collect();
    (unique.len(), unique.len() != sent.len())
}

async fn state(x: &ExecWorld, op: OpId) -> OpState {
    x.w.store.get(op).await.unwrap().unwrap().state
}

#[tokio::test]
async fn an_uncertain_start_that_took_effect_ends_running() {
    // contract: RTM-006
    let (x, h, a) = restart_with_uncertain_start(true).await;
    quiet(&x, &h, a).await;
    assert!(
        x.kinds(a)
            .iter()
            .any(|k| k == "sandbox_restart_after_gateway")
    );
    assert_eq!(
        starts(&x),
        (1, false),
        "one Start, never replayed under its id, none after it"
    );
    assert_eq!(ids(&x, M::CreateAgent).len(), 1, "not recreated");
}

#[tokio::test]
async fn an_uncertain_start_with_no_effect_is_sent_again_under_a_new_op() {
    // contract: RTM-006
    let (x, h, a) = restart_with_uncertain_start(false).await;
    quiet(&x, &h, a).await;
    let sent = ids(&x, M::Start);
    let (unique, replayed) = starts(&x);
    assert_eq!(
        unique, 2,
        "the uncertain Start, then one fresh Start: {sent:?}"
    );
    assert!(!replayed, "no Start id went out twice: {sent:?}");
    assert_ne!(
        state(&x, sent[0]).await,
        OpState::Issued,
        "the uncertain op ended"
    );
    assert_ne!(
        state(&x, sent[1]).await,
        OpState::Issued,
        "the fresh op ended"
    );
    assert_eq!(ids(&x, M::CreateAgent).len(), 1, "not recreated");
}
