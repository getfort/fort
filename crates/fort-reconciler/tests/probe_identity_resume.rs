//! Sweep 3 of M08e2c, the worker route: after a restart `resume_open_ops` puts the agent of every
//! open op back on the queue, and the executor's own settlement settles it, a probe agent's open
//! Delete included. That settlement deletes by name, so it relies on #191's shared guard (the
//! exact sandbox id, read fresh) to never send a Delete to a same-name replacement.

// Test helpers panic on failure; the no-panic rule covers production paths (engineering-standards §5).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod support;

use std::time::Duration;

use fort_config::ConfigDuration;
use fort_core::runtime::RuntimeError;
use fort_store::types::OpKind;
use fort_testkit::RuntimeMethod as M;
use support::exec::{ExecWorld, FIVE_S, within};
use support::probe_replace::{Swap, replace};
use support::probe_world::ProbeWorld;

fn deletes(w: &ProbeWorld) -> usize {
    w.x.log
        .write_methods()
        .iter()
        .filter(|m| **m == M::Delete)
        .count()
}

#[tokio::test]
async fn rtm_011_probe_resume_open_ops_never_deletes_a_same_name_replacement() {
    // contract: RTM-011
    let mut x = ExecWorld::new();
    x.w.deps.config.delete_wait_timeout = ConfigDuration::from_millis(400);
    x.w.deps.config.backoff_initial = ConfigDuration::from_millis(10);
    let mut w = ProbeWorld::new(x, 1, &["probe-a"]).await;
    let h = w.start().await;
    w.deploy(&h).await.unwrap();
    // The runtime refuses the delete: an open Delete op stays, old enough to be retried.
    let refused = RuntimeError::Unavailable {
        retry_after: Duration::ZERO,
    };
    w.x.runtime.inner.fail_next(M::Delete, refused, 1);
    assert!(h.remove_probe(&w.ids).await.is_err(), "the delete failed");
    assert!(
        w.x.open_ops()
            .await
            .iter()
            .any(|o| o.kind == OpKind::DeleteSandbox),
        "an open Delete is left for the restart"
    );
    // Then another sandbox takes the name, and fortd restarts: the worker resumes the open op.
    replace(&w, "probe-a", Swap::OtherId).await;
    w.crash(h).await;
    w.x.advance(Duration::from_secs(10));
    let _h = w.start().await;
    within(FIVE_S, "the old mapping is settled as gone", async || {
        w.live("probe-a").await.is_none()
    })
    .await;
    within(FIVE_S, "the open Delete is settled", async || {
        !w.x.open_ops()
            .await
            .iter()
            .any(|o| o.kind == OpKind::DeleteSandbox)
    })
    .await;
    assert_eq!(deletes(&w), 1, "no Delete reached the replacement");
    assert!(
        w.x.runtime.inner.sandboxes().iter().any(|o| o
            .sandbox
            .id
            .as_ref()
            .map(fort_core::SandboxId::as_str)
            == Some("replacement-sbx")),
        "the replacement is kept"
    );
}
