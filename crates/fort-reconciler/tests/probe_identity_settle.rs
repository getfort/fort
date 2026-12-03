//! Sweep 2 of M08e2c: the identity guard is not enough if the executor's generic settlement then
//! retries an open Delete by name, so a probe run's deletes never go through it; and an empty
//! policy provenance only proves a sandbox's own first revision, never a later one.

// Test helpers panic on failure; the no-panic rule covers production paths (engineering-standards §5).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::too_many_lines,
    clippy::indexing_slicing,
    clippy::many_single_char_names
)]

mod support;

use std::time::Duration;

use fort_config::ConfigDuration;
use fort_core::runtime::{RuntimeError, SandboxRef};
use fort_reconciler::Handle;
use fort_store::types::OpKind;
use fort_testkit::RuntimeMethod as M;
use support::exec::{Event, ExecWorld, FIVE_S, within};
use support::probe_cleanup::{leftover, startup};
use support::probe_label::Hook;
use support::probe_replace::{Swap, replacement, swap};
use support::probe_world::ProbeWorld;

fn quick(mut x: ExecWorld) -> ExecWorld {
    x.w.deps.config.delete_wait_timeout = ConfigDuration::from_millis(400);
    x.w.deps.config.backoff_initial = ConfigDuration::from_millis(10);
    x
}

fn deletes(w: &ProbeWorld) -> usize {
    w.x.log
        .write_methods()
        .iter()
        .filter(|m| **m == M::Delete)
        .count()
}

/// A run deployed, whose first delete the runtime refused, so a Delete op stays open and the
/// clock is past `delete_wait_timeout`: the next settlement of it would send a fresh Delete.
async fn open_delete() -> (ProbeWorld, Handle) {
    let w = ProbeWorld::new(quick(ExecWorld::new()), 1, &["probe-a"]).await;
    let h = w.start().await;
    w.deploy(&h).await.unwrap();
    let refused = RuntimeError::Unavailable {
        retry_after: Duration::ZERO,
    };
    w.x.runtime.inner.fail_next(M::Delete, refused, 1);
    assert!(h.remove_probe(&w.ids).await.is_err(), "the delete failed");
    assert_eq!(deletes(&w), 1);
    assert!(
        w.x.open_ops()
            .await
            .iter()
            .any(|o| o.kind == OpKind::DeleteSandbox)
    );
    w.x.advance(Duration::from_secs(10));
    (w, h)
}

/// Arranges for a replacement (`how`) to land right after the next `get_agent` returns: the
/// identity guard's read has seen the original, and nothing after it has looked yet.
async fn land_after_next_read(w: &ProbeWorld, how: Swap) -> SandboxRef {
    let (at, obs) = replacement(w, "probe-a", how).await;
    let (runtime, target) = (w.x.runtime.inner.clone(), at.clone());
    *w.hook.lock().unwrap() = Some(Hook {
        after: 1,
        run: Box::new(move || swap(&runtime, &target, &obs)),
    });
    at
}

fn gone_hook(w: &ProbeWorld) -> bool {
    w.hook.lock().unwrap().is_none()
}

#[tokio::test]
async fn rtm_011_probe_replacement_between_guard_and_settlement_is_never_deleted() {
    // contract: RTM-011
    // The guard reads the original and lets the removal go on; another sandbox then takes the
    // name. The open Delete must not be retried by name against it.
    let (w, h) = open_delete().await;
    land_after_next_read(&w, Swap::OtherId).await;
    assert!(h.remove_probe(&w.ids).await.is_err());
    assert!(gone_hook(&w), "the replacement landed inside the removal");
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
    assert!(w.live("probe-a").await.is_none(), "the old mapping ended");
}

#[tokio::test]
async fn rtm_011_probe_cleanup_replacement_between_guard_and_settlement_is_never_deleted() {
    // contract: RTM-011
    let (w, _) = leftover(quick(ExecWorld::new()), &[(1, &["probe-a"])]).await;
    let refused = RuntimeError::Unavailable {
        retry_after: Duration::ZERO,
    };
    w.x.runtime.inner.fail_next(M::Delete, refused, 1);
    assert_eq!(startup(&w).await, 0, "the first attempt's delete failed");
    assert_eq!(deletes(&w), 1);
    w.x.advance(Duration::from_secs(10));
    land_after_next_read(&w, Swap::OtherId).await;
    assert_eq!(startup(&w).await, 0, "the run is not cleaned");
    assert!(gone_hook(&w), "the replacement landed inside the cleanup");
    assert_eq!(deletes(&w), 1, "no Delete reached the replacement");
}

#[tokio::test]
async fn rtm_011_probe_open_delete_of_the_original_is_still_finished() {
    // contract: RTM-011
    // The probe flow settles its own open Delete: the original is ours, so the run is removed.
    let (w, h) = open_delete().await;
    h.remove_probe(&w.ids).await.unwrap();
    assert!(w.x.runtime.inner.sandboxes().is_empty());
    assert!(w.x.open_ops().await.is_empty(), "the old op ended too");
}

/// A deploy whose readiness read of the policy is held, so a revision can land first.
async fn held_policy_read() -> (ProbeWorld, Handle) {
    let w = ProbeWorld::new(ExecWorld::new(), 1, &["probe-a"]).await;
    w.x.runtime.block(M::PolicyStatus, None);
    let h = w.start().await;
    (w, h)
}

#[tokio::test]
async fn rtm_011_probe_unannotated_later_revision_never_finalizes_the_run() {
    // contract: RTM-011
    let (w, h) = held_policy_read().await;
    let (r, ()) = tokio::join!(w.deploy(&h), async {
        within(FIVE_S, "the policy read is held", async || {
            w.x.runtime.waiting(M::PolicyStatus) > 0
        })
        .await;
        // Someone loads revision 2, with no provenance, before the deploy reads it.
        let row = w.live("probe-a").await.unwrap();
        let at = SandboxRef {
            workspace: row.workspace.clone(),
            name: row.name.clone(),
            id: None,
        };
        w.x.runtime.inner.oob_update_policy(&at, "foreign").unwrap();
        w.x.runtime.release(M::PolicyStatus, None);
    });
    assert!(r.is_err(), "a later, unowned revision is not this run's");
    let kinds = w.x.kinds(w.agent("probe-a").id);
    assert!(!kinds.iter().any(|k| k == "deployed"), "{kinds:?}");
    let ev = w.x.log.all();
    assert!(
        !ev.iter().any(|e| matches!(e, Event::Commit { .. })),
        "{ev:#?}"
    );
    assert!(
        w.live("probe-a").await.unwrap().policy_hash.is_empty(),
        "no policy was recorded"
    );
    // The sandbox itself is ours, so the removal cleans it up.
    h.remove_probe(&w.ids).await.unwrap();
    assert!(w.x.runtime.inner.sandboxes().is_empty());
}
