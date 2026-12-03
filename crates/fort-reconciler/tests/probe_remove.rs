//! `Handle::remove_probe` (M08e2c, design/06 §3.5.1; R79, R89): open creates settled first, each
//! sandbox deleted and confirmed gone, the run forgotten by the enforcer only when every sandbox
//! is gone, the tool-server container last, the rows left for M16b.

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

use std::sync::Arc;
use std::time::Duration;

use fort_config::ConfigDuration;
use fort_core::approval::StopScope;
use fort_core::ledger::StreamRef;
use fort_core::ledger::payload::{EntryBody, SandboxDeleteOutcome};
use fort_core::runtime::{Runtime, RuntimeError, SandboxPhase};
use fort_store::repos::{ProbeRepo, RuntimeOpRepo};
use fort_store::types::OpKind;
use fort_testkit::RuntimeMethod as M;
use support::exec::{Event, ExecWorld, FIVE_S, within};
use support::faults::sref;
use support::ledger_fault::LedgerFault;
use support::probe_world::ProbeWorld;

fn unavailable() -> RuntimeError {
    RuntimeError::Unavailable {
        retry_after: Duration::ZERO,
    }
}

/// A world whose delete observation gives up after 400 ms.
fn quick(mut x: ExecWorld) -> ExecWorld {
    x.w.deps.config.delete_wait_timeout = ConfigDuration::from_millis(400);
    x
}

async fn deployed(x: ExecWorld, n: u8, names: &[&str]) -> (ProbeWorld, fort_reconciler::Handle) {
    let w = ProbeWorld::new(x, n, names).await;
    let h = w.start().await;
    w.deploy(&h).await.unwrap();
    (w, h)
}

fn removed(w: &ProbeWorld) -> usize {
    w.host.removed.lock().unwrap().len()
}

async fn run_rows_remain(w: &ProbeWorld) -> bool {
    w.x.w
        .store
        .leftovers()
        .await
        .unwrap()
        .iter()
        .any(|r| r.probe_id == w.probe_id)
}

#[tokio::test]
async fn probe_remove_deletes_the_run_and_leaves_the_rows() {
    // contract: R79
    let (w, h) = deployed(ExecWorld::new(), 1, &["probe-a", "probe-b"]).await;
    h.remove_probe(&w.ids).await.unwrap();
    assert!(w.live("probe-a").await.is_none() && w.live("probe-b").await.is_none());
    assert!(w.x.runtime.inner.sandboxes().is_empty());
    assert_eq!(removed(&w), 1, "the tool server container goes once");
    assert!(run_rows_remain(&w).await, "M16b removes the rows after Ok");
    let ev = w.x.log.all();
    for name in ["probe-a", "probe-b"] {
        let a = w.agent(name);
        let k = w.x.kinds(a.id);
        assert!(k.iter().any(|x| x == "sandbox_deleted"), "{name}: {k:?}");
        assert!(ev.contains(&Event::Remove(a.id)), "{ev:#?}");
    }
    assert!(w.x.open_ops().await.is_empty());
}

#[tokio::test]
async fn rtm_011_probe_result_failure_keeps_rows() {
    // contract: RTM-011
    let mut x = ExecWorld::new();
    let ledger = Arc::new(LedgerFault::new(x.ledger.clone(), "sandbox_deleted"));
    x.w.deps.ledger = ledger.clone();
    let (w, h) = deployed(x, 1, &["probe-a"]).await;
    ledger.fail(true);
    assert!(h.remove_probe(&w.ids).await.is_err());
    assert!(!ledger.attempts().is_empty(), "the result was tried");
    // The delete op stays open, nothing past the result ran, and the rows are in place.
    let open = w.x.w.store.open_ops().await.unwrap();
    assert!(
        open.iter().any(|o| o.kind == OpKind::DeleteSandbox),
        "{open:#?}"
    );
    assert_eq!(
        removed(&w),
        0,
        "the container stays until the result is durable"
    );
    assert!(run_rows_remain(&w).await);
}

/// A run whose sandbox delete is answered `Accepted` and never finishes by itself.
async fn accepted() -> (ProbeWorld, fort_reconciler::Handle, String) {
    let (w, h) = deployed(quick(ExecWorld::new()), 1, &["probe-a"]).await;
    let key = w.x.sandbox_key(w.agent("probe-a").id).await;
    w.x.runtime.accept_deletes(&key);
    (w, h, key)
}

#[tokio::test]
async fn rtm_011_probe_delete_accepted_until_absent() {
    // contract: RTM-011
    // (a) still present at the deadline: an error, with the mapping, the gate binding and the
    // rows kept.
    let (w, h, _) = accepted().await;
    let sbx = w.live("probe-a").await.unwrap();
    assert!(h.remove_probe(&w.ids).await.is_err());
    assert!(w.live("probe-a").await.is_some(), "the mapping is kept");
    let ev = w.x.log.all();
    assert!(!ev.contains(&Event::End(sbx.sandbox_id.clone())), "{ev:#?}");
    assert!(!ev.contains(&Event::Remove(w.agent("probe-a").id)));
    assert!(run_rows_remain(&w).await);
    assert_eq!(removed(&w), 0);
    // (c) once it is gone: `accepted_gone`, then the gate's end and removal, then Ok.
    w.x.runtime.finish_deletes();
    h.remove_probe(&w.ids).await.unwrap();
    let deleted =
        w.x.bodies(StreamRef::Agent(w.agent("probe-a").id))
            .into_iter()
            .find_map(|b| match b {
                EntryBody::SandboxDeleted(d) => Some(d.outcome),
                _ => None,
            })
            .expect("sandbox_deleted");
    assert_eq!(deleted, SandboxDeleteOutcome::AcceptedGone);
    let ev = w.x.log.all();
    let end = ev
        .iter()
        .position(|e| *e == Event::End(sbx.sandbox_id.clone()))
        .expect("end_sandbox");
    let remove = ev
        .iter()
        .position(|e| *e == Event::Remove(w.agent("probe-a").id))
        .expect("remove_agent");
    assert!(end < remove, "{ev:#?}");
    assert_eq!(removed(&w), 1);

    // (b) a failed read is not absence: an error again, everything kept.
    let (w, h, _) = accepted().await;
    w.x.runtime
        .inner
        .fail_next(M::GetAgent, unavailable(), 10_000);
    assert!(h.remove_probe(&w.ids).await.is_err());
    assert!(w.live("probe-a").await.is_some());
    assert_eq!(removed(&w), 0);
}

#[tokio::test]
async fn rtm_011_probe_remove_after_timed_out_deploy() {
    // contract: RTM-011
    // The create call never reached the runtime and the request ended: its op stays open.
    let w = ProbeWorld::new(ExecWorld::new(), 1, &["probe-a"]).await;
    let h = w.start().await;
    w.x.runtime
        .inner
        .fail_next(M::CreateAgent, unavailable(), 1);
    assert!(w.deploy(&h).await.is_err());
    let op =
        w.x.open_ops()
            .await
            .into_iter()
            .find(|o| o.kind == OpKind::CreateSandbox)
            .expect("an open create");
    // No sandbox yet: removal fails while the create is unresolved, and the rows stay.
    assert!(h.remove_probe(&w.ids).await.is_err());
    assert!(run_rows_remain(&w).await);
    assert_eq!(removed(&w), 0);
    // The late sandbox lands (the original create, applied after all): the next removal links
    // and deletes it, and succeeds.
    let dep = w.deployment().agents.remove(0);
    let ws = fort_core::runtime::WorkspaceRef::new("fort-probe").unwrap();
    w.x.runtime.create_agent(&dep, &ws, op.id).await.unwrap();
    h.remove_probe(&w.ids).await.unwrap();
    assert!(w.x.runtime.inner.sandboxes().is_empty());
    assert!(w.live("probe-a").await.is_none());
    assert_eq!(removed(&w), 1);
}

#[tokio::test]
async fn stp_006_probe_partial_removal_keeps_supervision() {
    // contract: STP-006
    let (w, h) = deployed(quick(ExecWorld::new()), 1, &["probe-a", "probe-b"]).await;
    w.x.runtime.block(M::Adopt, None);
    let b = w.live("probe-b").await.unwrap();
    let b_key = w.x.sandbox_key(w.agent("probe-b").id).await;
    // The first delete succeeds; the second is held in flight and then refused.
    w.x.runtime.block(M::Delete, Some(&b_key));
    let task = {
        let (ids, h2) = (w.ids.clone(), h.clone());
        tokio::spawn(async move { h2.remove_probe(&ids).await })
    };
    w.x.held(M::Delete, 1).await;
    w.x.runtime.inner.fail_next(M::Delete, unavailable(), 1);
    w.x.runtime.release(M::Delete, Some(&b_key));
    assert!(task.await.unwrap().is_err());
    assert!(w.live("probe-a").await.is_none(), "the first is gone");
    assert!(w.live("probe-b").await.is_some(), "the second remains");
    assert_eq!(removed(&w), 0, "the run is not finished");
    // The remaining sandbox is still supervised: a stop reaches it.
    w.x.stop(StopScope::All, 1);
    within(FIVE_S, "the remaining sandbox is stopped", async || {
        w.x.runtime
            .inner
            .get_agent(&sref(&b))
            .await
            .unwrap()
            .is_some_and(|o| o.phase == SandboxPhase::Stopped)
    })
    .await;
    // A later removal that confirms both succeeds and finishes the run.
    w.x.release(StopScope::All);
    h.remove_probe(&w.ids).await.unwrap();
    assert!(w.x.runtime.inner.sandboxes().is_empty());
    assert_eq!(removed(&w), 1);
}
