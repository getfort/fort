//! `Handle::deploy_probe` (M08e2c, design/06 §3.5.1; R79): the executor's own steps for one
//! probe run, the enforcer told before the create call, finalization like any create.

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
use std::sync::atomic::Ordering;
use std::time::Duration;

use fort_core::ledger::StreamRef;
use fort_core::ledger::payload::EntryBody;
use fort_core::runtime::{PolicyLoadStatus, Runtime, RuntimeError, SandboxPhase};
use fort_reconciler::ReconcileError;
use fort_store::repos::RuntimeOpRepo;
use fort_store::types::OpKind;
use fort_testkit::RuntimeMethod as M;
use support::exec::{Event, ExecWorld, FIVE_S, within};
use support::faults::sref;
use support::ledger_fault::LedgerFault;
use support::probe_world::ProbeWorld;

fn position(events: &[Event], f: impl Fn(&Event) -> bool) -> usize {
    events
        .iter()
        .position(f)
        .unwrap_or_else(|| panic!("not found in {events:#?}"))
}

fn runtime(m: M) -> impl Fn(&Event) -> bool {
    move |e| matches!(e, Event::Runtime { method, .. } if *method == m)
}

/// The kinds on `agent`'s stream, in order.
fn kinds(w: &ProbeWorld, name: &str) -> Vec<String> {
    w.x.kinds(w.agent(name).id)
}

/// No discovery listing: the enforcer learns of a probe run only through `register_probe`.
fn no_discovery(w: &ProbeWorld) {
    w.x.runtime.block(M::Adopt, None);
}

async fn one() -> ProbeWorld {
    ProbeWorld::new(ExecWorld::new(), 1, &["probe-a"]).await
}

#[tokio::test]
async fn probe_deploy_creates_workspace() {
    let w = one().await;
    let h = w.start().await;
    w.deploy(&h).await.unwrap();
    let ev = w.x.log.all();
    // The workspace first, through the journalled step; then the sandbox.
    let ensure = position(&ev, runtime(M::EnsureProject));
    let create = position(&ev, runtime(M::CreateAgent));
    assert!(ensure < create, "{ev:#?}");
    // A second run reuses it: the workspace is ensured again, never recreated twice over.
    let w2 = ProbeWorld::new(w.x, 2, &["probe-b"]).await;
    let h2 = w2.start().await;
    w2.deploy(&h2).await.unwrap();
    assert_eq!(
        w2.x.log
            .write_methods()
            .iter()
            .filter(|m| **m == M::EnsureProject)
            .count(),
        2
    );
    assert_eq!(w2.x.runtime.inner.sandboxes().len(), 2);
}

#[tokio::test]
async fn probe_deploy_uses_executor() {
    // contract: R79
    let w = one().await;
    let h = w.start().await;
    let done = w.deploy(&h).await.unwrap();
    let a = w.agent("probe-a");
    assert_eq!(done.sandboxes.len(), 1);
    // The executor's journal, intent and result entries, in its order.
    let kinds = kinds(&w, "probe-a");
    let wanted = ["deploy_requested", "deployed"];
    let mut at = 0;
    for k in wanted {
        at += kinds[at..]
            .iter()
            .position(|x| x == k)
            .unwrap_or_else(|| panic!("{k} missing from {kinds:?}"))
            + 1;
    }
    // Every op ended; the gate saw the executor's stage, bind and commit in order.
    assert!(w.x.open_ops().await.is_empty());
    let ev = w.x.log.all();
    let sbx = w.live("probe-a").await.unwrap();
    let stage = position(&ev, |e| matches!(e, Event::Stage { sandbox: None, .. }));
    let create = position(&ev, runtime(M::CreateAgent));
    let bind = position(
        &ev,
        |e| matches!(e, Event::Bind { sandbox, .. } if *sandbox == sbx.sandbox_id),
    );
    let commit = position(
        &ev,
        |e| matches!(e, Event::Commit { bundle, .. } if *bundle == w.bundle),
    );
    assert!(stage < create && create < bind && bind < commit, "{ev:#?}");
    assert_eq!(done.sandboxes, vec![(a.id, sbx.sandbox_id)]);
}

#[tokio::test]
async fn probe_deploy_records_loaded_policy() {
    let w = one().await;
    let h = w.start().await;
    w.deploy(&h).await.unwrap();
    let sbx = w.live("probe-a").await.unwrap();
    let rev =
        w.x.runtime
            .inner
            .policy_status(&sref(&sbx))
            .await
            .unwrap()
            .latest;
    assert_eq!(rev.status, PolicyLoadStatus::Loaded);
    // The row, and the `deployed` entry, equal the revision the runtime reports as loaded.
    assert_eq!(sbx.policy_version, u64::from(rev.version));
    assert_eq!(sbx.policy_hash, rev.policy_hash);
    let deployed =
        w.x.bodies(StreamRef::Agent(w.agent("probe-a").id))
            .into_iter()
            .find_map(|b| match b {
                EntryBody::Deployed(d) => Some(d),
                _ => None,
            })
            .expect("deployed");
    assert_eq!(deployed.policy_hash, rev.policy_hash);
    assert_eq!(u64::from(deployed.policy_version), u64::from(rev.version));
    // The gate's deployment is committed.
    let ev = w.x.log.all();
    position(
        &ev,
        |e| matches!(e, Event::Commit { bundle, .. } if *bundle == w.bundle),
    );
}

#[tokio::test]
async fn rtm_011_probe_intent_failure_sends_no_write() {
    // contract: RTM-011
    let mut x = ExecWorld::new();
    let ledger = Arc::new(LedgerFault::new(x.ledger.clone(), "deploy_requested"));
    ledger.fail(true);
    x.w.deps.ledger = ledger.clone();
    let w = ProbeWorld::new(x, 1, &["probe-a"]).await;
    let h = w.start().await;
    assert!(w.deploy(&h).await.is_err());
    assert!(!ledger.attempts().is_empty(), "the intent was tried");
    assert!(
        w.x.runtime.entered(M::CreateAgent).is_empty(),
        "no create without its durable intent"
    );
    assert!(w.live("probe-a").await.is_none());
}

#[tokio::test]
async fn enf_011_probe_dispatch_refuses_unknown_control() {
    // contract: ENF-011
    let w = one().await;
    let h = w.start().await;
    tokio::time::timeout(FIVE_S, w.x.w.deps.control.ready())
        .await
        .unwrap()
        .unwrap();
    // The control no longer knows whether a global policy applies: a probe create is refused.
    w.x.runtime.block(M::Info, None);
    within(FIVE_S, "a poll held", async || {
        w.x.runtime.waiting(M::Info) > 0
    })
    .await;
    w.x.runtime.inner.fail_next(
        M::GlobalPolicyActive,
        RuntimeError::Unavailable {
            retry_after: Duration::ZERO,
        },
        1,
    );
    assert!(w.x.w.deps.runtime.global_policy_active().await.is_err());
    assert!(w.deploy(&h).await.is_err());
    assert!(w.x.runtime.entered(M::CreateAgent).is_empty());
}

// `stp_006_probe_registered_before_create_call` is a unit test, `exec/enforcer/probe_supervision_tests.rs`:
// it needs the registry, which an integration test cannot read.

#[tokio::test]
async fn stp_006_probe_stopped_after_deploy() {
    // contract: STP-006
    let w = one().await;
    let h = w.start().await;
    no_discovery(&w);
    w.deploy(&h).await.unwrap();
    // After deploy returns the run stays supervised: a stop issued now stops the sandbox.
    // (The probe label on the sandbox is what the enforcer proves the run by; register_probe is
    // checked by the unit test `stp_006_probe_registered_before_create_call`.)
    w.x.stop(fort_core::approval::StopScope::All, 1);
    within(FIVE_S, "the probe sandbox is stopped", async || {
        let sbx = w.live("probe-a").await.unwrap();
        w.x.runtime
            .inner
            .get_agent(&sref(&sbx))
            .await
            .unwrap()
            .is_some_and(|o| o.phase == SandboxPhase::Stopped)
    })
    .await;
}

#[tokio::test]
async fn stp_006_probe_create_answer_held_still_stopped() {
    // contract: STP-006
    let w = one().await;
    let h = w.start().await;
    no_discovery(&w);
    tokio::time::timeout(FIVE_S, w.x.w.deps.control.ready())
        .await
        .unwrap()
        .unwrap();
    w.x.runtime.block(M::CreateAgent, None);
    let deploy = {
        let (d, h2) = (w.deployment(), h.clone());
        tokio::spawn(async move { h2.deploy_probe(d, std::time::Instant::now() + FIVE_S).await })
    };
    w.x.held(M::CreateAgent, 1).await;
    // The runtime stops being governed while the create is in flight; its answer then arrives.
    let mut info = w.x.runtime.inner.info().await.unwrap();
    info.governed = false;
    info.missing = vec!["middleware".to_owned()];
    w.x.runtime.inner.set_info(info);
    within(FIVE_S, "the control holds the agent", async || {
        !w.x.w.deps.control.snapshot().governed
    })
    .await;
    w.x.runtime.release(M::CreateAgent, None);
    // The create is answered while held: its sandbox is stopped, never left running, and the
    // deploy does not report it ready.
    within(FIVE_S, "the held create is stopped", async || {
        match w.live("probe-a").await {
            Some(sbx) => {
                w.x.runtime
                    .inner
                    .get_agent(&sref(&sbx))
                    .await
                    .unwrap()
                    .is_some_and(|o| o.phase == SandboxPhase::Stopped)
            }
            None => false,
        }
    })
    .await;
    deploy.abort();
}

#[tokio::test]
async fn rtm_011_probe_linked_create_without_result_recovered() {
    // contract: RTM-011
    // Case 1: the `deployed` append fails after the sandbox was linked.
    let mut x = ExecWorld::new();
    let ledger = Arc::new(LedgerFault::new(x.ledger.clone(), "deployed"));
    ledger.fail(true);
    x.w.deps.ledger = ledger.clone();
    let w = ProbeWorld::new(x, 1, &["probe-a"]).await;
    let h = w.start().await;
    assert!(w.deploy(&h).await.is_err());
    let sbx = w.live("probe-a").await.expect("linked");
    assert!(sbx.policy_hash.is_empty(), "no policy was recorded");
    ledger.fail(false);
    recovered(&w, &h, "probe-a").await;

    // Case 2: the request is cancelled between linking and finalization.
    let mut x = ExecWorld::new();
    let ledger = Arc::new(LedgerFault::new(x.ledger.clone(), "deployed"));
    ledger.hold(true);
    x.w.deps.ledger = ledger.clone();
    let w = ProbeWorld::new(x, 2, &["probe-b"]).await;
    let h = w.start().await;
    let task = {
        let (d, h2) = (w.deployment(), h.clone());
        tokio::spawn(async move { h2.deploy_probe(d, std::time::Instant::now() + FIVE_S).await })
    };
    within(FIVE_S, "finalization reached the ledger", async || {
        !ledger.attempts().is_empty()
    })
    .await;
    task.abort();
    let _ = task.await;
    ledger.hold(false);
    assert!(w.live("probe-b").await.unwrap().policy_hash.is_empty());
    recovered(&w, &h, "probe-b").await;
}

/// `remove_probe` writes the create's result before the delete, then deletes and ends the op.
async fn recovered(w: &ProbeWorld, h: &fort_reconciler::Handle, name: &str) {
    let a = w.agent(name);
    h.remove_probe(&w.ids).await.unwrap();
    let k = w.x.kinds(a.id);
    let failed = k
        .iter()
        .position(|x| x == "deploy_failed")
        .unwrap_or_else(|| panic!("no deploy_failed in {k:?}"));
    let deleted = k
        .iter()
        .position(|x| x == "sandbox_deleted")
        .unwrap_or_else(|| panic!("no sandbox_deleted in {k:?}"));
    assert!(failed < deleted, "{k:?}");
    let removed =
        w.x.bodies(StreamRef::Agent(a.id))
            .into_iter()
            .find_map(|b| match b {
                EntryBody::DeployFailed(d) => Some(d.error_code),
                _ => None,
            });
    assert_eq!(removed.as_deref(), Some("removed_before_ready"));
    assert!(w.live(name).await.is_none());
    let open = w.x.w.store.open_ops().await.unwrap();
    assert!(
        open.iter().all(|o| o.kind != OpKind::DeleteSandbox),
        "{open:#?}"
    );
}

/// No sandbox before the probe tool server is Healthy and serving at the relay (design/16 §3.2
/// step 3): a sandbox that came up first sent P11's control to a relay that answered
/// `relay_tool_not_ready` (SPA-691, x86 security e2e).
#[tokio::test]
async fn probe_deploy_waits_for_tool_server_healthy() {
    let w = one().await;
    w.host.starting.store(true, Ordering::SeqCst);
    let h = w.start().await;
    let flip = async {
        tokio::time::sleep(Duration::from_millis(500)).await;
        let early = w.x.log.all().iter().any(runtime(M::CreateAgent));
        w.host.starting.store(false, Ordering::SeqCst);
        early
    };
    let (done, early) = tokio::join!(w.deploy(&h), flip);
    assert!(
        !early,
        "a sandbox was created before the tool server was Healthy"
    );
    assert_eq!(done.unwrap().sandboxes.len(), 1);
    assert!(w.live("probe-a").await.is_some());
}

/// A tool server that fails while starting fails the deploy at once, with no sandbox created.
#[tokio::test]
async fn probe_deploy_refuses_failed_tool_server() {
    let w = one().await;
    w.host.failed.store(true, Ordering::SeqCst);
    let h = w.start().await;
    let err = w.deploy(&h).await.unwrap_err();
    assert!(!matches!(err, ReconcileError::Deadline), "{err:?}");
    assert!(!w.x.log.all().iter().any(runtime(M::CreateAgent)));
    assert!(w.live("probe-a").await.is_none());
}

/// One never Healthy within the deadline: the deploy ends at the deadline, no sandbox created.
#[tokio::test]
async fn probe_deploy_tool_server_never_healthy_is_deadline() {
    let w = one().await;
    w.host.starting.store(true, Ordering::SeqCst);
    let h = w.start().await;
    let err = w
        .deploy_within(&h, Duration::from_secs(1))
        .await
        .unwrap_err();
    assert!(matches!(err, ReconcileError::Deadline), "{err:?}");
    assert!(!w.x.log.all().iter().any(runtime(M::CreateAgent)));
}

/// Holds the restriction control, as ENF-011's test does: the poll's `Info` read is blocked and
/// a failed global-policy read leaves the state unknown. Releasing `Info` lets later polls clear it.
async fn hold_control(w: &ProbeWorld) {
    tokio::time::timeout(FIVE_S, w.x.w.deps.control.ready())
        .await
        .unwrap()
        .unwrap();
    w.x.runtime.block(M::Info, None);
    within(FIVE_S, "a poll held", async || {
        w.x.runtime.waiting(M::Info) > 0
    })
    .await;
    w.x.runtime.inner.fail_next(
        M::GlobalPolicyActive,
        RuntimeError::Unavailable {
            retry_after: Duration::ZERO,
        },
        1,
    );
    assert!(w.x.w.deps.runtime.global_policy_active().await.is_err());
    assert!(!w.x.w.deps.control.snapshot().connected);
}

/// A probe create that meets a held control waits for the hold to clear, then goes ahead
/// (SPA-691: one landing in a brief hold failed the whole run with `runtime unavailable`).
#[tokio::test]
async fn probe_create_waits_while_control_held() {
    // contract: ENF-011
    let w = one().await;
    let h = w.start().await;
    hold_control(&w).await;
    let clear = async {
        tokio::time::sleep(Duration::from_millis(500)).await;
        let early = !w.x.runtime.entered(M::CreateAgent).is_empty();
        w.x.runtime.release(M::Info, None);
        early
    };
    let (done, early) = tokio::join!(w.deploy_within(&h, Duration::from_secs(15)), clear);
    assert!(!early, "a create was sent while the control was held");
    assert_eq!(done.unwrap().sandboxes.len(), 1);
    assert_eq!(w.x.runtime.entered(M::CreateAgent).len(), 1);
}

/// A hold that outlasts the deadline fails the deploy, with no create sent.
#[tokio::test]
async fn probe_create_held_until_deadline_fails() {
    // contract: ENF-011
    let w = one().await;
    let h = w.start().await;
    hold_control(&w).await;
    let err = w
        .deploy_within(&h, Duration::from_secs(2))
        .await
        .unwrap_err();
    assert!(matches!(err, ReconcileError::Deadline), "{err:?}");
    assert!(w.x.runtime.entered(M::CreateAgent).is_empty());
    assert!(w.live("probe-a").await.is_none());
}

/// The wait never lets a create through while held: sampled throughout a held deploy, no create
/// is ever entered, and none after the deadline either.
#[tokio::test]
async fn probe_create_never_sent_while_held() {
    // contract: ENF-011
    let w = one().await;
    let h = w.start().await;
    hold_control(&w).await;
    let watch = async {
        for _ in 0..30 {
            assert!(
                !w.x.w.deps.control.snapshot().connected,
                "the hold must last"
            );
            assert!(w.x.runtime.entered(M::CreateAgent).is_empty());
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    };
    let (done, ()) = tokio::join!(w.deploy_within(&h, Duration::from_secs(2)), watch);
    // The deploy waited the hold out (the old code refused at once, not at the deadline).
    let err = done.unwrap_err();
    assert!(matches!(err, ReconcileError::Deadline), "{err:?}");
    assert!(w.x.runtime.entered(M::CreateAgent).is_empty());
}
