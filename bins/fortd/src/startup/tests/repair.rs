//! `reapply_needed` and its repair (`M08i2-r12 1a`): a changed source, applied, loads a new
//! bundle; the sandboxes that ran before the restart are bound again before `/readyz` clears,
//! and a refusing tool host still names itself afterwards.

use std::time::Duration;

use fort_api::Readiness;
use fort_testkit::supervisor::{MockSupervisor, entry, tool_call};

use super::api;
use super::seed::{self, Seeded};
use super::support::{Install, now, readiness_within, stop};

/// The first start, then the bundle recorded as compiled for an older engine, with a live
/// sandbox; the fake gateway holds the sandbox RPCs so the reconciler cannot end it.
pub(super) async fn older(install: &Install) -> seed::Stopped {
    install.cycle().await;
    let s = Seeded::open(&install.path("data")).await;
    let d = seed::deployed(&s.store, fort_core::policy_ir::IR_VERSION - 1).await;
    s.close().await;
    for rpc in [
        "GetSandbox",
        "ListSandboxes",
        "WatchSandbox",
        "DeleteSandbox",
        "CreateSandbox",
    ] {
        install
            .gateway
            .fail_next(rpc, tonic::Code::Unavailable, "held by the test", 10_000);
    }
    d
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn reapply_needed_cleared_by_repair() {
    let install = Install::new().await;
    let d = older(&install).await;
    let running = install.start().await.unwrap();
    assert_eq!(
        *running.readiness.borrow(),
        Readiness::NotReady("reapply_needed")
    );
    // The repair: the same policy with a comment added, applied.
    let ch = api::admin(&running.cfg.api.admin_socket).await;
    let applied = api::apply(&ch, seed::source_tar("# repaired\n"), &d.bundle.to_string()).await;
    let applied = applied.unwrap();
    assert!(readiness_within(&running, Readiness::Ready, Duration::from_secs(2)).await);
    // The sandbox from before the restart is bound again: its call is decided by the new
    // policy, not refused as unknown.
    let mut sup =
        MockSupervisor::connect(running.cfg.gate.listen, &install.gate_pki, install.minter())
            .await
            .unwrap();
    let generation = u32::try_from(d.generation.get()).unwrap();
    let call = tool_call(
        seed::SANDBOX,
        entry(&d.agent.id.to_string(), generation, &applied.bundle_hash),
    );
    let out = sup.evaluate(&call, now()).await.unwrap();
    assert_ne!(out.reason_code, "arc_deny_sandbox_unknown", "{out:?}");
    stop(running).await;
    while install.notified(Duration::from_millis(50)).is_some() {}
    // A restart on the same state is clean.
    let again = install.start().await.unwrap();
    assert_eq!(*again.readiness.borrow(), Readiness::Ready);
    stop(again).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn repair_keeps_toolhost_unavailable() {
    let install = Install::new().await;
    std::fs::remove_file(install.path("keys/toolsecrets.kek")).unwrap();
    let d = older(&install).await;
    let running = install.start().await.unwrap();
    // Both hold; `reapply_needed` comes first.
    assert_eq!(
        *running.readiness.borrow(),
        Readiness::NotReady("reapply_needed")
    );
    let ch = api::admin(&running.cfg.api.admin_socket).await;
    api::apply(&ch, seed::source_tar("# repaired\n"), &d.bundle.to_string())
        .await
        .unwrap();
    // The repair clears only its own reason.
    let want = Readiness::NotReady("toolhost_unavailable");
    assert!(readiness_within(&running, want, Duration::from_secs(2)).await);
    stop(running).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn first_request_after_clock_rollback() {
    use fort_core::ledger::payload::EntryBody;
    use fort_store::repos::ApprovalRepo;
    let install = Install::new().await;
    install.cycle().await;
    let s = Seeded::open(&install.path("data")).await;
    let d = seed::deployed(&s.store, fort_core::policy_ir::IR_VERSION).await;
    // Opened 30 s ahead of the clock fortd will start with: beyond the approvals' 5 s, inside
    // the daemon's 60 s tolerance, so start-up goes on.
    let pending = super::seed_approval::future_approval(&s.store, &d, 30_000).await;
    s.close().await;
    let running = install.start().await.unwrap();
    assert_eq!(
        install.notified(Duration::from_secs(5)).as_deref(),
        Some("READY=1")
    );
    stop(running).await;
    let s = Seeded::open(&install.path("data")).await;
    let (a, _) = s.store.get(pending).await.unwrap().unwrap();
    s.close().await;
    assert_ne!(
        a.state,
        fort_core::approval::ApprovalState::Pending,
        "the approval survived the rollback"
    );
    // The first sweep refused it before anything served: `clock_anomaly` precedes the start's
    // `daemon_start`, which is made durable before the serve barrier is released.
    let system = install.system().await;
    let pos = |f: &dyn Fn(&EntryBody) -> bool| system.iter().rposition(f);
    let anomaly =
        pos(&|e| matches!(e, EntryBody::ClockAnomaly(_))).expect("clock_anomaly recorded");
    let started = pos(&|e| matches!(e, EntryBody::DaemonStart(_))).unwrap();
    assert!(anomaly < started, "the sweep ran after start-up served");
}
