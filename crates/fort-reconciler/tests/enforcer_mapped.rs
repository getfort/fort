//! M08e2b's mapped-target Stop path. Store metadata reads are independent of
//! journal writes, and assertions observe Runtime call issuance, not responses.
mod support;

use fort_core::approval::StopScope;
use fort_core::ledger::StreamRef;
use fort_core::ledger::payload::EntryBody;
use fort_testkit::RuntimeMethod as M;
use support::exec::{ExecWorld, FIVE_S, within};
use support::reads::Read;

async fn stop_issued(x: &ExecWorld, key: &str) {
    within(FIVE_S, "Stop issued independently", async || {
        x.runtime
            .entered(M::Stop)
            .iter()
            .any(|target| target == key)
    })
    .await;
}

#[tokio::test]
async fn stp_006_fresh_stop_after_restart_needs_no_metadata_read() {
    // contract: STP-006
    let mut x = ExecWorld::flaky();
    let (agents, h) = x.running(&["worker"]).await;
    let agent = agents[0].id;
    let key = x.sandbox_key(agent).await;
    let h = x.restart(h).await;
    tokio::time::timeout(FIVE_S, x.w.deps.control.ready())
        .await
        .unwrap()
        .unwrap();
    x.faults().reads.hold(Read::Agent, true);
    x.stop(StopScope::Agent(agent), 11);
    stop_issued(&x, &key).await;
    x.faults().reads.hold(Read::Agent, false);
    drop(h);
}

#[tokio::test]
async fn rtm_007_negative_info_restricts_before_the_global_check() {
    // contract: RTM-007
    use fort_core::runtime::Runtime;
    let x = ExecWorld::new();
    let (agents, _h) = x.running(&["a", "b"]).await;
    let mut info = x.runtime.inner.info().await.unwrap();
    info.governed = false;
    info.missing = vec!["fort-mcp".to_owned()];
    x.runtime.block(M::GlobalPolicyActive, None);
    x.runtime.inner.set_info(info);
    x.held(M::GlobalPolicyActive, 1).await;
    for a in agents {
        stop_issued(&x, &x.sandbox_key(a.id).await).await;
    }
    assert!(x.runtime.waiting(M::GlobalPolicyActive) > 0);
    x.runtime.release(M::GlobalPolicyActive, None);
}

#[tokio::test]
async fn rtm_010_runtime_wide_global_restricts_at_once() {
    // contract: RTM-010
    let x = ExecWorld::new();
    let (agents, _h) = x.running(&["a", "b"]).await;
    x.runtime.block(M::Adopt, None);
    x.runtime.inner.oob_set_global_policy(true);
    for a in agents {
        stop_issued(&x, &x.sandbox_key(a.id).await).await;
    }
    x.runtime.release(M::Adopt, None);
}

#[tokio::test]
async fn rtm_009_restart_rederives_a_violation() {
    // contract: RTM-009
    let mut x = ExecWorld::new();
    let (agents, h) = x.running(&["worker"]).await;
    let agent = agents[0].id;
    let sandbox = support::faults::sref(&x.live(agent).await);
    x.stop(StopScope::Agent(agent), 115);
    x.status_is(&h, agent, fort_store::types::AgentStatus::Stopped)
        .await;
    let before = x.runtime.entered(M::Stop).len();
    x.runtime.inner.oob_start(&sandbox).unwrap();
    let _h = x.restart(h).await;
    within(
        FIVE_S,
        "boot reconstructs running violation of pre-existing switch",
        async || x.runtime.entered(M::Stop).len() > before,
    )
    .await;
    assert!(
        x.bodies(StreamRef::Agent(agent))
            .iter()
            .any(|body| matches!(body,
        EntryBody::StopViolationCorrected(c) if c.sandbox_id == sandbox.id.clone().unwrap()))
    );
    x.w.deps.cancel.cancel();
    x.w.deps.tasks.close();
    tokio::time::timeout(FIVE_S, x.w.deps.tasks.wait())
        .await
        .unwrap();
}
