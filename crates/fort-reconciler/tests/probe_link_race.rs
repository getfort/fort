//! SPA-684: a probe create whose answer is slow, while a worker pass over the same probe agent
//! settles the open create by name and links the sandbox first. The probe's own link then finds
//! the row its create op already made: it stands down and keeps that row, instead of failing the
//! deploy on `sandboxes_pkey` (security e2e on the arm runners, dispatch 45603960188).

// Test helpers panic on failure; the no-panic rule covers production paths (engineering-standards §5).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod support;

use fort_reconciler::QueueKey;
use fort_store::repos::{RuntimeOpRepo, SandboxMapRepo};
use fort_store::types::{OpKind, OpState};
use support::exec::{ExecWorld, FIVE_S, within};
use support::probe_world::ProbeWorld;

#[tokio::test]
async fn rtm_006_a_probe_create_linked_first_by_settlement_still_deploys() {
    // contract: RTM-006 (an open create is resolved by name, and its (agent, generation) never
    // gets two sandboxes: the probe's link after settlement's keeps the row settlement made)
    let w = ProbeWorld::new(ExecWorld::new(), 1, &["probe-a"]).await;
    let h = w.start().await;
    let agent = w.agent("probe-a").id;
    let release = w.hold_next_create_answer();
    let deploying = h.deploy_probe(w.deployment(), std::time::Instant::now() + FIVE_S);
    let race = async {
        // The sandbox exists, its create's answer has not come back.
        within(FIVE_S, "the probe sandbox is created", async || {
            !w.x.runtime.inner.sandboxes().is_empty()
        })
        .await;
        assert!(w.live("probe-a").await.is_none(), "nothing linked it yet");
        // A worker pass over the probe agent (a resync, a watch event, a follow-up).
        h.enqueue(QueueKey::Agent(agent));
        within(FIVE_S, "settlement links it by name first", async || {
            w.live("probe-a").await.is_some()
        })
        .await;
        release.send(()).unwrap();
    };
    let (deployed, ()) = tokio::join!(deploying, race);
    let deployed = deployed.expect("the deploy keeps the row its create op already linked");
    let row = w.live("probe-a").await.unwrap();
    assert_eq!(deployed.sandboxes, vec![(agent, row.sandbox_id.clone())]);
    assert_eq!(w.x.runtime.inner.sandboxes().len(), 1, "one sandbox");
    let rows = w.x.w.store.by_sandbox_id(&row.sandbox_id).await.unwrap();
    assert_eq!(rows.map(|r| r.last_op_id), Some(row.last_op_id));
    let op = RuntimeOpRepo::get(&*w.x.w.store, row.last_op_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        (op.kind, op.state),
        (OpKind::CreateSandbox, OpState::Succeeded)
    );
    assert!(row.policy_version > 0, "the deploy finalized it");
    // Settlement linked it with the sentinel hashes; the finalization recorded the agent's own.
    let record = fort_store::repos::AgentRepo::get(&*w.x.w.store, agent)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(row.hashes, record.hashes, "the agent's own intent hashes");
    assert_ne!(row.hashes.static_hash, [0; 32], "not the sentinel");
}
