//! Bootstrap rebuilds a retained attempted create against its ORIGINAL project, so a
//! create that outlived its project can never hold inventory, and with it every write.
mod support;
use fort_core::runtime::{OpId, ProjectState};
use fort_core::{Generation, OrgId};
use fort_store::repos::{ProjectRepo, RuntimeOpRepo};
use fort_store::types::{NewRuntimeOp, OpKind, OpOutcome};
use support::exec::{FIVE_S, within};

#[tokio::test]
async fn rtm_011_attempted_create_of_a_deleted_project_does_not_hold_inventory() {
    // contract: RTM-011
    // contract: ENF-011
    let mut w = support::harness::World::new();
    // Nothing bootstraps the control on `main` yet; this test does it itself.
    w.deps.runtime = w.deps.control.wrap_runtime(w.runtime.clone());
    let agent = w.agent().await;
    let op = OpId::from_random([61; 16]);
    w.store
        .issue(NewRuntimeOp {
            id: op,
            kind: OpKind::CreateSandbox,
            agent_id: Some(agent.id),
            project_id: Some(agent.project_id),
            generation: Some(Generation::FIRST),
            target: "a1".to_owned(),
            payload_digest: [6; 32],
            now: support::at(1),
        })
        .await
        .unwrap();
    w.store.attempt(op).await.unwrap();
    w.store
        .finish(op, OpOutcome::Abandoned, support::at(2))
        .await
        .unwrap();
    w.store
        .set_state(agent.project_id, ProjectState::Deleted, "", support::at(3))
        .await
        .unwrap();
    assert!(
        w.store
            .resolve(&OrgId::default(), &agent.project_id.to_string())
            .await
            .unwrap()
            .is_none(),
        "the deleted project is hidden from ordinary resolution"
    );
    assert!(
        w.store
            .unsettled_writes(support::at(0))
            .await
            .unwrap()
            .iter()
            .any(|o| o.id == op),
        "the abandoned attempted create is retained recovery inventory"
    );
    w.deps.control.bootstrap(&w.deps).unwrap();
    within(
        FIVE_S,
        "inventory publishes despite the deleted project",
        async || w.deps.control.snapshot().inventory_ready,
    )
    .await;
    w.deps.cancel.cancel();
    w.deps.tasks.close();
    tokio::time::timeout(FIVE_S, w.deps.tasks.wait())
        .await
        .unwrap();
}
