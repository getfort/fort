use crate::exec::enforcer::discovery::DiscoveryId;
use crate::support::exec::{ExecWorld, FIVE_S, within};

// contract: RTM-008 (a stale orphan discovery is acknowledged only after what is there now is
// published as its own discovery: the agent's creates are never left unheld in between)
#[tokio::test]
async fn rtm_008_a_relabelled_orphans_fresh_identity_holds_before_the_stale_ack() {
    let x = ExecWorld::new();
    let mut obs = crate::support::runtime(fort_core::runtime::SandboxPhase::Ready);
    let stray = fort_core::AgentId::from_ulid(ulid::Ulid::from_parts(7, 9));
    for (k, v) in [
        ("fort.io/managed-by", "fortd".to_owned()),
        ("fort.io/agent", stray.to_string()),
        ("fort.io/generation", "1".to_owned()),
    ] {
        obs.labels.insert(k.to_owned(), v);
    }
    x.runtime.inner.oob_add(obs.clone());
    x.w.deps.control.bootstrap(&x.w.deps).unwrap();
    tokio::time::timeout(FIVE_S, x.w.deps.control.ready())
        .await
        .unwrap()
        .unwrap();
    let e = x.w.deps.control.enforcer().unwrap();
    within(FIVE_S, "the orphan listed", async || {
        !e.peek_discoveries().is_empty()
    })
    .await;
    let (item, stale) = e.peek_discoveries().remove(0);
    assert!(e.held(Some(stray)), "the listing holds the agent's creates");
    // Relabelled in place: the stale discovery's pass publishes what is there now, then acks.
    let mut relabelled = obs;
    relabelled
        .labels
        .insert("fort.io/extra".to_owned(), "x".to_owned());
    x.runtime.inner.oob_add(relabelled);
    let adoption = super::super::Adoption::default();
    let done = super::run(&adoption, &x.w.deps, &e, (&stale, false))
        .await
        .unwrap();
    assert!(
        matches!(done, super::Done::Obsolete),
        "the stale discovery is done"
    );
    let id = stale.observation.sandbox.id.clone().unwrap();
    let found = DiscoveryId::of(&stale.observation).unwrap();
    adoption.finish(&id, (item, found), done, &e);
    assert!(e.held(Some(stray)), "the fresh identity still holds");
    // Its labels flip back: the fresh item is obsolete in its turn, and the first identity,
    // listed again, holds, since its stale acknowledgement classified nothing.
    let (fresh, _) = e
        .peek_discoveries()
        .into_iter()
        .find(|(_, s)| s.observation.labels.contains_key("fort.io/extra"))
        .unwrap();
    e.ack_obsolete(fresh);
    e.publish_discovery(stale);
    assert!(e.held(Some(stray)), "the first identity holds again");
}

// contract: RTM-014 (an orphan's Delete reads its exact sandbox as the last await before the
// by-name call: one that takes the name while the classification's store reads run is never
// deleted)
#[tokio::test]
async fn rtm_014_an_orphan_delete_rereads_its_sandbox_after_classifying() {
    use crate::support::faults::Step;
    use crate::support::reads::Read;
    use fort_testkit::RuntimeMethod as M;
    let x = ExecWorld::flaky();
    x.agent().await; // an active bundle: orphans are deleted
    let mut obs = crate::support::runtime(fort_core::runtime::SandboxPhase::Ready);
    let stray = fort_core::AgentId::from_ulid(ulid::Ulid::from_parts(7, 13));
    for (k, v) in [
        ("fort.io/managed-by", "fortd".to_owned()),
        ("fort.io/agent", stray.to_string()),
        ("fort.io/generation", "1".to_owned()),
    ] {
        obs.labels.insert(k.to_owned(), v);
    }
    let key = format!(
        "{}/{}",
        obs.sandbox.workspace.as_str(),
        obs.sandbox.name.as_str()
    );
    x.runtime.inner.oob_add(obs.clone());
    let _h = x.spawn();
    within(FIVE_S, "the orphan stopped", async || {
        x.runtime.entered(M::Stop).contains(&key)
    })
    .await;
    // The Delete's attempt is held, then its classification's sandbox-map read.
    let (arrived, go) = x.faults().pause_journal(Step::Attempt);
    tokio::time::timeout(FIVE_S, arrived)
        .await
        .unwrap()
        .unwrap();
    x.faults().reads.hold(Read::Sandbox, true);
    let _ = go.send(());
    within(FIVE_S, "classifying", async || {
        x.faults().reads.waiting(Read::Sandbox) > 0
    })
    .await;
    // Meanwhile another sandbox (not Fort's) takes the name.
    let mut other = obs;
    x.runtime.inner.oob_delete(&other.sandbox).unwrap();
    other.sandbox.id = Some(fort_core::SandboxId::new("sbx-other").unwrap());
    other.labels.clear();
    x.runtime.inner.oob_add(other);
    x.faults().reads.hold(Read::Sandbox, false);
    tokio::time::sleep(std::time::Duration::from_secs(2)).await;
    assert!(
        !x.runtime.entered(M::Delete).contains(&key),
        "never deleted"
    );
    let other_runs = x
        .runtime
        .inner
        .sandboxes()
        .iter()
        .any(|s| s.sandbox.id.as_ref().map(fort_core::SandboxId::as_str) == Some("sbx-other"));
    assert!(other_runs, "the other sandbox runs on");
}

// contract: RTM-014 (a mapped sandbox whose labels no longer name its mapping's agent and
// generation is never acknowledged as linked: once its agent forgets it, it is still an orphan)
#[tokio::test]
async fn rtm_014_a_relabelled_mapped_sandbox_is_not_acknowledged_as_linked() {
    let x = ExecWorld::new();
    let (agents, _h) = x.running(&["worker"]).await;
    let row = x.live(agents[0].id).await;
    let listed = || {
        crate::exec::enforcer::discovery::listing(x.runtime.inner.sandboxes().remove(0)).unwrap()
    };
    assert!(super::super::names_its_mapping(&listed(), &row));
    let mut stripped = listed();
    stripped.agent = None;
    assert!(
        !super::super::names_its_mapping(&stripped, &row),
        "agent stripped"
    );
    let mut other = listed();
    other.generation = fort_core::Generation::new(2).ok();
    assert!(
        !super::super::names_its_mapping(&other, &row),
        "another generation"
    );
}

// contract: RTM-014 (only the orphan Deletes an earlier lifetime left are ended: one issued after
// the snapshot, by this lifetime's driver, is never abandoned by the leftover cleanup)
#[tokio::test]
async fn rtm_014_leftover_cleanup_ends_only_the_earlier_lifetimes_deletes() {
    use fort_store::repos::RuntimeOpRepo;
    use fort_store::types::{NewRuntimeOp, OpKind, OpState};
    let x = ExecWorld::new();
    let delete = |n: u8| NewRuntimeOp {
        id: fort_core::runtime::OpId::from_random([n; 16]),
        kind: OpKind::DeleteSandbox,
        agent_id: None,
        project_id: None,
        generation: None,
        target: format!("orphan{n}"),
        payload_digest: [0; 32],
        now: crate::support::at(0),
    };
    let old = RuntimeOpRepo::issue(&*x.w.store, delete(1))
        .await
        .unwrap()
        .id;
    let snapshot = super::leftovers(&x.w.deps).await.unwrap();
    // This lifetime's driver issues its own Delete after the snapshot.
    let new = RuntimeOpRepo::issue(&*x.w.store, delete(2))
        .await
        .unwrap()
        .id;
    super::end_leftovers(&x.w.deps, &snapshot).await.unwrap();
    let state = async |id| {
        RuntimeOpRepo::get(&*x.w.store, id)
            .await
            .unwrap()
            .unwrap()
            .state
    };
    assert_eq!(
        state(old).await,
        OpState::Abandoned,
        "the earlier lifetime's"
    );
    assert_eq!(
        state(new).await,
        OpState::Issued,
        "this lifetime's own stays"
    );
}
