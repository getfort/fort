use std::sync::Arc;

use fort_core::runtime::{OpId, SandboxName, WorkspaceRef};
use fort_store::repos::AgentRepo as _;
use fort_store::types::BeginGeneration;

use super::{Found, classify};
use crate::exec::enforcer::discovery;
use crate::support::exec::ExecWorld;

// contract: RTM-014 (an open create defers only the sandbox its settlement can link: its own
// op id, its generation and its project's workspace; any other is an orphan)
#[tokio::test]
async fn rtm_014_an_open_create_claims_only_its_own_generation_and_workspace() {
    let x = ExecWorld::new();
    let a = x.agent().await;
    let rec = x.w.store.get(a.id).await.unwrap().unwrap();
    let op = OpId::from_random([5; 16]);
    let begin = BeginGeneration {
        id: a.id,
        expected_status: rec.status,
        expected_generation: None,
        op,
        target: SandboxName::new("a1").unwrap(),
        payload_digest: [0; 32],
        now: crate::support::at(0),
    };
    x.w.store.begin_generation(begin).await.unwrap();
    let found = async |generation: &str, workspace: &str| {
        let mut obs = crate::support::runtime(fort_core::runtime::SandboxPhase::Ready);
        obs.sandbox.workspace = WorkspaceRef::new(workspace).unwrap();
        for (k, v) in [
            ("fort.io/managed-by", "fortd".to_owned()),
            ("fort.io/agent", a.id.to_string()),
            ("fort.io/generation", generation.to_owned()),
        ] {
            obs.labels.insert(k.to_owned(), v);
        }
        obs.annotations
            .insert("fort.io/op-id".to_owned(), op.to_string());
        let s = discovery::listing(obs).unwrap();
        classify(&x.w.deps, &s).await.unwrap()
    };
    assert!(
        matches!(found("1", "proj").await, Found::OpenCreate(id) if id == a.id),
        "its own sandbox is the create's"
    );
    assert!(
        matches!(found("2", "proj").await, Found::Orphan),
        "another generation is not"
    );
    assert!(
        matches!(found("1", "elsewhere").await, Found::Orphan),
        "another workspace is not"
    );
}

// contract: RTM-003 (only a live mapping of exactly the listed sandbox links it; an ended one is
// history, and the sandbox is classified as found)
#[tokio::test]
async fn rtm_003_an_ended_mapping_never_links_a_running_sandbox() {
    use fort_store::repos::SandboxMapRepo as _;
    let x = ExecWorld::new();
    let (agents, _h) = x.running(&["worker"]).await;
    let sbx = x.live(agents[0].id).await;
    let listed = || discovery::listing(x.runtime.inner.sandboxes().remove(0)).unwrap();
    assert!(
        matches!(
            classify(&x.w.deps, &listed()).await.unwrap(),
            Found::Linked(_)
        ),
        "a live mapping links it"
    );
    // Whatever its labels have become: the live row is the store's own authority.
    let mut stripped = listed();
    stripped.observation.labels.remove("fort.io/generation");
    stripped.generation = None;
    assert!(
        matches!(
            classify(&x.w.deps, &stripped).await.unwrap(),
            Found::Linked(_)
        ),
        "whatever its labels"
    );
    x.w.store
        .end(&sbx.sandbox_id, crate::support::at(1))
        .await
        .unwrap();
    assert!(
        matches!(classify(&x.w.deps, &listed()).await.unwrap(), Found::Orphan),
        "an ended one does not"
    );
}

// contract: RTM-014 (A6: a sandbox with a live mapping is linked whatever its labels, so a dead
// probe label never makes it an orphan to stop or delete)
#[tokio::test]
async fn rtm_014_a_mapped_sandbox_with_a_dead_probe_label_is_never_an_orphan() {
    let x = ExecWorld::new();
    let (_agents, _h) = x.running(&["worker"]).await;
    let mut listed = discovery::listing(x.runtime.inner.sandboxes().remove(0)).unwrap();
    let run = fort_core::runtime::ApplyId::from_ulid(ulid::Ulid::from_parts(9, 9));
    listed
        .observation
        .labels
        .insert("fort.io/probe".to_owned(), run.to_string());
    assert!(
        matches!(
            classify(&x.w.deps, &listed).await.unwrap(),
            Found::Linked(_)
        ),
        "linked, not an orphan of an absent run"
    );
}

/// The store's sandbox map with its by-id read failing.
struct Unreadable(Arc<fort_testkit::repos::FakeStore>);

#[async_trait::async_trait]
impl fort_store::repos::SandboxMapRepo for Unreadable {
    async fn live_for_agent(
        &self,
        a: fort_core::AgentId,
    ) -> Result<Option<fort_store::types::SandboxRecord>, fort_store::StoreError> {
        self.0.live_for_agent(a).await
    }
    async fn by_sandbox_id(
        &self,
        _: &fort_core::SandboxId,
    ) -> Result<Option<fort_store::types::SandboxRecord>, fort_store::StoreError> {
        Err(fort_store::StoreError::Busy)
    }
    async fn by_name(
        &self,
        ws: &WorkspaceRef,
        n: &SandboxName,
    ) -> Result<Option<fort_store::types::SandboxRecord>, fort_store::StoreError> {
        self.0.by_name(ws, n).await
    }
    async fn live_all(
        &self,
    ) -> Result<Vec<fort_store::types::SandboxRecord>, fort_store::StoreError> {
        self.0.live_all().await
    }
    async fn link(
        &self,
        l: fort_store::types::LinkSandbox,
    ) -> Result<fort_store::types::SandboxRecord, fort_store::StoreError> {
        self.0.link(l).await
    }
    async fn record_policy(
        &self,
        p: fort_store::types::RecordPolicy,
    ) -> Result<(), fort_store::StoreError> {
        self.0.record_policy(p).await
    }
    async fn end(
        &self,
        id: &fort_core::SandboxId,
        at: fort_core::TimestampMs,
    ) -> Result<(), fort_store::StoreError> {
        self.0.end(id, at).await
    }
}

// contract: RTM-014 (impl-plan §9.10.6: ownership that cannot be read authorizes nothing: a
// failed mapping read is never "unmapped", so the sandbox is never still an orphan to delete)
#[tokio::test]
async fn rtm_014_unreadable_ownership_authorizes_no_delete() {
    // contract: ENF-011
    let x = ExecWorld::new();
    let mut obs = crate::support::runtime(fort_core::runtime::SandboxPhase::Stopped);
    for (k, v) in [
        ("fort.io/managed-by", "fortd".to_owned()),
        (
            "fort.io/agent",
            fort_core::AgentId::from_ulid(ulid::Ulid::from_parts(7, 21)).to_string(),
        ),
        ("fort.io/generation", "1".to_owned()),
    ] {
        obs.labels.insert(k.to_owned(), v);
    }
    let s = discovery::listing(obs).unwrap();
    assert!(
        super::still_orphan(&x.w.deps, &s, false).await,
        "readable: an orphan"
    );
    let mut deps = x.w.deps.clone();
    deps.sandboxes = Arc::new(Unreadable(x.w.store.clone()));
    assert!(
        classify(&deps, &s).await.is_err(),
        "the read error surfaces"
    );
    assert!(
        !super::still_orphan(&deps, &s, false).await,
        "unreadable ownership is never an orphan"
    );
}

// contract: RTM-003 (a sandbox that has become adoptable since it was sorted as an orphan is
// left for adoption: it is still an orphan only when adoption was tried and refused)
#[tokio::test]
async fn rtm_003_an_adoptable_sandbox_is_an_orphan_only_once_adoption_refused_it() {
    use fort_store::repos::RuntimeOpRepo as _;
    use fort_store::types::OpOutcome;
    let x = ExecWorld::new();
    let a = x.agent().await;
    let rec = fort_store::repos::AgentRepo::get(&*x.w.store, a.id)
        .await
        .unwrap()
        .unwrap();
    let op = OpId::from_random([6; 16]);
    let begin = BeginGeneration {
        id: a.id,
        expected_status: rec.status,
        expected_generation: None,
        op,
        target: SandboxName::new("a1").unwrap(),
        payload_digest: [0; 32],
        now: crate::support::at(0),
    };
    x.w.store.begin_generation(begin).await.unwrap();
    x.w.store
        .finish(op, OpOutcome::Abandoned, crate::support::at(1))
        .await
        .unwrap();
    let mut obs = crate::support::runtime(fort_core::runtime::SandboxPhase::Ready);
    for (k, v) in [
        ("fort.io/managed-by", "fortd".to_owned()),
        ("fort.io/agent", a.id.to_string()),
        ("fort.io/generation", "1".to_owned()),
    ] {
        obs.labels.insert(k.to_owned(), v);
    }
    let s = discovery::listing(obs).unwrap();
    assert!(matches!(
        classify(&x.w.deps, &s).await.unwrap(),
        Found::Adopt(_)
    ));
    assert!(
        !super::still_orphan(&x.w.deps, &s, false).await,
        "adoptable now: left for adoption"
    );
    assert!(
        super::still_orphan(&x.w.deps, &s, true).await,
        "adoption refused it: still an orphan"
    );
}
