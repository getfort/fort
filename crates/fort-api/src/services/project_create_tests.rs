//! `ProjectService.CreateProject` through `router()` (M24a): a project before its first apply,
//! the first apply that adopts it, the name rules, `request_id` replay, its permission and its
//! ledger entry.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use fort_core::OrgId;
use fort_core::identity::{Permission, Scope};
use fort_core::ledger::Actor;
use fort_core::ledger::payload::EntryBody;
use fort_core::runtime::{OpId, ProjectRuntimeSpec, ProjectState, Runtime as _};
use fort_proto::v1::{ApplyBundleResponse, CreateProjectRequest, CreateProjectResponse};
use fort_store::repos::{AgentRepo, LedgerOutboxRepo, ProjectRepo};
use fort_store::types::{AgentQuery, Desired, Page};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use async_trait::async_trait;
use fort_core::{SystemClock, TimestampMs};
use fort_store::repos::ApiRequestRepo;
use fort_store::types::{ApiRequest, RequestKey, Reserve};
use fort_testkit::repos::FakeStore;

use tonic::{Code, Status};

use super::agent_keyed as keyed;
use super::apply_tests::{active_hash, admin, apply, bundle, key, outbox, parts, req, services};
use super::project_create::after_conflict;
use super::project_tests::{apply as seed_projects, grant};
use super::provider::tests::{anthropic, fx_with, register, rid};
use super::request_backlog::RequestBacklog;
use super::test_world::{Files, World, projects, with_agent, world, world_tweaked};
use fort_proto::v1::ErrorCode;
use fort_store::StoreError;

const CREATE: &str = "/fort.v1.ProjectService/CreateProject";
const GET: &str = "/fort.v1.ProjectService/GetProject";

fn request(name: &str, id: &str) -> CreateProjectRequest {
    CreateProjectRequest {
        name: name.to_owned(),
        request_id: id.to_owned(),
    }
}

pub(super) async fn create(
    w: &World,
    name: &str,
    id: &str,
) -> Result<CreateProjectResponse, Status> {
    w.unary(CREATE, &request(name, id)).await
}

pub(super) async fn project(w: &World, name: &str) -> Option<fort_store::types::Project> {
    ProjectRepo::resolve(&*w.store, &OrgId::default(), name)
        .await
        .unwrap()
}

/// Applies `files` over the active bundle with the removal of projects confirmed (API-012).
async fn apply_removing(w: &World, files: &Files) -> Result<ApplyBundleResponse, Status> {
    let mut r = req(files, &active_hash(w).await, "");
    r.allow_removals = true;
    w.unary("/fort.v1.PolicyService/ApplyBundle", &r).await
}

/// What the reconciler does for a project: the workspace exists and the row says so.
pub(super) async fn ensure(w: &World, name: &str) {
    let p = project(w, name).await.unwrap();
    let spec = ProjectRuntimeSpec {
        id: p.id,
        name: p.name.clone(),
    };
    let op = OpId::from_random(ulid::Ulid::generate().to_bytes());
    w.runtime.ensure_project(&spec, op).await.unwrap();
    w.store
        .set_state(p.id, ProjectState::Ready, "", super::project_tests::NOW)
        .await
        .unwrap();
}

/// The SRE shape: project `sre`, agent `a1` using provider `anthropic`, and a tool server whose
/// credential `tok` is a stored secret.
fn sre_bundle() -> Files {
    let mut f = with_agent(
        super::policy_tests::with_ops(projects(&["sre"]), "sre"),
        "sre",
        "a1",
        "providers: [anthropic]\n",
    );
    let server = f.get_mut("projects/sre/tool-servers/ops.yaml").unwrap();
    server.push_str("credentials:\n  - { secret: tok, env: TOKEN }\n");
    f
}

/// Writes secret `tok` of project `sre`, as `PutToolSecret` does.
async fn put_tok(w: &World) {
    use fort_store::repos::ToolSecretRepo;
    let p = project(w, "sre").await.unwrap().id;
    let blob = fort_store::types::SealedBlob {
        nonce: vec![1; 12],
        ciphertext: vec![1; 32],
        kek_id: "kek1".to_owned(),
    };
    let (by, kind) = (
        fort_core::ActorRef::system(),
        fort_core::toolhost::SecretKind::Opaque,
    );
    let draft = super::test_world::system_draft(super::project_tests::NOW);
    let name = "tok".parse().unwrap();
    w.store
        .put_sealed(&p, &name, kind, &blob, 1, &by, draft, None)
        .await
        .unwrap();
}

// contract: API-011
#[tokio::test]
async fn api_011_create_then_register_then_apply() {
    let f = fx_with(&[]).await;
    let w = &f.w;
    // Before: nothing to register against, and the apply is refused (E0404 and E0407).
    let refused = apply(w, &sre_bundle(), "").await.unwrap_err();
    assert!(
        matches!(
            refused.code(),
            Code::InvalidArgument | Code::FailedPrecondition
        ),
        "{refused:?}"
    );
    let why = format!("{refused:?}");
    assert!(
        why.contains("POL-E0404") && why.contains("POL-E0407"),
        "{why}"
    );
    assert_eq!(active_hash(w).await, "", "nothing committed");

    let made = create(w, "sre", &rid()).await.unwrap().project.unwrap();
    assert_eq!(made.name, "sre");
    assert_eq!(made.state, fort_proto::v1::ProjectState::Pending as i32);
    ensure(w, "sre").await;
    register(w, &anthropic("anthropic", &rid())).await.unwrap();
    put_tok(w).await;

    // The apply now passes, and the agent belongs to the project that was created.
    apply(w, &sre_bundle(), "").await.unwrap();
    assert_eq!(project(w, "sre").await.unwrap().id.to_string(), made.id);
    let q = AgentQuery {
        org: OrgId::default(),
        project: Some(project(w, "sre").await.unwrap().id),
        status: None,
        include_deleted: false,
        page: Page::default(),
    };
    let agents = AgentRepo::list(&*w.store, q).await.unwrap().items;
    assert_eq!(agents.len(), 1);
    assert_eq!(agents[0].agent.project_id.to_string(), made.id);
}

// contract: API-011
#[tokio::test]
async fn api_011_undeclared_created_project_kept() {
    let w = admin();
    let made = create(&w, "keep", &rid()).await.unwrap().project.unwrap();
    let before = project(&w, "keep").await.unwrap();
    // An apply that declares another project only.
    let r = apply(&w, &bundle(&["a1"]), "").await.unwrap();
    let diff = r.diff.unwrap();
    assert!(
        diff.projects.iter().all(|p| p.project != "keep"),
        "the created project is not in the diff: {diff:?}"
    );
    let after = project(&w, "keep").await.unwrap();
    assert_eq!(after, before, "row, state and time unchanged");
    assert_eq!(
        (after.desired, after.id.to_string()),
        (Desired::Present, made.id)
    );
    // A second apply leaves it alone too.
    apply(&w, &bundle(&["a1", "a2"]), "").await.unwrap();
    assert_eq!(project(&w, "keep").await.unwrap(), before);
}

// contract: API-011
#[tokio::test]
async fn api_011_name_rules() {
    let w = admin();
    // `default` is OpenShell's built-in workspace (SPA-726): it could never become ready.
    for bad in [
        "fort-probe",
        "fort-x",
        "fort-",
        "default",
        "Not A Name",
        "",
        "9lives",
    ] {
        let st = create(&w, bad, &rid()).await.unwrap_err();
        assert_eq!(st.code(), Code::InvalidArgument, "{bad:?}");
    }
    assert!(project(&w, "fort-x").await.is_none(), "nothing was made");
    assert!(project(&w, "default").await.is_none(), "nothing was made");
    create(&w, "sre", &rid()).await.unwrap();
    let st = create(&w, "sre", &rid()).await.unwrap_err();
    assert_eq!(
        parts(&st),
        (
            Code::AlreadyExists,
            ErrorCode::AlreadyExists,
            "project_exists".to_owned()
        )
    );
    // A project being removed keeps its name until the reconciler has finished with it.
    apply(&w, &projects(&["gone"]), "").await.unwrap();
    apply_removing(&w, &projects(&["other"])).await.unwrap();
    let st = create(&w, "gone", &rid()).await.unwrap_err();
    assert_eq!(
        (st.code(), parts(&st).2),
        (
            Code::FailedPrecondition,
            "project_removal_unfinished".to_owned()
        )
    );
}

// contract: API-007
#[tokio::test]
async fn api_007_create_project_replay() {
    let w = admin();
    let id = rid();
    let first = create(&w, "sre", &id).await.unwrap().project.unwrap();
    let again = create(&w, "sre", &id).await.unwrap().project.unwrap();
    assert_eq!(first.id, again.id, "the same answer, created once");
    let st = create(&w, "other", &id).await.unwrap_err();
    assert_eq!(parts(&st).0, Code::AlreadyExists);
    assert!(project(&w, "other").await.is_none());
    assert_eq!(outbox(&w).await, 1, "one project_created");

    // Identical calls started together all answer the one project.
    let id = rid();
    let (one, two, three) = tokio::join!(
        create(&w, "web", &id),
        create(&w, "web", &id),
        create(&w, "web", &id),
    );
    let ids: Vec<_> = [one, two, three]
        .into_iter()
        .map(|r| r.unwrap().project.unwrap().id)
        .collect();
    assert!(ids.windows(2).all(|p| p[0] == p[1]), "{ids:?}");
    assert_eq!(outbox(&w).await, 2, "and one more entry");

    // A record older than 24 h no longer answers: the id is used again.
    let old = rid();
    seed_old_record(&w, "stale", &old).await;
    let fresh = create(&w, "app", &old).await.unwrap().project.unwrap();
    assert_eq!(fresh.name, "app");
}

/// A project made 25 hours ago under `request_id`, as the store records it.
async fn seed_old_record(w: &World, name: &str, request_id: &str) {
    use fort_store::types::{NewProject, RequestKey};
    let s = services(w);
    let rid: OpId = request_id.parse().unwrap();
    let req = request(name, request_id);
    let key = keyed::key(rid, keyed::CREATE_PROJECT, &req, |m| m.request_id.clear());
    let old = s.clock.now().as_millis() - 25 * 60 * 60 * 1000;
    let p = NewProject {
        org: OrgId::default(),
        id: fort_core::ProjectId::from_ulid(ulid::Ulid::generate()),
        name: name.parse().unwrap(),
        now: fort_core::TimestampMs::from_millis(old),
    };
    let rec = super::project_create::created_draft(&p, &fort_core::ActorRef::system()).unwrap();
    let key: RequestKey = key;
    w.store.create(p, rec, Some(&key)).await.unwrap();
}

// contract: API-007
#[tokio::test]
async fn api_007_after_conflict_reads_the_record_again() {
    let w = admin();
    let s = services(&w);
    let id = rid();
    let rid_op: OpId = id.parse().unwrap();
    let made = create(&w, "sre", &id).await.unwrap().project.unwrap();
    let key = |name: &str| {
        keyed::key(rid_op, keyed::CREATE_PROJECT, &request(name, &id), |m| {
            m.request_id.clear();
        })
    };
    // A duplicate that lost the race: the record is there, so its answer replays.
    for conflict in [
        StoreError::Constraint("projects"),
        StoreError::Constraint("api_requests"),
    ] {
        let got = after_conflict(&s, Some(&key("sre")), conflict)
            .await
            .unwrap();
        assert_eq!(got.id, made.id);
    }
    // The same id for another name is a mismatch, not a replay.
    let st = after_conflict(&s, Some(&key("other")), StoreError::Constraint("projects"))
        .await
        .unwrap_err();
    assert_eq!(Status::from(st).code(), Code::AlreadyExists);
    // No record: a taken name is `already exists`, a lost request record is internal.
    let st = after_conflict(&s, None, StoreError::Constraint("projects"))
        .await
        .unwrap_err();
    assert_eq!(parts(&Status::from(st)).2, "project_exists");
    let st = after_conflict(&s, None, StoreError::Constraint("api_requests"))
        .await
        .unwrap_err();
    assert_eq!(Status::from(st).code(), Code::Internal);
}

// contract: API-010
#[tokio::test]
async fn rbac_create_project_needs_global() {
    let w = world();
    seed_projects(&w.store, &["alpha"], &[("alpha", "a1")]).await;
    grant(&w, Permission::ProjectsCreate, &["alpha"]).await;
    let st = create(&w, "beta", &rid()).await.unwrap_err();
    assert_eq!(
        st.code(),
        Code::PermissionDenied,
        "project scope is not enough"
    );
    assert!(project(&w, "beta").await.is_none());
    w.authz.grant(1, Permission::ProjectsCreate, Scope::Global);
    create(&w, "beta", &rid()).await.unwrap();
}

// contract: LED-017
#[tokio::test]
async fn led_project_created_entry() {
    let w = admin();
    let made = create(&w, "sre", &key()).await.unwrap().project.unwrap();
    let rows = LedgerOutboxRepo::pending(&*w.store, 100).await.unwrap();
    assert_eq!(rows.len(), 1);
    let d = &rows[0].draft;
    assert_eq!(d.stream_id().as_str(), "system");
    assert!(
        matches!(d.actor(), Actor::Principal { .. }),
        "{:?}",
        d.actor()
    );
    let EntryBody::ProjectCreated(c) = d.body() else {
        panic!("not project_created: {:?}", d.kind());
    };
    assert_eq!(
        (c.project_id.to_string(), c.name.as_str()),
        (made.id, "sre")
    );
    // The reconciler is asked to ensure the workspace now.
    assert_eq!(w.trigger.calls.load(Ordering::SeqCst), 1);
    // A refused create writes nothing and wakes nobody.
    create(&w, "sre", &key()).await.unwrap_err();
    create(&w, "fort-x", &key()).await.unwrap_err();
    assert_eq!(outbox(&w).await, 1);
    assert_eq!(w.trigger.calls.load(Ordering::SeqCst), 1);
}

/// An `api_requests` repo whose first read finds nothing: the duplicate that checked for a
/// record just before the first call committed it.
struct Blind {
    inner: Arc<FakeStore>,
    blind: AtomicUsize,
}

#[async_trait]
impl ApiRequestRepo for Blind {
    async fn get(&self, id: &OpId, since: TimestampMs) -> Result<Option<ApiRequest>, StoreError> {
        if self.blind.load(Ordering::SeqCst) > 0 {
            self.blind.fetch_sub(1, Ordering::SeqCst);
            return Ok(None);
        }
        ApiRequestRepo::get(&*self.inner, id, since).await
    }
    async fn purge_before(&self, before: TimestampMs, limit: u32) -> Result<u64, StoreError> {
        self.inner.purge_before(before, limit).await
    }
    async fn reserve(
        &self,
        key: &RequestKey,
        at: TimestampMs,
        since: TimestampMs,
    ) -> Result<Reserve, StoreError> {
        self.inner.reserve(key, at, since).await
    }
    async fn finish(
        &self,
        key: &RequestKey,
        result_json: &str,
        at: TimestampMs,
        since: TimestampMs,
    ) -> Result<(), StoreError> {
        self.inner.finish(key, result_json, at, since).await
    }
    async fn abandon(&self, key: &RequestKey) -> Result<(), StoreError> {
        self.inner.abandon(key).await
    }
}

// contract: API-007
#[tokio::test]
async fn api_007_create_project_duplicate_after_the_first_committed() {
    let store = Arc::new(FakeStore::new());
    let blind = Blind {
        inner: store.clone(),
        blind: AtomicUsize::new(0),
    };
    let blind = Arc::new(blind);
    let repo = blind.clone();
    let w = world_tweaked(store, move |d| {
        d.api_requests = Arc::new(RequestBacklog::new(repo, Arc::new(SystemClock)));
    });
    super::apply_tests::grant_all(&w, 1);
    let id = rid();
    let first = create(&w, "sre", &id).await.unwrap().project.unwrap();
    // The same call again, whose record check came too early: it meets the taken name first,
    // reads the record again and answers the first call's project.
    blind.blind.store(1, Ordering::SeqCst);
    let again = create(&w, "sre", &id).await.unwrap().project.unwrap();
    assert_eq!(again.id, first.id);
    // Another name under the id, same race: the request record refuses it, and nothing is made.
    blind.blind.store(1, Ordering::SeqCst);
    let st = create(&w, "other", &id).await.unwrap_err();
    assert_eq!(parts(&st).1, ErrorCode::IdempotencyMismatch);
    assert!(project(&w, "other").await.is_none());
    assert_eq!(outbox(&w).await, 1, "one project_created in all");
}

// contract: API-011
#[tokio::test]
async fn api_011_create_forgets_the_cached_name() {
    use fort_proto::v1::{GetProjectRequest, GetProjectResponse};
    let w = admin();
    apply(&w, &projects(&["sre"]), "").await.unwrap();
    let old = project(&w, "sre").await.unwrap();
    // Removed, but not yet gone: a read by name caches the old id (the apply invalidated
    // the cache before this read).
    apply_removing(&w, &projects(&["other"])).await.unwrap();
    let get = |name: &str| GetProjectRequest {
        project: name.to_owned(),
    };
    let seen: GetProjectResponse = w.unary(GET, &get("sre")).await.unwrap();
    assert_eq!(seen.project.unwrap().id, old.id.to_string());
    // The removal finishes, and the name is made again.
    w.store
        .set_state(old.id, ProjectState::Deleted, "", super::project_tests::NOW)
        .await
        .unwrap();
    let made = create(&w, "sre", &rid()).await.unwrap().project.unwrap();
    assert_ne!(made.id, old.id.to_string());
    // The name now means the new project, not the cached one.
    let now: GetProjectResponse = w.unary(GET, &get("sre")).await.unwrap();
    assert_eq!(now.project.unwrap().id, made.id);
}

#[tokio::test]
async fn create_refused_once_draining() {
    // Gate 3 round 3: `CreateProject` is on the drain, so once it started nothing is created.
    let w = admin();
    assert_eq!(
        w.deps.drain.drain(std::time::Duration::from_secs(1)).await,
        0
    );
    let s = create(&w, "late", &rid()).await.unwrap_err();
    assert_eq!(s.code(), Code::Unavailable);
    assert!(
        project(&w, "late").await.is_none(),
        "a project was created while draining"
    );
}
