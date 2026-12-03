//! The reconciler's project repo (SPA-487) over `FakeStore` seeded with design/05 §7.4's matrix,
//! the identity service over the real `Authorizer` and Cedar engine: a completed removal drops
//! a project-scoped holder, and the listener is told only after a successful create or delete.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};

use async_trait::async_trait;
use fort_api::ProjectSetListener;
use fort_authn::SlackLinks;
use fort_authn::tokens::{LocalTokens, PepperState};
use fort_authz::service::IdentityDeps;
use fort_authz::{Authorizer, IdentityService};
use fort_config::auth::AuthConfig;
use fort_core::clock::{Clock, SystemClock};
use fort_core::identity::{AuthzTarget, Caller, Permission, PermissionCheck};
use fort_core::ledger::payload::{EntryBody, ProjectCreated};
use fort_core::ledger::{Actor, LedgerDraft, StreamRef};
use fort_core::policy_ir::ProjectName;
use fort_core::runtime::ProjectState;
use fort_core::{OrgId, ProjectId, TimestampMs};
use fort_store::StoreError;
use fort_store::repos::{IdentityRepo, ProjectRepo};
use fort_store::types::NewProject;
use fort_testkit::fixtures::FIXTURE_TIME;
use fort_testkit::{FakeStore, rbac_matrix};

use fort_api::authz::{RepoScopeLookup, ScopeLookup, ScopeRepos};

use super::{RebuildOnChange, reconciler_projects};

/// The matrix store, its `sre` project, `ci` (operator on `sre`), and the started service.
struct World {
    store: Arc<FakeStore>,
    sre: ProjectId,
    ci: Caller,
    svc: Arc<IdentityService>,
    check: Arc<dyn PermissionCheck>,
}

async fn world() -> World {
    let f = rbac_matrix().unwrap();
    let store = Arc::new(FakeStore::new());
    store.seed(&f).unwrap();
    let clock: Arc<dyn Clock> = Arc::new(SystemClock);
    let repo: Arc<dyn IdentityRepo> = store.clone();
    let tokens = Arc::new(LocalTokens::new(
        repo.clone(),
        clock.clone(),
        PepperState::Disabled,
    ));
    let svc = Arc::new(IdentityService::new(IdentityDeps {
        org: OrgId::default(),
        repo: repo.clone(),
        outbox: store.clone(),
        authz: Arc::new(Authorizer::new(Arc::new(fort_warden_cedar::CedarEngine))),
        tokens: tokens.clone(),
        slack: Arc::new(SlackLinks::new(repo, clock.clone())),
        caches: vec![tokens],
        clock,
        auth: AuthConfig::default(),
        local: None,
    }));
    svc.start().await.unwrap();
    World {
        sre: f.sre().unwrap(),
        ci: f.get("ci").unwrap().caller.clone(),
        check: svc.permission_check(),
        store,
        svc,
    }
}

impl World {
    fn ci_reads_sre(&self) -> bool {
        let target = AuthzTarget::Project(self.sre);
        self.check.check(&self.ci, Permission::AgentsRead, target)
    }
}

/// A listener that counts its calls.
#[derive(Default)]
struct Counting(AtomicU32);

#[async_trait]
impl ProjectSetListener for Counting {
    async fn project_set_changed(&self) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }
}

/// A new project `name` and its `project_created` record, as `CreateProject` writes them.
fn new_project(name: &str) -> (NewProject, LedgerDraft) {
    let p = NewProject {
        org: OrgId::default(),
        id: ProjectId::from_ulid(ulid::Ulid::generate()),
        name: ProjectName::new(name).unwrap(),
        now: FIXTURE_TIME,
    };
    let body = EntryBody::ProjectCreated(ProjectCreated {
        project_id: p.id,
        name: p.name.clone(),
    });
    let rec = LedgerDraft::new(StreamRef::System.id(), p.now, Actor::System {}, None, body);
    (p, rec.unwrap())
}

const NOW: TimestampMs = TimestampMs::from_millis(1_800_000_000_000);

// contract: RBAC-002
#[tokio::test]
async fn completed_removal_drops_a_project_scoped_holder() {
    // design/05 §2.12: a binding to a deleted project matches nothing.
    // Through the bare store the set keeps `sre`: the stale allow this removes.
    let bare = world().await;
    assert!(bare.ci_reads_sre(), "ci is an operator on sre");
    let repo: Arc<dyn ProjectRepo> = bare.store.clone();
    repo.set_state(bare.sre, ProjectState::Deleted, "", NOW)
        .await
        .unwrap();
    assert!(bare.ci_reads_sre(), "nothing rebuilt the set");

    // Through fortd's wrapper the soft delete rebuilds it, so ci holds nothing on sre.
    let w = world().await;
    assert!(w.ci_reads_sre());
    let repo = reconciler_projects(w.store.clone(), w.svc.clone(), lookup_over(&w.store));
    repo.set_state(w.sre, ProjectState::Deleted, "", NOW)
        .await
        .unwrap();
    assert!(!w.ci_reads_sre(), "the removed project left the set");
    assert!(!w.svc.degraded());
}

// contract: RBAC-012
#[tokio::test]
async fn wrapper_tells_only_after_a_successful_create_or_deleted() {
    let w = world().await;
    let counter = Arc::new(Counting::default());
    let repo = RebuildOnChange {
        inner: w.store.clone(),
        listener: counter.clone(),
        scopes: lookup_over(&w.store),
    };
    let calls = || counter.0.load(Ordering::SeqCst);

    repo.set_state(w.sre, ProjectState::Ready, "", NOW)
        .await
        .unwrap();
    assert_eq!(calls(), 0, "a state that ends no removal");

    let unknown = ProjectId::from_ulid(ulid::Ulid::generate());
    let missing = repo
        .set_state(unknown, ProjectState::Deleted, "", NOW)
        .await;
    assert_eq!(missing, Err(StoreError::NotFound));
    assert_eq!(calls(), 0, "a failed delete tells no one");

    repo.set_state(w.sre, ProjectState::Deleted, "", NOW)
        .await
        .unwrap();
    assert_eq!(calls(), 1, "a completed removal");

    let (p, rec) = new_project("smoke");
    repo.create(p, rec, None).await.unwrap();
    assert_eq!(calls(), 2, "a created project");

    let (p, rec) = new_project("smoke");
    let taken = repo.create(p, rec, None).await;
    assert_eq!(taken.map(|_| ()), Err(StoreError::Constraint("projects")));
    assert_eq!(calls(), 2, "a refused create tells no one");

    let q = fort_store::types::ProjectQuery {
        org: OrgId::default(),
        include_deleted: true,
        page: fort_store::types::Page::default(),
    };
    repo.list(q).await.unwrap();
    repo.resolve(&OrgId::default(), "smoke").await.unwrap();
    assert_eq!(calls(), 2, "reads tell no one");
}

/// A real scope lookup (with its cache) over `store`.
fn lookup_over(store: &Arc<FakeStore>) -> Arc<RepoScopeLookup> {
    Arc::new(RepoScopeLookup::new(
        OrgId::default(),
        ScopeRepos {
            projects: store.clone(),
            agents: store.clone(),
            tool_servers: store.clone(),
            approvals: store.clone(),
            step_ups: store.clone(),
            identity: store.clone(),
        },
    ))
}

// contract: RBAC-002
#[tokio::test]
async fn completed_removal_clears_the_scope_cache() {
    // SPA-491: a project looked up while live is cached as live. When the reconciler finishes
    // its removal, through fortd's wrapper, the cache must forget it; otherwise a global
    // holder's read of the removed project's streams stays on the project and is refused. The
    // removal's own apply commit clears the cache earlier, so only a lookup made after it and
    // before the soft delete shows the bug: this is that case, through the real wrapper.
    let w = world().await;
    let lookup = lookup_over(&w.store);
    let key = w.sre.to_string();
    assert_eq!(
        lookup.project(&key).await.unwrap(),
        Some(w.sre),
        "live, now cached"
    );

    let repo = reconciler_projects(w.store.clone(), w.svc.clone(), lookup.clone());
    repo.set_state(w.sre, ProjectState::Deleted, "", NOW)
        .await
        .unwrap();
    assert_eq!(
        lookup.project(&key).await.unwrap(),
        None,
        "the removed project is still cached as live"
    );
}

// contract: RBAC-002
#[tokio::test]
async fn a_failed_delete_leaves_the_scope_cache_alone() {
    // The cache is cleared by a completed removal only: here the store already says `sre` is
    // gone while the cache holds it (as after an earlier read), and a refused delete of some
    // other project must not touch the cache.
    let w = world().await;
    let lookup = lookup_over(&w.store);
    let key = w.sre.to_string();
    assert_eq!(lookup.project(&key).await.unwrap(), Some(w.sre));
    let bare: Arc<dyn ProjectRepo> = w.store.clone();
    bare.set_state(w.sre, ProjectState::Deleted, "", NOW)
        .await
        .unwrap();

    let repo = reconciler_projects(w.store.clone(), w.svc.clone(), lookup.clone());
    let unknown = ProjectId::from_ulid(ulid::Ulid::generate());
    let missing = repo
        .set_state(unknown, ProjectState::Deleted, "", NOW)
        .await;
    assert_eq!(missing, Err(StoreError::NotFound));
    assert_eq!(
        lookup.project(&key).await.unwrap(),
        Some(w.sre),
        "a failed delete cleared the cache"
    );
}

// contract: RBAC-002
#[tokio::test]
async fn a_state_that_ends_no_removal_leaves_the_scope_cache_alone() {
    // Only a completed removal clears the cache: the store already says `sre` is gone while
    // the cache holds it, and a state change that ends no removal must not touch the cache.
    let w = world().await;
    let lookup = lookup_over(&w.store);
    let key = w.sre.to_string();
    assert_eq!(lookup.project(&key).await.unwrap(), Some(w.sre));
    let bare: Arc<dyn ProjectRepo> = w.store.clone();
    bare.set_state(w.sre, ProjectState::Deleted, "", NOW)
        .await
        .unwrap();
    let (other, rec) = new_project("other");
    let other_id = other.id;
    bare.create(other, rec, None).await.unwrap();

    let repo = reconciler_projects(w.store.clone(), w.svc.clone(), lookup.clone());
    repo.set_state(other_id, ProjectState::Ready, "", NOW)
        .await
        .unwrap();
    assert_eq!(
        lookup.project(&key).await.unwrap(),
        Some(w.sre),
        "a state that ends no removal cleared the cache"
    );
}
