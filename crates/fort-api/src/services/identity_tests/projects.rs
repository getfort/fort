//! A project created or first declared by an apply rebuilds the authorisation set (SPA-487,
//! design/05 §2.13), so a global binding reaches it at once (RBAC-002); a failed rebuild keeps
//! the previous set and denies the new project (RBAC-012).

use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};

use fort_proto::v1::{
    self as pb, ApplyBundleResponse, CreateProjectRequest, CreateProjectResponse,
    GetProjectRequest, GetProjectResponse, ListProjectsRequest, ListProjectsResponse,
};
use fort_testkit::FakeStore;
use tonic::{Code, Status};

use super::support::{BG, H, Who, call_at, harness};
use crate::services::apply_tests::{grant_all, key, req};
use crate::services::test_faults::CountingProjectSet;
use crate::services::test_world::{World, projects, world_tweaked};

const CREATE: &str = "/fort.v1.ProjectService/CreateProject";
const GET: &str = "/fort.v1.ProjectService/GetProject";
const LIST: &str = "/fort.v1.ProjectService/ListProjects";
const APPLY: &str = "/fort.v1.PolicyService/ApplyBundle";

impl H {
    /// As `who`: `CreateProject name`.
    async fn create(&self, who: Who<'_>, name: &str) -> Result<pb::Project, Status> {
        let r = CreateProjectRequest {
            name: name.to_owned(),
            request_id: String::new(),
        };
        let got: CreateProjectResponse = call_at(&self.w.deps, who, CREATE, &r).await?;
        Ok(got.project.unwrap())
    }

    /// As `who`: `GetProject name`.
    async fn get(&self, who: Who<'_>, name: &str) -> Result<pb::Project, Status> {
        let r = GetProjectRequest {
            project: name.to_owned(),
        };
        let got: GetProjectResponse = call_at(&self.w.deps, who, GET, &r).await?;
        Ok(got.project.unwrap())
    }

    /// As `who`: the names `ListProjects` answers.
    async fn names(&self, who: Who<'_>) -> Vec<String> {
        let r = ListProjectsRequest::default();
        let got: ListProjectsResponse = call_at(&self.w.deps, who, LIST, &r).await.unwrap();
        got.projects.into_iter().map(|p| p.name).collect()
    }
}

const BOOT: Who<'static> = Who::Bearer("boot");
const HENRY: Who<'static> = Who::Bearer("henry");
const CAROL: Who<'static> = Who::Bearer("carol");

// contract: RBAC-002
#[tokio::test]
async fn created_project_is_readable_through_a_global_binding() {
    let h = harness().await;
    h.create(BOOT, "smoke").await.unwrap();
    // The VM's failure: the global admin who made it could not read it.
    h.get(BOOT, "smoke").await.unwrap();
    h.get(HENRY, "smoke").await.unwrap();
    assert!(h.names(HENRY).await.contains(&"smoke".to_owned()));
    // A project binding does not widen to the new project.
    let st = h.get(CAROL, "smoke").await.unwrap_err();
    assert_eq!(st.code(), Code::PermissionDenied, "{st:?}");
}

// contract: RBAC-002
#[tokio::test]
async fn project_first_declared_by_an_apply_is_readable_through_a_global_binding() {
    let h = harness().await;
    let files = projects(&["sre", "support", "fresh"]);
    let r = req(&files, "", &key());
    let _: ApplyBundleResponse = call_at(&h.w.deps, BOOT, APPLY, &r).await.unwrap();
    h.get(HENRY, "fresh").await.unwrap();
    h.get(HENRY, "sre").await.unwrap();
}

/// Everything logged at any level while the guard lives, on this thread.
#[derive(Clone, Default)]
struct Logs(Arc<Mutex<Vec<u8>>>);

impl std::io::Write for Logs {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(b);
        Ok(b.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl Logs {
    fn capture(&self) -> tracing::subscriber::DefaultGuard {
        let w = self.clone();
        let subscriber = tracing_subscriber::fmt()
            .with_max_level(tracing::Level::TRACE)
            .with_ansi(false)
            .with_writer(move || w.clone())
            .finish();
        tracing::subscriber::set_default(subscriber)
    }

    fn errors(&self) -> Vec<String> {
        let text = String::from_utf8(self.0.lock().unwrap().clone()).unwrap();
        text.lines()
            .filter(|l| l.contains("ERROR"))
            .map(str::to_owned)
            .collect()
    }
}

// contract: RBAC-012
#[tokio::test]
async fn failed_rebuild_after_create_answers_ok_and_keeps_the_project_denied() {
    // A current-thread runtime: the capture sees the create, which runs on a spawned task.
    let logs = Logs::default();
    let _guard = logs.capture();
    let h = harness().await;
    h.id.held.fail.store(true, Ordering::SeqCst);

    // The create is committed and answers OK; the row is there (break-glass lists it).
    h.create(BOOT, "smoke").await.unwrap();
    assert!(h.names(BG).await.contains(&"smoke".to_owned()));
    // The previous set stays: the global viewer is denied, and the service says degraded.
    let st = h.get(HENRY, "smoke").await.unwrap_err();
    assert_eq!(st.code(), Code::PermissionDenied, "{st:?}");
    assert!(h.id.svc.degraded());

    // The error names the cause, never a principal's details.
    let errors = logs.errors();
    let line = errors
        .iter()
        .find(|l| l.contains("authorisation snapshot unreadable"))
        .unwrap_or_else(|| panic!("no failed-rebuild line in {errors:?}"));
    assert!(line.contains("error=io"), "{line}");
    let details = [
        h.id("boot").to_string(),
        h.id("henry").to_string(),
        "henry".to_owned(),
        "boot".to_owned(),
    ];
    for l in &errors {
        for d in &details {
            assert!(!l.contains(d.as_str()), "{d} in {l}");
        }
    }

    // The next rebuild succeeds and admits both projects.
    h.create(BOOT, "other").await.unwrap();
    h.get(HENRY, "smoke").await.unwrap();
    h.get(HENRY, "other").await.unwrap();
    assert!(!h.id.svc.degraded());
}

/// A world where caller 1 holds every permission, with `counter` as the listener.
fn counted(counter: &Arc<CountingProjectSet>) -> World {
    let c = counter.clone();
    let w = world_tweaked(Arc::new(FakeStore::new()), move |d| d.project_set = c);
    grant_all(&w, 1);
    w
}

async fn create(w: &World, name: &str, id: &str) -> Result<CreateProjectResponse, Status> {
    let r = CreateProjectRequest {
        name: name.to_owned(),
        request_id: id.to_owned(),
    };
    w.unary(CREATE, &r).await
}

// contract: RBAC-012
#[tokio::test]
async fn create_tells_the_listener_once_and_a_refused_create_does_not() {
    let counter = Arc::new(CountingProjectSet::default());
    let w = counted(&counter);
    let id = key();
    create(&w, "smoke", &id).await.unwrap();
    assert_eq!(counter.calls(), 1, "one successful create");

    let taken = create(&w, "smoke", &key()).await.unwrap_err();
    assert_eq!(taken.code(), Code::AlreadyExists);
    let reserved = create(&w, "fort-x", &key()).await.unwrap_err();
    assert_eq!(reserved.code(), Code::InvalidArgument);
    // A replay answers the first call's project and writes nothing.
    create(&w, "smoke", &id).await.unwrap();
    assert_eq!(counter.calls(), 1, "no write, no rebuild");
}
