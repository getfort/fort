//! `ProjectRepo`: projects resolve by id or live name, keep their id across applies (S9), a
//! state change on an unknown project is `NotFound`, and `set_state(Deleted)` finishes a
//! removal so the name can be re-added with a new id (S9, R55).

use fort_core::ledger::payload::AgentChange::Removed;
use fort_core::ledger::payload::{EntryBody, ProjectCreated, ProjectEvent};
use fort_core::ledger::{Actor, LedgerDraft, StreamId, Via};
use fort_core::policy_ir::ProjectName;
use fort_core::runtime::{ApplyId, ProjectState};
use fort_core::{OrgId, PrincipalId, ProjectId};

use super::fixtures::{Declared, T0, added, agent, apply, at, bundle, hashes, op, try_apply, ulid};
use super::{Ctx, Failure, Outcome, check_eq};
use crate::error::StoreError;
use crate::repos::{ApiRequestRepo, BundleRepo, LedgerOutboxRepo, ProjectRepo};
use crate::types::{Desired, DesiredProject, NewProject, Page, ProjectQuery, RequestKey};

/// Runs every `ProjectRepo` case on a fresh store.
pub async fn run<S: ProjectRepo + BundleRepo>(fresh: impl AsyncFn() -> S) -> Outcome {
    resolve_and_set_state(&fresh().await).await?;
    deleted_frees_the_name(&fresh().await).await
}

/// The project of a new agent: `pending`, `present`, resolvable by name and by id.
async fn new_project_via_apply<S: ProjectRepo + BundleRepo>(
    s: &S,
    case: &'static str,
) -> Result<ProjectId, Failure> {
    let org = OrgId::default();
    let a = added(KEY, hashes(1), case)?;
    let ids = apply(s, 1, bundle(1, case)?, None, vec![a], case).await?;
    let id = ids.values().next().map(|a| a.project_id).ctx(case)?;
    let p = s.resolve(&org, "proj").await.ctx(case)?.ctx(case)?;
    let got = (p.id, p.workspace.as_str(), p.desired, p.state);
    check_eq(
        case,
        "new project",
        &got,
        &(id, "proj", Desired::Present, ProjectState::Pending),
    )?;
    let by_id = s.resolve(&org, &id.to_string()).await.ctx(case)?;
    check_eq(case, "resolve by id", &by_id.map(|p| p.id), &Some(id))?;
    check_eq(
        case,
        "unknown name",
        &s.resolve(&org, "nope").await.ctx(case)?,
        &None,
    )?;
    Ok(id)
}

const KEY: (&str, &str) = ("proj", "worker");

async fn resolve_and_set_state<S: ProjectRepo + BundleRepo>(s: &S) -> Outcome {
    const CASE: &str = "project_resolve_and_state";
    let org = OrgId::default();
    let id = new_project_via_apply(s, CASE).await?;
    s.set_state(id, ProjectState::Ready, "", at(T0 + 1))
        .await
        .ctx(CASE)?;
    let p = s.resolve(&org, "proj").await.ctx(CASE)?.ctx(CASE)?;
    check_eq(
        CASE,
        "after set_state",
        &(p.state, p.updated_at),
        &(ProjectState::Ready, at(T0 + 1)),
    )?;
    let unknown = ProjectId::from_ulid(ulid(77));
    let refused = s.set_state(unknown, ProjectState::Ready, "", at(T0)).await;
    check_eq(
        CASE,
        "set_state of an unknown project",
        &refused,
        &Err(StoreError::NotFound),
    )?;

    // The same live name in a later bundle is the same project.
    let again = agent(KEY, hashes(1), None, &[], CASE)?;
    apply(
        s,
        2,
        bundle(2, CASE)?,
        Some(bundle(1, CASE)?.hash),
        vec![again],
        CASE,
    )
    .await?;
    let q = ProjectQuery {
        org,
        include_deleted: false,
        page: Page::default(),
    };
    let page = ProjectRepo::list(s, q).await.ctx(CASE)?;
    let listed: Vec<_> = page.items.iter().map(|p| p.id).collect();
    check_eq(CASE, "projects listed", &listed, &vec![id])
}

/// A removed project keeps its name until `set_state(Deleted)`: a re-add before that is
/// `Conflict`, after it a new project with a new id (S9, R55).
async fn deleted_frees_the_name<S: ProjectRepo + BundleRepo>(s: &S) -> Outcome {
    const CASE: &str = "project_deleted_frees_the_name";
    let org = OrgId::default();
    let old = new_project_via_apply(s, CASE).await?;
    remove_and_readd_early(s, CASE).await?;
    s.set_state(old, ProjectState::Deleted, "", at(T0 + 2))
        .await
        .ctx(CASE)?;
    check_eq(
        CASE,
        "resolve after deletion",
        &s.resolve(&org, KEY.0).await.ctx(CASE)?,
        &None,
    )?;
    let back = vec![added(KEY, hashes(1), CASE)?];
    let ids = apply(
        s,
        4,
        bundle(4, CASE)?,
        Some(bundle(2, CASE)?.hash),
        back,
        CASE,
    )
    .await?;
    let new = ids.values().next().map(|a| a.project_id).ctx(CASE)?;
    if new == old {
        return Err(Failure {
            case: CASE,
            detail: format!("the re-added project kept its old id {old}"),
        });
    }
    let live = s.resolve(&org, KEY.0).await.ctx(CASE)?.map(|p| p.id);
    check_eq(CASE, "resolve after the re-add", &live, &Some(new))?;
    let q = ProjectQuery {
        org,
        include_deleted: true,
        page: Page::default(),
    };
    let page = ProjectRepo::list(s, q).await.ctx(CASE)?;
    let mut both: Vec<_> = page
        .items
        .iter()
        .map(|p| (p.id, p.deleted_at.is_some()))
        .collect();
    both.sort();
    let mut want = vec![(old, true), (new, false)];
    want.sort();
    check_eq(CASE, "both rows, the old one deleted", &both, &want)
}

/// Apply 2 removes project `proj` and its agent; apply 3 re-adds them before the removal has
/// finished, which is `Conflict` (aborted).
async fn remove_and_readd_early<S: BundleRepo>(s: &S, case: &'static str) -> Outcome {
    let b = |n| bundle(n, case).map(|b| b.hash);
    let removal = Declared {
        projects: vec![DesiredProject {
            name: ProjectName::new(KEY.0).ctx(case)?,
            desired: Desired::Absent,
        }],
        agents: vec![agent(KEY, hashes(1), Some(Removed), &[], case)?],
        ..Declared::default()
    };
    try_apply(s, 2, bundle(2, case)?, Some(b(1)?), removal, case)
        .await?
        .ctx(case)?;
    let back = || added(KEY, hashes(1), case).map(|a| vec![a]);
    let early = try_apply(s, 3, bundle(3, case)?, Some(b(2)?), back()?.into(), case).await?;
    let conflict = Err(StoreError::Conflict);
    check_eq(
        case,
        "re-add before the removal finished",
        &early.map(|r| r.0.id),
        &conflict,
    )?;
    s.abort_apply(ApplyId::from_ulid(ulid(3)), "test", at(T0))
        .await
        .ctx(case)?;
    Ok(())
}

/// Runs the `ProjectRepo::create` cases on fresh stores (M24a).
pub async fn run_create<S>(fresh: impl AsyncFn() -> S) -> Outcome
where
    S: ProjectRepo + BundleRepo + LedgerOutboxRepo + ApiRequestRepo,
{
    create_and_refusals(&fresh().await).await?;
    create_with_request(&fresh().await).await?;
    create_after_removal(&fresh().await).await
}

fn new_project(n: u128, name: &str, case: &'static str) -> Result<NewProject, Failure> {
    Ok(NewProject {
        org: OrgId::default(),
        id: ProjectId::from_ulid(ulid(n)),
        name: ProjectName::new(name).ctx(case)?,
        now: at(T0 + 5),
    })
}

/// The `project_created` entry of `p`, by a principal.
fn created(p: &NewProject, case: &'static str) -> Result<LedgerDraft, Failure> {
    let body = EntryBody::ProjectCreated(ProjectCreated {
        project_id: p.id,
        name: p.name.clone(),
    });
    let actor = Actor::Principal {
        principal_id: PrincipalId::from_ulid(ulid(900)),
        via: Via::Api,
        display: None,
    };
    let stream = StreamId::new("system").ctx(case)?;
    LedgerDraft::new(stream, p.now, actor, None, body).ctx(case)
}

/// The kinds waiting in the outbox, oldest first.
async fn outbox_kinds<S: LedgerOutboxRepo>(
    s: &S,
    case: &'static str,
) -> Result<Vec<String>, Failure> {
    let rows = s.pending(100).await.ctx(case)?;
    Ok(rows
        .iter()
        .map(|r| r.draft.kind().as_str().to_owned())
        .collect())
}

/// A new project is `pending` and `present`, resolvable by name and id, with one
/// `project_created` in the outbox; a taken name and a record for another project or kind are
/// refused and write nothing.
// contract: LED-017
async fn create_and_refusals<S>(s: &S) -> Outcome
where
    S: ProjectRepo + LedgerOutboxRepo,
{
    const CASE: &str = "project_create";
    let org = OrgId::default();
    let sre = new_project(1, "sre", CASE)?;
    let made = s
        .create(sre.clone(), created(&sre, CASE)?, None)
        .await
        .ctx(CASE)?;
    let got = (made.id, made.workspace.as_str(), made.desired, made.state);
    let want = (sre.id, "sre", Desired::Present, ProjectState::Pending);
    check_eq(CASE, "the new project", &got, &want)?;
    let by_name = s.resolve(&org, "sre").await.ctx(CASE)?;
    check_eq(CASE, "resolve by name", &by_name.as_ref(), &Some(&made))?;
    let by_id = s.resolve(&org, &sre.id.to_string()).await.ctx(CASE)?;
    check_eq(CASE, "resolve by id", &by_id.as_ref(), &Some(&made))?;
    check_eq(
        CASE,
        "outbox",
        &outbox_kinds(s, CASE).await?,
        &vec!["project_created".to_owned()],
    )?;

    // The name is taken; nothing is written.
    let again = new_project(2, "sre", CASE)?;
    let taken = s.create(again.clone(), created(&again, CASE)?, None).await;
    check_eq(
        CASE,
        "a taken name",
        &taken,
        &Err(StoreError::Constraint("projects")),
    )?;

    // A record that is not this project's `project_created` is refused.
    let other = new_project(3, "app", CASE)?;
    let foreign = new_project(4, "web", CASE)?;
    let ready = EntryBody::ProjectReady(ProjectEvent {
        project_id: other.id,
        name: other.name.clone(),
        workspace: "app".to_owned(),
    });
    let stream = StreamId::new("system").ctx(CASE)?;
    let wrong_kind =
        LedgerDraft::new(stream, other.now, Actor::System {}, None, ready).ctx(CASE)?;
    let refusal = Err(StoreError::Constraint("project_record"));
    for (what, rec) in [
        ("another project's record", created(&foreign, CASE)?),
        ("another kind", wrong_kind),
    ] {
        let got = s.create(other.clone(), rec, None).await;
        check_eq(CASE, what, &got, &refusal)?;
    }
    check_eq(
        CASE,
        "a refused name stays free",
        &s.resolve(&org, "app").await.ctx(CASE)?,
        &None,
    )?;
    check_eq(
        CASE,
        "outbox after refusals",
        &outbox_kinds(s, CASE).await?.len(),
        &1,
    )
}

/// With a request key the same transaction records the request: the record carries the
/// project's id; a second create under that id is refused and writes nothing.
// contract: API-007
async fn create_with_request<S>(s: &S) -> Outcome
where
    S: ProjectRepo + LedgerOutboxRepo + ApiRequestRepo,
{
    const CASE: &str = "project_create_request";
    let key = RequestKey {
        request_id: op(7, CASE)?,
        method: "fort.v1.ProjectService/CreateProject",
        fingerprint: [7; 32],
        key_id: String::new(),
    };
    let app = new_project(1, "app", CASE)?;
    let made = s
        .create(app.clone(), created(&app, CASE)?, Some(&key))
        .await
        .ctx(CASE)?;
    let since = at(T0);
    let record = s.get(&key.request_id, since).await.ctx(CASE)?.ctx(CASE)?;
    let want = format!("{{\"project_id\":\"{}\"}}", made.id);
    check_eq(CASE, "the record's result", &record.result_json, &want)?;

    let web = new_project(2, "web", CASE)?;
    let again = s
        .create(web.clone(), created(&web, CASE)?, Some(&key))
        .await;
    check_eq(
        CASE,
        "the id again",
        &again,
        &Err(StoreError::Constraint("api_requests")),
    )?;
    let org = OrgId::default();
    check_eq(
        CASE,
        "no second project",
        &s.resolve(&org, "web").await.ctx(CASE)?,
        &None,
    )?;
    check_eq(CASE, "outbox", &outbox_kinds(s, CASE).await?.len(), &1)
}

/// A name whose project is being removed stays taken (`Conflict`, S9/R55); once the removal
/// finished it is free and the new project has a new id.
async fn create_after_removal<S>(s: &S) -> Outcome
where
    S: ProjectRepo + BundleRepo + LedgerOutboxRepo,
{
    const CASE: &str = "project_create_after_removal";
    let org = OrgId::default();
    let old = new_project_via_apply(s, CASE).await?;
    remove_and_readd_early(s, CASE).await?;
    let again = new_project(5, KEY.0, CASE)?;
    let early = s.create(again.clone(), created(&again, CASE)?, None).await;
    check_eq(
        CASE,
        "create before the removal finished",
        &early,
        &Err(StoreError::Conflict),
    )?;
    s.set_state(old, ProjectState::Deleted, "", at(T0 + 2))
        .await
        .ctx(CASE)?;
    let made = s
        .create(again.clone(), created(&again, CASE)?, None)
        .await
        .ctx(CASE)?;
    check_eq(CASE, "a new id", &(made.id != old), &true)?;
    let live = s.resolve(&org, KEY.0).await.ctx(CASE)?.map(|p| p.id);
    check_eq(CASE, "resolve", &live, &Some(again.id))
}
