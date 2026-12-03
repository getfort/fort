//! `IdentityRepo` bindings: group subjects keyed by issuer (RBAC-010), project scopes, the
//! authorisation snapshot, and the global-admin holders (RBAC-007).

use fort_core::identity::{BindingId, GroupKey, IssuerUrl, PrincipalKind, RoleName, Scope};
use fort_core::{ActorRef, OrgId, PrincipalId, ProjectId};

use super::fixtures::{T0, added, apply, at, bundle, draft, hashes, ulid};
use super::identity::{constraint, rows};
use super::outbox::user;
use super::{Ctx, Failure, Outcome, check_eq};
use crate::error::StoreError;
use crate::repos::{BundleRepo, IdentityRepo, LedgerOutboxRepo};
use crate::types::{BindOutcome, Binding, BindingFilter, BindingSubject, NewBinding, UserSeen};

/// Runs every binding case, each on a fresh store.
pub async fn run<S: IdentityRepo + LedgerOutboxRepo + BundleRepo>(
    fresh: impl AsyncFn() -> S,
) -> Outcome {
    group_subjects(&fresh().await).await?;
    project_scope_and_snapshot(&fresh().await).await?;
    admin_holders(&fresh().await).await
}

fn group(issuer: &str, name: &str, case: &'static str) -> Result<GroupKey, Failure> {
    GroupKey::new(IssuerUrl::new(issuer).ctx(case)?, name).ctx(case)
}

fn bind(
    n: u128,
    role: &str,
    scope: Scope,
    subject: BindingSubject,
    case: &'static str,
) -> Result<NewBinding, Failure> {
    Ok(NewBinding {
        id: BindingId::from_ulid(ulid(n)),
        org_id: OrgId::default(),
        role: RoleName::new(role).ctx(case)?,
        scope,
        subject,
        created_by: ActorRef::system(),
        now: at(T0),
    })
}

async fn created(
    s: &impl IdentityRepo,
    b: &NewBinding,
    case: &'static str,
) -> Result<Binding, Failure> {
    match s.insert_binding(b, draft(case)?).await.ctx(case)? {
        BindOutcome::Created(binding) => Ok(binding),
        other @ BindOutcome::Existing(_) => Err(Failure {
            case,
            detail: format!("expected a new binding: {other:?}"),
        }),
    }
}

fn filter(subject: Option<BindingSubject>, scope: Option<Scope>) -> BindingFilter {
    BindingFilter {
        org: OrgId::default(),
        subject,
        role: None,
        scope,
    }
}

/// A group binding round-trips its issuer URL and name; the same name from another issuer is
/// another subject, and a subject filter keeps only its own (RBAC-010). An unknown role is
/// refused with no row.
async fn group_subjects<S: IdentityRepo + LedgerOutboxRepo + BundleRepo>(s: &S) -> Outcome {
    const CASE: &str = "binding_group_subjects";
    let a = group("https://idp-a.example.com", "ops", CASE)?;
    let b = group("https://idp-b.example.com", "ops", CASE)?;
    let first = created(
        s,
        &bind(
            20,
            "viewer",
            Scope::Global,
            BindingSubject::Group(a.clone()),
            CASE,
        )?,
        CASE,
    )
    .await?;
    created(
        s,
        &bind(21, "viewer", Scope::Global, BindingSubject::Group(b), CASE)?,
        CASE,
    )
    .await?;
    let only_a = s
        .list_bindings(&filter(Some(BindingSubject::Group(a.clone())), None))
        .await
        .ctx(CASE)?;
    check_eq(CASE, "issuer a only", &only_a, &vec![first.clone()])?;
    check_eq(
        CASE,
        "round trip",
        &first.subject,
        &BindingSubject::Group(a),
    )?;
    let before = rows(s, CASE).await?;
    let ghost = bind(
        22,
        "no-such-role",
        Scope::Global,
        first.subject.clone(),
        CASE,
    )?;
    let refused = s.insert_binding(&ghost, draft(CASE)?).await;
    constraint(s, before, refused, "role_bindings_role_fk", CASE).await?;
    let all = s.list_bindings(&filter(None, None)).await.ctx(CASE)?.len();
    check_eq(CASE, "two bindings", &all, &2)
}

/// A binding to a live project: filtered by scope, listed in the snapshot with the project,
/// deleted once with one row, then `NotFound`. An unknown project is refused.
async fn project_scope_and_snapshot<S: IdentityRepo + LedgerOutboxRepo + BundleRepo>(
    s: &S,
) -> Outcome {
    const CASE: &str = "binding_project_scope";
    let ids = apply(
        s,
        1,
        bundle(1, CASE)?,
        None,
        vec![added(("proj", "worker"), hashes(1), CASE)?],
        CASE,
    )
    .await?;
    let project = ids.values().next().map(|a| a.project_id).ctx(CASE)?;
    let alice = user(1, "alice", CASE)?;
    s.create_user(&alice, draft(CASE)?).await.ctx(CASE)?;
    let subject = BindingSubject::Principal {
        id: alice.id,
        kind: PrincipalKind::User,
    };
    let scope = Scope::Project(project);
    let b = created(
        s,
        &bind(30, "operator", scope, subject.clone(), CASE)?,
        CASE,
    )
    .await?;
    let scoped = s
        .list_bindings(&filter(None, Some(scope)))
        .await
        .ctx(CASE)?;
    check_eq(CASE, "by scope", &scoped, &vec![b.clone()])?;
    let snap = s.authz_snapshot(&OrgId::default()).await.ctx(CASE)?;
    check_eq(CASE, "snapshot projects", &snap.projects, &vec![project])?;
    check_eq(CASE, "snapshot bindings", &snap.bindings, &vec![b.clone()])?;
    check_eq(CASE, "snapshot roles", &snap.roles.len(), &4)?;
    let before = rows(s, CASE).await?;
    let stranger = Scope::Project(ProjectId::from_ulid(ulid(99)));
    let refused = s
        .insert_binding(
            &bind(31, "operator", stranger, subject, CASE)?,
            draft(CASE)?,
        )
        .await;
    constraint(s, before, refused, "role_bindings_project", CASE).await?;
    let removed = s.delete_binding(&b.id, draft(CASE)?).await.ctx(CASE)?;
    check_eq(CASE, "deleted", &removed, &b)?;
    check_eq(CASE, "rows", &rows(s, CASE).await?, &(before + 1))?;
    let again = s.delete_binding(&b.id, draft(CASE)?).await.err();
    check_eq(CASE, "delete twice", &again, &Some(StoreError::NotFound))
}

/// Holders of `admin @ global`: an enabled direct holder, not a disabled one, and each bound
/// group with its enabled members observed after the cut-off (RBAC-007).
async fn admin_holders<S: IdentityRepo + LedgerOutboxRepo + BundleRepo>(s: &S) -> Outcome {
    const CASE: &str = "binding_admin_holders";
    let (alice, bob, carol) = (
        user(1, "alice", CASE)?,
        user(2, "bob", CASE)?,
        user(3, "carol", CASE)?,
    );
    for u in [&alice, &bob, &carol] {
        s.create_user(u, draft(CASE)?).await.ctx(CASE)?;
    }
    let ops = group("https://idp.example.com", "ops", CASE)?;
    let seen = UserSeen {
        at: at(T0 + 5),
        groups: Some(vec![ops.clone()]),
    };
    s.touch_user(&carol.id, &seen).await.ctx(CASE)?;
    let direct = |id: PrincipalId| BindingSubject::Principal {
        id,
        kind: PrincipalKind::User,
    };
    for (n, subject) in [
        (40, direct(alice.id)),
        (41, direct(bob.id)),
        (42, BindingSubject::Group(ops.clone())),
    ] {
        created(s, &bind(n, "admin", Scope::Global, subject, CASE)?, CASE).await?;
    }
    s.set_disabled(&bob.id, true, at(T0 + 6), draft(CASE)?)
        .await
        .ctx(CASE)?;
    let org = OrgId::default();
    let recent = s.admin_holders(&org, at(T0)).await.ctx(CASE)?;
    let got = (recent.principals, recent.groups);
    check_eq(
        CASE,
        "recent",
        &got,
        &(vec![alice.id], vec![(ops.clone(), vec![carol.id])]),
    )?;
    let stale = s.admin_holders(&org, at(T0 + 5)).await.ctx(CASE)?;
    check_eq(
        CASE,
        "group seen too long ago",
        &stale.groups,
        &vec![(ops, vec![])],
    )
}
