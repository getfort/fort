//! `IdentityRepo` roles: the seeded built-ins, custom roles, and `sync_builtin_roles`
//! (RBAC-001, RBAC-011). Each ✉ write adds one outbox row; a refused one adds none.

use fort_core::OrgId;
use fort_core::identity::{Permission, RoleName};

use super::fixtures::draft;
use super::identity::{constraint, rows};
use super::{Ctx, Failure, Outcome, check_eq};
use crate::error::StoreError;
use crate::repos::{IdentityRepo, LedgerOutboxRepo};
use crate::types::Role;

/// Runs every role case, each on a fresh store.
pub async fn run<S: IdentityRepo + LedgerOutboxRepo>(fresh: impl AsyncFn() -> S) -> Outcome {
    builtins_seeded(&fresh().await).await?;
    custom_roles(&fresh().await).await?;
    builtin_sync(&fresh().await).await
}

fn name(s: &str, case: &'static str) -> Result<RoleName, Failure> {
    RoleName::new(s).ctx(case)
}

/// The four built-ins exist from the start, by name, each marked built-in; one cannot be put.
async fn builtins_seeded<S: IdentityRepo + LedgerOutboxRepo>(s: &S) -> Outcome {
    const CASE: &str = "role_builtins_seeded";
    let org = OrgId::default();
    let roles = s.list_roles(&org).await.ctx(CASE)?;
    let names: Vec<_> = roles.iter().map(|r| (r.name.as_str(), r.builtin)).collect();
    let want = [
        ("admin", true),
        ("approver", true),
        ("operator", true),
        ("viewer", true),
    ];
    check_eq(CASE, "roles", &names, &want.to_vec())?;
    let before = rows(s, CASE).await?;
    let viewer = Role {
        builtin: false,
        permissions: vec![Permission::SystemAdmin],
        ..roles.last().ctx(CASE)?.clone()
    };
    let refused = s.put_role(&org, &viewer, draft(CASE)?).await;
    constraint(s, before, refused, "roles_builtin", CASE).await?;
    let refused = s.delete_role(&org, &viewer.name, draft(CASE)?).await;
    constraint(s, before, refused, "roles_builtin", CASE).await
}

/// A custom role is put, replaced and deleted, one row each; an unknown one is `NotFound`.
async fn custom_roles<S: IdentityRepo + LedgerOutboxRepo>(s: &S) -> Outcome {
    const CASE: &str = "role_custom";
    let org = OrgId::default();
    let before = rows(s, CASE).await?;
    let mut ops = Role {
        name: name("ops", CASE)?,
        description: "ops".to_owned(),
        permissions: vec![Permission::AgentsRead],
        builtin: false,
    };
    s.put_role(&org, &ops, draft(CASE)?).await.ctx(CASE)?;
    ops.permissions = vec![Permission::AgentsRead, Permission::AgentsRestart];
    "ops, restarts".clone_into(&mut ops.description);
    s.put_role(&org, &ops, draft(CASE)?).await.ctx(CASE)?;
    let stored = s.list_roles(&org).await.ctx(CASE)?;
    let got = stored.iter().find(|r| r.name == ops.name);
    check_eq(CASE, "replaced", &got, &Some(&ops))?;
    check_eq(CASE, "five roles", &stored.len(), &5)?;
    let missing = s
        .delete_role(&org, &name("nope", CASE)?, draft(CASE)?)
        .await;
    check_eq(CASE, "unknown", &missing.err(), &Some(StoreError::NotFound))?;
    s.delete_role(&org, &ops.name, draft(CASE)?)
        .await
        .ctx(CASE)?;
    check_eq(CASE, "rows", &rows(s, CASE).await?, &(before + 3))?;
    let left = s.list_roles(&org).await.ctx(CASE)?.len();
    check_eq(CASE, "after delete", &left, &4)
}

/// Syncing the stored catalogue changes nothing; a changed catalogue role is rewritten with
/// one row, and the original catalogue restores it with one more (RBAC-001).
async fn builtin_sync<S: IdentityRepo + LedgerOutboxRepo>(s: &S) -> Outcome {
    const CASE: &str = "role_builtin_sync";
    let org = OrgId::default();
    let cat = s.list_roles(&org).await.ctx(CASE)?;
    let d = draft(CASE)?;
    let rec = move |_: &Role| d.clone();
    let before = rows(s, CASE).await?;
    check_eq(
        CASE,
        "in sync",
        &s.sync_builtin_roles(&org, &cat, &rec).await.ctx(CASE)?,
        &0,
    )?;
    let mut changed = cat.clone();
    let viewer = changed.last_mut().ctx(CASE)?;
    viewer.permissions.retain(|p| *p != Permission::LedgerRead);
    let want = viewer.clone();
    check_eq(
        CASE,
        "tampered",
        &s.sync_builtin_roles(&org, &changed, &rec).await.ctx(CASE)?,
        &1,
    )?;
    let stored = s.list_roles(&org).await.ctx(CASE)?;
    check_eq(CASE, "rewritten", &stored.last(), &Some(&want))?;
    check_eq(
        CASE,
        "restored",
        &s.sync_builtin_roles(&org, &cat, &rec).await.ctx(CASE)?,
        &1,
    )?;
    check_eq(
        CASE,
        "again",
        &s.sync_builtin_roles(&org, &cat, &rec).await.ctx(CASE)?,
        &0,
    )?;
    check_eq(CASE, "rows", &rows(s, CASE).await?, &(before + 2))?;
    check_eq(CASE, "final", &s.list_roles(&org).await.ctx(CASE)?, &cat)
}
