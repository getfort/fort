//! `LedgerOutboxRepo`: a unit of work's facts reach the outbox with it and leave it exactly once
//! (LED-017). Rows are written here by `IdentityRepo::create_user`, the simplest ✉ unit.

use fort_core::ledger::LedgerDraft;
use fort_core::{ActorRef, OrgId, PrincipalId};

use super::fixtures::{T0, at, draft, ulid};
use super::{Ctx, Failure, Outcome, check_eq};
use crate::error::StoreError;
use crate::repos::{IdentityRepo, LedgerOutboxRepo};
use crate::types::{NewUser, OutboxBacklog};

/// Runs every `LedgerOutboxRepo` case, each on a fresh store.
pub async fn run<S: LedgerOutboxRepo + IdentityRepo>(fresh: impl AsyncFn() -> S) -> Outcome {
    rows_commit_with_their_unit(&fresh().await).await?;
    enqueued_row_drains_exactly_once(&fresh().await).await?;
    drain_is_exactly_once(&fresh().await).await
}

/// A fact enqueued alone is one row, read back verbatim, gone once drained (LED-017).
async fn enqueued_row_drains_exactly_once(s: &impl LedgerOutboxRepo) -> Outcome {
    // contract: LED-017
    const CASE: &str = "outbox_enqueued_row_drains_exactly_once";
    let rec = draft(CASE)?;
    s.enqueue(rec.clone()).await.ctx(CASE)?;
    check_eq(CASE, "enqueued", &drafts(s, CASE).await?, &vec![rec])?;
    let ids: Vec<_> = s
        .pending(500)
        .await
        .ctx(CASE)?
        .iter()
        .map(|i| i.id)
        .collect();
    s.delete(&ids).await.ctx(CASE)?;
    check_eq(CASE, "drained", &drafts(s, CASE).await?, &vec![])
}

pub(super) fn user(n: u128, sub: &str, case: &'static str) -> Result<NewUser, Failure> {
    Ok(NewUser {
        id: PrincipalId::from_ulid(ulid(n)),
        org_id: OrgId::default(),
        iss: fort_core::identity::IssuerUrl::new("https://idp.example.com").ctx(case)?,
        sub: sub.to_owned(),
        display: String::new(),
        placeholder: false,
        created_by: ActorRef::system(),
        now: at(T0 + i64::try_from(n).unwrap_or(0)),
    })
}

async fn drafts(
    s: &impl LedgerOutboxRepo,
    case: &'static str,
) -> Result<Vec<LedgerDraft>, Failure> {
    Ok(s.pending(500)
        .await
        .ctx(case)?
        .into_iter()
        .map(|i| i.draft)
        .collect())
}

async fn rows_commit_with_their_unit<S: LedgerOutboxRepo + IdentityRepo>(s: &S) -> Outcome {
    const CASE: &str = "outbox_rows_commit_with_their_unit";
    let rec = draft(CASE)?;
    s.create_user(&user(1, "alice", CASE)?, rec.clone())
        .await
        .ctx(CASE)?;
    check_eq(
        CASE,
        "after a committed unit",
        &drafts(s, CASE).await?,
        &vec![rec.clone()],
    )?;
    // The same (iss, sub) again: the unit fails, so its outbox row is not written.
    let failed = s.create_user(&user(2, "alice", CASE)?, rec.clone()).await;
    check_eq(
        CASE,
        "duplicate user",
        &failed.map(|p| p.id),
        &Err(StoreError::Constraint("principals_oidc")),
    )?;
    check_eq(
        CASE,
        "after a failed unit",
        &drafts(s, CASE).await?,
        &vec![rec],
    )
}

async fn drain_is_exactly_once<S: LedgerOutboxRepo + IdentityRepo>(s: &S) -> Outcome {
    const CASE: &str = "outbox_drain_is_exactly_once";
    for (n, sub) in [(1, "alice"), (2, "bob"), (3, "carol")] {
        s.create_user(&user(n, sub, CASE)?, draft(CASE)?)
            .await
            .ctx(CASE)?;
    }
    let items = s.pending(500).await.ctx(CASE)?;
    let ids: Vec<_> = items.iter().map(|i| i.id).collect();
    if ids.len() != 3 || !ids.windows(2).all(|w| w.first() < w.last()) {
        return Err(Failure {
            case: CASE,
            detail: format!("want 3 rows in increasing id order, got {ids:?}"),
        });
    }
    let backlog = OutboxBacklog {
        count: 3,
        oldest_at: items.first().map(|i| i.created_at),
    };
    check_eq(CASE, "backlog", &s.backlog().await.ctx(CASE)?, &backlog)?;
    let limited: Vec<_> = s.pending(2).await.ctx(CASE)?.iter().map(|i| i.id).collect();
    check_eq(
        CASE,
        "pending(2)",
        &limited,
        &ids.iter().copied().take(2).collect(),
    )?;
    let first: Vec<_> = ids.iter().copied().take(1).collect();
    let two: Vec<_> = ids.iter().copied().take(2).collect();
    s.delete(&first).await.ctx(CASE)?;
    // Deleting a drained row again (a re-drain after a crash) is harmless.
    s.delete(&two).await.ctx(CASE)?;
    let left: Vec<_> = s
        .pending(500)
        .await
        .ctx(CASE)?
        .iter()
        .map(|i| i.id)
        .collect();
    check_eq(
        CASE,
        "after delete",
        &left,
        &ids.iter().copied().skip(2).collect(),
    )?;
    s.delete(&ids).await.ctx(CASE)?;
    check_eq(
        CASE,
        "drained backlog",
        &s.backlog().await.ctx(CASE)?,
        &OutboxBacklog::default(),
    )
}
