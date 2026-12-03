//! `IdentityRepo::claim_placeholder` (design/05 §3.1 step 7, SPA-288): a placeholder's first
//! sign-in sets its display and clears the flag, once, with no outbox row, even when two
//! sign-ins race.

use fort_core::PrincipalId;

use super::fixtures::{draft, ulid};
use super::identity::rows;
use super::outbox::user;
use super::{Ctx, Outcome, check_eq};
use crate::error::StoreError;
use crate::repos::{IdentityRepo, LedgerOutboxRepo};

/// A placeholder user `n` named "Pending".
async fn placeholder<S: IdentityRepo + LedgerOutboxRepo>(
    s: &S,
    n: u128,
    case: &'static str,
) -> Result<PrincipalId, super::Failure> {
    let mut u = user(n, &format!("sub-{n}"), case)?;
    u.placeholder = true;
    "Pending".clone_into(&mut u.display);
    s.create_user(&u, draft(case)?).await.ctx(case)?;
    Ok(u.id)
}

/// Every case, each on a fresh store.
pub async fn run<S: IdentityRepo + LedgerOutboxRepo>(fresh: impl AsyncFn() -> S) -> Outcome {
    claim_placeholder_once(&fresh().await).await?;
    claim_placeholder_concurrent_single_winner(&fresh().await).await
}

async fn claim_placeholder_once<S: IdentityRepo + LedgerOutboxRepo>(s: &S) -> Outcome {
    const CASE: &str = "claim_placeholder_once";
    let id = placeholder(s, 700, CASE).await?;
    let before = rows(s, CASE).await?;
    let first = s.claim_placeholder(&id, "Carol Smith").await.ctx(CASE)?;
    check_eq(CASE, "first claim", &first, &true)?;
    let p = s.get_principal(&id).await.ctx(CASE)?.ctx(CASE)?;
    check_eq(
        CASE,
        "claimed",
        &(p.display.as_str(), p.placeholder),
        &("Carol Smith", false),
    )?;
    let second = s.claim_placeholder(&id, "Mallory").await.ctx(CASE)?;
    check_eq(CASE, "second claim", &second, &false)?;
    let p = s.get_principal(&id).await.ctx(CASE)?.ctx(CASE)?;
    check_eq(CASE, "display kept", &p.display.as_str(), &"Carol Smith")?;
    let jit = user(701, "jit", CASE)?;
    s.create_user(&jit, draft(CASE)?).await.ctx(CASE)?;
    let after_jit = rows(s, CASE).await?;
    check_eq(
        CASE,
        "just-in-time user",
        &s.claim_placeholder(&jit.id, "X").await.ctx(CASE)?,
        &false,
    )?;
    let unknown = PrincipalId::from_ulid(ulid(799));
    let missing = s.claim_placeholder(&unknown, "X").await.err();
    check_eq(CASE, "unknown id", &missing, &Some(StoreError::NotFound))?;
    // Only `create_user` wrote outbox rows; no claim did.
    check_eq(CASE, "outbox before jit", &after_jit, &(before + 1))?;
    check_eq(CASE, "outbox after", &rows(s, CASE).await?, &after_jit)
}

async fn claim_placeholder_concurrent_single_winner<S: IdentityRepo + LedgerOutboxRepo>(
    s: &S,
) -> Outcome {
    const CASE: &str = "claim_placeholder_concurrent_single_winner";
    for n in 0..20u128 {
        let id = placeholder(s, 710 + n, CASE).await?;
        let (a, b) = tokio::join!(s.claim_placeholder(&id, "A"), s.claim_placeholder(&id, "B"));
        let (a, b) = (a.ctx(CASE)?, b.ctx(CASE)?);
        check_eq(CASE, "exactly one winner", &(a ^ b), &true)?;
        let winner = if a { "A" } else { "B" };
        let p = s.get_principal(&id).await.ctx(CASE)?.ctx(CASE)?;
        check_eq(
            CASE,
            "winner's display",
            &(p.display.as_str(), p.placeholder),
            &(winner, false),
        )?;
    }
    Ok(())
}
