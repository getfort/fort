//! `IdentityRepo` tokens and principals: listing pages, revocation, the active count, and
//! disabling. Each ✉ write adds one outbox row; a refused one adds none.

use fort_core::identity::{PrincipalKind, TokenPrefix};
use fort_core::{OrgId, PrincipalId};

use super::fixtures::{T0, at, draft};
use super::identity::{account_and_token, rows, token};
use super::outbox::user;
use super::{Ctx, Failure, Outcome, check_eq};
use crate::error::StoreError;
use crate::repos::{IdentityRepo, LedgerOutboxRepo};
use crate::types::{NewToken, Page, PrincipalFilter, TokenInfo};

/// Runs every token and principal case, each on a fresh store.
pub async fn run<S: IdentityRepo + LedgerOutboxRepo>(fresh: impl AsyncFn() -> S) -> Outcome {
    token_pages(&fresh().await).await?;
    revoke_once(&fresh().await).await?;
    disable_round_trip(&fresh().await).await?;
    principal_pages(&fresh().await).await
}

/// Token `n` of `owner`, with its own prefix (`tokenaa` + three letters from `n`).
fn nth(n: u128, owner: PrincipalId, case: &'static str) -> Result<NewToken, Failure> {
    let letters = b"abcdefghijklmnopqrstuvwxyz";
    let pick = |k: u128| {
        let i = usize::try_from(k % 26).unwrap_or(0);
        letters.get(i).copied().map_or('a', char::from)
    };
    let prefix = format!("tokenaa{}{}{}", pick(n / 676), pick(n / 26), pick(n));
    Ok(NewToken {
        prefix: TokenPrefix::new(prefix).ctx(case)?,
        expires_at: at(T0 + 1_000 + i64::try_from(n).unwrap_or(0)),
        ..token(n, owner, case)?
    })
}

/// Every page of `principal`'s tokens (or the org's), two at a time.
async fn all_tokens(
    s: &impl IdentityRepo,
    principal: Option<&PrincipalId>,
    case: &'static str,
) -> Result<Vec<TokenInfo>, Failure> {
    let (mut out, mut page) = (Vec::new(), Page::first(2));
    for _ in 0..10 {
        let got = s
            .list_tokens(&OrgId::default(), principal, page.clone())
            .await
            .ctx(case)?;
        out.extend(got.items);
        match got.next {
            Some(next) => page.after = Some(next),
            None => return Ok(out),
        }
    }
    Err(Failure {
        case,
        detail: "token listing did not end".to_owned(),
    })
}

/// Three tokens list in id order over two pages; a principal filter keeps only its own, and
/// an expired token is not active.
async fn token_pages<S: IdentityRepo + LedgerOutboxRepo>(s: &S) -> Outcome {
    const CASE: &str = "token_pages";
    let (sa, first) = account_and_token(s, CASE).await?;
    let alice = user(5, "alice", CASE)?;
    s.create_user(&alice, draft(CASE)?).await.ctx(CASE)?;
    for n in [12, 13] {
        s.insert_token(&nth(n, sa, CASE)?, draft(CASE)?)
            .await
            .ctx(CASE)?;
    }
    let ids: Vec<_> = all_tokens(s, None, CASE)
        .await?
        .iter()
        .map(|t| t.id)
        .collect();
    let want = vec![first.id, nth(12, sa, CASE)?.id, nth(13, sa, CASE)?.id];
    check_eq(CASE, "all tokens", &ids, &want)?;
    let own = all_tokens(s, Some(&sa), CASE).await?.len();
    check_eq(CASE, "own tokens", &own, &3)?;
    let none = all_tokens(s, Some(&alice.id), CASE).await?.len();
    check_eq(CASE, "another principal's", &none, &0)?;
    let later = s.count_active_tokens(&sa, at(T0 + 1_012)).await.ctx(CASE)?;
    check_eq(CASE, "active after two expired", &later, &1)?;
    let bad = Page {
        limit: 2,
        after: Some(crate::types::PageToken::from_wire("not-a-token")),
    };
    let refused = s.list_tokens(&OrgId::default(), None, bad).await.err();
    check_eq(
        CASE,
        "foreign page token",
        &refused,
        &Some(StoreError::Constraint("page_token")),
    )
}

/// A revoke writes one row and is visible on the verify path; a second revoke is `Conflict`
/// and writes nothing; an unknown token is `NotFound`; `touch_token` sets `last_used_at`.
async fn revoke_once<S: IdentityRepo + LedgerOutboxRepo>(s: &S) -> Outcome {
    const CASE: &str = "token_revoke_once";
    let (sa, info) = account_and_token(s, CASE).await?;
    let before = rows(s, CASE).await?;
    let revoked = s
        .revoke_token(&info.id, at(T0 + 5), draft(CASE)?)
        .await
        .ctx(CASE)?;
    check_eq(CASE, "revoked at", &revoked.revoked_at, &Some(at(T0 + 5)))?;
    check_eq(
        CASE,
        "rows after revoke",
        &rows(s, CASE).await?,
        &(before + 1),
    )?;
    let again = s.revoke_token(&info.id, at(T0 + 6), draft(CASE)?).await;
    check_eq(
        CASE,
        "revoke twice",
        &again.err(),
        &Some(StoreError::Conflict),
    )?;
    check_eq(
        CASE,
        "rows after twice",
        &rows(s, CASE).await?,
        &(before + 1),
    )?;
    let stranger = nth(40, sa, CASE)?.id;
    let missing = s.revoke_token(&stranger, at(T0 + 6), draft(CASE)?).await;
    check_eq(
        CASE,
        "unknown token",
        &missing.err(),
        &Some(StoreError::NotFound),
    )?;
    let active = s.count_active_tokens(&sa, at(T0)).await.ctx(CASE)?;
    check_eq(CASE, "active after revoke", &active, &0)?;
    s.touch_token(&info.id, at(T0 + 7)).await.ctx(CASE)?;
    let stored = s
        .find_token_by_prefix(&info.prefix)
        .await
        .ctx(CASE)?
        .ctx(CASE)?;
    let got = (
        stored.info.revoked_at,
        stored.info.last_used_at,
        stored.pepper_id,
    );
    check_eq(
        CASE,
        "stored token",
        &got,
        &(Some(at(T0 + 5)), Some(at(T0 + 7)), "p1".to_owned()),
    )
}

/// Disable and re-enable a user, one row each; an unknown principal is `NotFound` and writes
/// nothing.
async fn disable_round_trip<S: IdentityRepo + LedgerOutboxRepo>(s: &S) -> Outcome {
    const CASE: &str = "identity_disable_round_trip";
    let alice = user(1, "alice", CASE)?;
    s.create_user(&alice, draft(CASE)?).await.ctx(CASE)?;
    let before = rows(s, CASE).await?;
    s.set_disabled(&alice.id, true, at(T0 + 9), draft(CASE)?)
        .await
        .ctx(CASE)?;
    let p = s.get_principal(&alice.id).await.ctx(CASE)?.ctx(CASE)?;
    check_eq(CASE, "disabled at", &p.disabled_at, &Some(at(T0 + 9)))?;
    s.set_disabled(&alice.id, false, at(T0 + 10), draft(CASE)?)
        .await
        .ctx(CASE)?;
    let p = s.get_principal(&alice.id).await.ctx(CASE)?.ctx(CASE)?;
    check_eq(
        CASE,
        "enabled",
        &(p.disabled_at, p.disabled_by),
        &(None, None),
    )?;
    check_eq(CASE, "rows", &rows(s, CASE).await?, &(before + 2))?;
    let ghost = user(9, "ghost", CASE)?.id;
    let missing = s.set_disabled(&ghost, true, at(T0), draft(CASE)?).await;
    check_eq(CASE, "unknown", &missing.err(), &Some(StoreError::NotFound))?;
    check_eq(
        CASE,
        "rows after unknown",
        &rows(s, CASE).await?,
        &(before + 2),
    )
}

/// Principals list by id, one per page; a disabled one only with `include_disabled`, and a
/// kind filter keeps that kind.
async fn principal_pages<S: IdentityRepo + LedgerOutboxRepo>(s: &S) -> Outcome {
    const CASE: &str = "identity_principal_pages";
    let (sa, _) = account_and_token(s, CASE).await?;
    let (alice, bob) = (user(2, "alice", CASE)?, user(3, "bob", CASE)?);
    for u in [&alice, &bob] {
        s.create_user(u, draft(CASE)?).await.ctx(CASE)?;
    }
    s.set_disabled(&bob.id, true, at(T0 + 1), draft(CASE)?)
        .await
        .ctx(CASE)?;
    let list = async |kind: Option<PrincipalKind>,
                      include_disabled: bool|
           -> Result<Vec<PrincipalId>, Failure> {
        let f = PrincipalFilter {
            org: OrgId::default(),
            kind,
            include_disabled,
        };
        let (mut out, mut page) = (Vec::new(), Page::first(1));
        for _ in 0..10 {
            let got = s.list_principals(&f, page.clone()).await.ctx(CASE)?;
            out.extend(got.items.into_iter().map(|p| p.id));
            match got.next {
                Some(next) => page.after = Some(next),
                None => return Ok(out),
            }
        }
        Err(Failure {
            case: CASE,
            detail: "principal listing did not end".to_owned(),
        })
    };
    let mut every = vec![sa, alice.id, bob.id];
    every.sort();
    check_eq(CASE, "all", &list(None, true).await?, &every)?;
    let enabled: Vec<_> = every.iter().copied().filter(|p| *p != bob.id).collect();
    check_eq(CASE, "enabled only", &list(None, false).await?, &enabled)?;
    let users = list(Some(PrincipalKind::User), true).await?;
    let mut want = vec![alice.id, bob.id];
    want.sort();
    check_eq(CASE, "users", &users, &want)
}
