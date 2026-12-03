//! `GrantRepo::consume_many`: all or none, conditional on state, uses left and expiry (the
//! backstop that turns a stale in-memory grant into a lost race, design/02); and the retention
//! purges, which never remove an approval whose grant is live (design/15 §3.2).

use fort_core::approval::{Approval, ApprovalState, StepUpFailure};
use fort_core::{ChallengeId, DecisionId, GrantId};

use super::approvals::{ApprovalStore, committed};
use super::fixtures::{EXPIRY, T0, approval, at, challenge, human_unit, ulid, world};
use super::{Ctx, Failure, Outcome, check_eq};
use crate::repos::{ApprovalRepo, GrantRepo, StepUpRepo};
use crate::types::{ConsumeRow, DecideRow};

/// The grant and purge cases, each on a fresh store.
pub(super) async fn run<S: ApprovalStore>(fresh: &impl AsyncFn() -> S) -> Outcome {
    consume_is_conditional(&fresh().await).await?;
    purge_keeps_live_grants(&fresh().await).await?;
    purge_finished_challenges(&fresh().await).await
}

async fn consume_is_conditional<S: ApprovalStore>(s: &S) -> Outcome {
    const CASE: &str = "grant_consume_is_conditional";
    let w = world(s, false, CASE).await?;
    let a = approval(&w, 1, 4, CASE)?;
    let _ = s.open(&a, &[]).await.ctx(CASE)?;
    let u = human_unit(&a, &w, w.principal, None, 10, CASE)?;
    let grant = u.grant.as_ref().map(|g| g.id).ctx(CASE)?;
    committed(
        s,
        &u,
        DecideRow::Approved { grant },
        ApprovalState::Approved,
        CASE,
    )
    .await?;
    let by = DecisionId::from_ulid(ulid(50));
    let now = at(T0 + 20);
    let active = async || GrantRepo::load_active(s, now).await.ctx(CASE);
    let before = active().await?;
    for (what, items, when) in [
        ("wrong expected uses", vec![(grant, 2)], now),
        ("at expiry", vec![(grant, 1)], at(EXPIRY)),
        (
            "with an unknown grant",
            vec![(grant, 1), (fort_core::GrantId::from_ulid(ulid(77)), 1)],
            now,
        ),
    ] {
        check_eq(
            CASE,
            what,
            &s.consume_many(&items, by, when).await.ctx(CASE)?,
            &ConsumeRow::Conflict,
        )?;
        check_eq(
            CASE,
            &format!("{what}: grants after"),
            &active().await?,
            &before,
        )?;
    }
    check_eq(
        CASE,
        "consume",
        &s.consume_many(&[(grant, 1)], by, now).await.ctx(CASE)?,
        &ConsumeRow::Ok,
    )?;
    check_eq(CASE, "active after the last use", &active().await?, &vec![])?;
    let again = s.consume_many(&[(grant, 0)], by, now).await.ctx(CASE)?;
    check_eq(CASE, "exhausted grant", &again, &ConsumeRow::Conflict)
}

/// Approvals `live` (its grant active), `used` (its grant used up), `expired` (with a waiting
/// challenge) and `pending`; with the challenge and the live grant.
async fn purge_world<S: ApprovalStore>(
    s: &S,
    case: &'static str,
) -> Result<([Approval; 4], ChallengeId, GrantId), Failure> {
    let w = world(s, false, case).await?;
    let [live, used, expired, pending] = [1u8, 2, 3, 4].map(|n| approval(&w, n.into(), n, case));
    let (live, used, expired, pending) = (live?, used?, expired?, pending?);
    for a in [&live, &used, &expired] {
        let _ = s.open(a, &[]).await.ctx(case)?;
    }
    let c = challenge(&expired, w.principal, 20, 1, EXPIRY, case)?;
    s.create(&c, 10).await.ctx(case)?;
    let mut grants = vec![];
    for (a, n) in [(&live, 10), (&used, 11)] {
        let u = human_unit(a, &w, w.principal, None, n, case)?;
        let _ = s.decide_and_grant(&u).await.ctx(case)?;
        grants.push(u.grant.map(|g| g.id).ctx(case)?);
    }
    let [live_grant, used_grant] = <[GrantId; 2]>::try_from(grants).ctx(case)?;
    let by = DecisionId::from_ulid(ulid(50));
    let spent = s.consume_many(&[(used_grant, 1)], by, at(T0 + 20)).await;
    check_eq(case, "consume", &spent.ctx(case)?, &ConsumeRow::Ok)?;
    let gone = ApprovalRepo::expire_due(s, at(EXPIRY + 1), 10).await;
    check_eq(case, "expired", &gone.ctx(case)?, &vec![expired.id])?;
    let _ = s.open(&pending, &[]).await.ctx(case)?;
    Ok(([live, used, expired, pending], c.id, live_grant))
}

async fn purge_keeps_live_grants<S: ApprovalStore>(s: &S) -> Outcome {
    const CASE: &str = "approvals_purge_keeps_live_grants";
    let (approvals, c, live_grant) = purge_world(s, CASE).await?;
    // decided_at T0 + 10 is not before T0 + 10; then the limit holds; then nothing is left.
    let runs = [
        (T0 + 10, 10, 0),
        (EXPIRY + 1, 1, 1),
        (EXPIRY + 1, 10, 1),
        (EXPIRY + 1, 10, 0),
    ];
    for (before, limit, want) in runs {
        let n = s.purge_terminal_before(at(before), limit).await.ctx(CASE)?;
        check_eq(CASE, &format!("purged before {before}"), &n, &want)?;
    }
    let mut kept = vec![];
    for a in &approvals {
        kept.push(ApprovalRepo::get(s, a.id).await.ctx(CASE)?.is_some());
    }
    let used = approvals.get(1).map(|a| a.id).ctx(CASE)?;
    let spent = s.for_approval(used).await.ctx(CASE)?.is_none();
    let child = StepUpRepo::get(s, c).await.ctx(CASE)?.is_none();
    let active = GrantRepo::load_active(s, at(T0 + 20)).await.ctx(CASE)?;
    let active: Vec<_> = active.iter().map(|g| g.id).collect();
    let want = (vec![true, false, false, true], true, true, vec![live_grant]);
    let what = "approvals kept, children gone, live grant";
    check_eq(CASE, what, &(kept, spent, child, active), &want)
}

async fn purge_finished_challenges<S: ApprovalStore>(s: &S) -> Outcome {
    const CASE: &str = "stepup_purge_finished";
    let w = world(s, false, CASE).await?;
    let a = approval(&w, 1, 4, CASE)?;
    let _ = s.open(&a, &[]).await.ctx(CASE)?;
    let waiting = challenge(&a, w.principal, 20, 1, EXPIRY, CASE)?;
    let failed = challenge(&a, w.principal, 21, 1, EXPIRY, CASE)?;
    for c in [&waiting, &failed] {
        s.create(c, 10).await.ctx(CASE)?;
    }
    s.fail(failed.id, StepUpFailure::Expired, at(T0 + 1))
        .await
        .ctx(CASE)?;
    // Both were created at T0: nothing is before T0, and a waiting one is never purged.
    for (before, want) in [(T0, 0), (T0 + 1, 1), (T0 + 1, 0)] {
        let n = s.purge_finished_before(at(before), 10).await.ctx(CASE)?;
        check_eq(CASE, &format!("purged before {before}"), &n, &want)?;
    }
    let left = (
        StepUpRepo::get(s, waiting.id).await.ctx(CASE)?.is_some(),
        StepUpRepo::get(s, failed.id).await.ctx(CASE)?.is_some(),
    );
    check_eq(CASE, "waiting kept, failed purged", &left, &(true, false))
}
