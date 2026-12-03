//! `ApprovalRepo` and `GrantRepo`: one pending approval per call (ENF-008), the probe rules of
//! `decide_and_grant` (R71), its unit and row checks and challenge re-check (R98, R103), each
//! refusal writing nothing, and conditional grant consumption.

use fort_core::approval::{
    Approval, ApprovalDecisionRecord, ApprovalState, ChallengeState, Decision, Grant, GrantScope,
    StepUpChallenge,
};
use fort_core::identity::IssuerUrl;
use fort_core::ledger::payload::EntryKind;
use fort_core::runtime::ApplyId;
use fort_core::{ActorRef, ApprovalId, ChallengeId, OrgId, PrincipalId};

use super::fixtures::{T0, approval, challenge, human_unit, probe_unit, world};
use super::{Ctx, Outcome, check_eq};
use crate::error::StoreError;
use crate::repos::{
    AgentRepo, ApprovalRepo, BundleRepo, GrantRepo, IdentityRepo, LedgerOutboxRepo, ProbeRepo,
    SandboxMapRepo, StepUpRepo,
};
use crate::types::{DecideRow, DecisionUnit, NewUser, OpenRow, OutboxItem};

/// What the suite needs: approvals and the tables their rows refer to.
pub trait ApprovalStore:
    ApprovalRepo
    + GrantRepo
    + StepUpRepo
    + LedgerOutboxRepo
    + BundleRepo
    + ProbeRepo
    + AgentRepo
    + SandboxMapRepo
    + IdentityRepo
{
}

impl<T> ApprovalStore for T where
    T: ApprovalRepo
        + GrantRepo
        + StepUpRepo
        + LedgerOutboxRepo
        + BundleRepo
        + ProbeRepo
        + AgentRepo
        + SandboxMapRepo
        + IdentityRepo
{
}

/// Runs every `ApprovalRepo` case, each on a fresh store.
pub async fn run<S: ApprovalStore>(fresh: impl AsyncFn() -> S) -> Outcome {
    one_pending_per_call(&fresh().await).await?;
    opening_apply_and_challenge_cap(&fresh).await?;
    project_of_reads_the_project_alone(&fresh().await).await?;
    probe_decision_outside_fort_probe(&fresh().await).await?;
    human_decision_on_fort_probe(&fresh().await).await?;
    super::decisions::run(&fresh).await?;
    // Boxed: the quorum cases would make this suite's future too large to hold inline.
    Box::pin(super::quorum::run(&fresh)).await?;
    super::grants::run(&fresh).await?;
    super::stepup::run(fresh).await
}

/// The M05b cases: the opening apply is stored (APR-003 rule b), and expired challenges free
/// the open cap (APR-019).
async fn opening_apply_and_challenge_cap<S: ApprovalStore>(fresh: &impl AsyncFn() -> S) -> Outcome {
    open_records_the_opening_apply(&fresh().await).await?;
    expired_challenges_do_not_count_toward_the_cap(&fresh().await).await
}

/// Everything a refused decision must leave untouched.
#[derive(Debug, PartialEq, Eq)]
struct Snapshot {
    approval: Option<(Approval, Vec<ApprovalDecisionRecord>)>,
    /// The approval's grant in any state, so an inserted-then-revoked grant shows.
    grant: Option<Grant>,
    grants: Vec<Grant>,
    challenge: Option<StepUpChallenge>,
    outbox: Vec<OutboxItem>,
}

async fn snapshot<S: ApprovalStore>(
    s: &S,
    a: ApprovalId,
    c: Option<ChallengeId>,
    case: &'static str,
) -> Result<Snapshot, super::Failure> {
    let challenge = match c {
        Some(c) => StepUpRepo::get(s, c).await.ctx(case)?,
        None => None,
    };
    Ok(Snapshot {
        approval: ApprovalRepo::get(s, a).await.ctx(case)?,
        grant: s.for_approval(a).await.ctx(case)?,
        grants: GrantRepo::load_active(s, super::fixtures::at(T0))
            .await
            .ctx(case)?,
        challenge,
        outbox: s.pending(500).await.ctx(case)?,
    })
}

/// `decide_and_grant(u)` returns `want` and changes nothing.
pub(super) async fn refused<S: ApprovalStore>(
    s: &S,
    u: &DecisionUnit,
    want: &Result<DecideRow, StoreError>,
    what: &str,
    case: &'static str,
) -> Outcome {
    let before = snapshot(s, u.approval_id, u.challenge_id, case).await?;
    check_eq(case, what, &s.decide_and_grant(u).await, want)?;
    let after = snapshot(s, u.approval_id, u.challenge_id, case).await?;
    check_eq(case, &format!("{what}: rows after"), &after, &before)
}

async fn one_pending_per_call<S: ApprovalStore>(s: &S) -> Outcome {
    const CASE: &str = "enf_008_one_pending";
    let w = world(s, false, CASE).await?;
    let first = approval(&w, 1, 4, CASE)?;
    let draft = super::fixtures::draft(CASE)?;
    let opened = s
        .open(&first, std::slice::from_ref(&draft))
        .await
        .ctx(CASE)?;
    check_eq(CASE, "first open", &opened, &OpenRow::Created)?;
    let outbox = s.pending(500).await.ctx(CASE)?.len();
    let second = approval(&w, 2, 4, CASE)?;
    let again = s.open(&second, &[draft]).await.ctx(CASE)?;
    check_eq(CASE, "second open", &again, &OpenRow::Existing(first.id))?;
    let row = ApprovalRepo::get(s, second.id).await.ctx(CASE)?;
    check_eq(CASE, "second approval row", &row.map(|r| r.0.id), &None)?;
    let after = s.pending(500).await.ctx(CASE)?.len();
    check_eq(CASE, "outbox rows after the second open", &after, &outbox)
}

/// AUTH-017: `project_of` answers an approval's project, `None` for an unknown one, and writes
/// nothing (a metadata-only read for authority checks).
async fn project_of_reads_the_project_alone<S: ApprovalStore>(s: &S) -> Outcome {
    // contract: AUTH-017
    const CASE: &str = "auth_017_project_of";
    let w = world(s, false, CASE).await?;
    let a = approval(&w, 1, 4, CASE)?;
    let _ = s.open(&a, &[]).await.ctx(CASE)?;
    let before = snapshot(s, a.id, None, CASE).await?;
    check_eq(
        CASE,
        "the approval's project",
        &s.project_of(a.id).await.ctx(CASE)?,
        &Some(a.project_id),
    )?;
    let unknown = ApprovalId::from_ulid(super::fixtures::ulid(998));
    check_eq(
        CASE,
        "an unknown approval",
        &s.project_of(unknown).await.ctx(CASE)?,
        &None,
    )?;
    let after = snapshot(s, a.id, None, CASE).await?;
    check_eq(CASE, "nothing written", &after, &before)
}

/// APR-003 rule (b): the apply in force at opening is stored and read back; an apply the store
/// does not hold is refused and nothing is written.
async fn open_records_the_opening_apply<S: ApprovalStore>(s: &S) -> Outcome {
    const CASE: &str = "open_records_the_opening_apply";
    let w = world(s, false, CASE).await?;
    let a = approval(&w, 1, 4, CASE)?;
    check_eq(
        CASE,
        "fixture has an apply",
        &a.opening_apply.is_some(),
        &true,
    )?;
    let opened = s.open(&a, &[]).await.ctx(CASE)?;
    check_eq(CASE, "opened", &opened, &OpenRow::Created)?;
    let row = ApprovalRepo::get(s, a.id).await.ctx(CASE)?.map(|r| r.0);
    check_eq(CASE, "read back", &row, &Some(a.clone()))?;
    let mut unknown = approval(&w, 2, 5, CASE)?;
    unknown.opening_apply = Some(ApplyId::from_ulid(super::fixtures::ulid(999)));
    let refused = s.open(&unknown, &[]).await;
    let want: Result<OpenRow, StoreError> = Err(StoreError::Constraint("approvals_opening_apply"));
    check_eq(CASE, "unknown apply", &refused, &want)?;
    let row = ApprovalRepo::get(s, unknown.id).await.ctx(CASE)?;
    check_eq(CASE, "nothing written", &row.map(|r| r.0.id), &None)
}

/// APR-019: three waiting challenges block a fourth only while they are unexpired.
async fn expired_challenges_do_not_count_toward_the_cap<S: ApprovalStore>(s: &S) -> Outcome {
    const CASE: &str = "expired_challenges_do_not_count_toward_the_cap";
    const CAP: u32 = 3;
    let w = world(s, false, CASE).await?;
    let a = approval(&w, 1, 4, CASE)?;
    let opened = s.open(&a, &[]).await.ctx(CASE)?;
    check_eq(CASE, "opened", &opened, &OpenRow::Created)?;
    for n in 0..CAP {
        let c = challenge(&a, w.principal, 40 + u128::from(n), 9, T0 + 10_000, CASE)?;
        s.create(&c, CAP).await.ctx(CASE)?;
    }
    let mut fourth = challenge(&a, w.principal, 50, 9, T0 + 600_000, CASE)?;
    let full: Result<(), StoreError> = Err(StoreError::Constraint("step_up_open"));
    check_eq(
        CASE,
        "fourth while three are live",
        &s.create(&fourth, CAP).await,
        &full,
    )?;
    // 20 s later the three have expired, still `waiting` (nothing swept them).
    fourth.created_at = super::fixtures::at(T0 + 20_000);
    check_eq(
        CASE,
        "fourth after they expired",
        &s.create(&fourth, CAP).await,
        &Ok(()),
    )
}

async fn probe_decision_outside_fort_probe<S: ApprovalStore>(s: &S) -> Outcome {
    const CASE: &str = "decide_refuses_probe_outside_fort_probe";
    let w = world(s, false, CASE).await?;
    let a = approval(&w, 1, 4, CASE)?;
    let _ = s.open(&a, &[]).await.ctx(CASE)?;
    let u = probe_unit(&a, 10, CASE)?;
    refused(s, &u, &Ok(DecideRow::NotProbe), "probe decision", CASE).await
}

/// The unit's drafts a decision with outcome `want` writes (R112, LED-006): below the quorum only
/// `approval_decision_recorded`; otherwise every other draft, `grant_created` only with a grant,
/// and never an `approval_decision_voided` the unit supplies (only the store writes that kind).
pub(super) fn written(u: &DecisionUnit, want: DecideRow) -> usize {
    let granted = matches!(want, DecideRow::Approved { .. });
    let recorded = matches!(want, DecideRow::Recorded { .. });
    u.outbox
        .iter()
        .filter(|d| match d.kind() {
            EntryKind::ApprovalDecisionRecorded => recorded,
            EntryKind::GrantCreated => granted,
            EntryKind::ApprovalDecisionVoided => false,
            _ => !recorded,
        })
        .count()
}

fn count_void(decisions: &[ApprovalDecisionRecord]) -> usize {
    decisions.iter().filter(|d| d.voided.is_some()).count()
}

fn voided(s: &Snapshot) -> usize {
    s.approval.as_ref().map_or(0, |(_, d)| count_void(d))
}

/// `decide_and_grant(u)` returns `want` and writes all of it (APR-006): the decision row, the
/// approval's state, the grant, the challenge's consumption and the outbox rows.
pub(super) async fn committed<S: ApprovalStore>(
    s: &S,
    u: &DecisionUnit,
    want: DecideRow,
    state: ApprovalState,
    case: &'static str,
) -> Outcome {
    let before = snapshot(s, u.approval_id, u.challenge_id, case).await?;
    check_eq(
        case,
        "decision",
        &s.decide_and_grant(u).await.ctx(case)?,
        &want,
    )?;
    let after = snapshot(s, u.approval_id, u.challenge_id, case).await?;
    let voided_now = voided(&after) - voided(&before);
    let (a, decisions) = after.approval.ctx(case)?;
    let decided = a.decided_at.is_some();
    check_eq(
        case,
        "approval state",
        &(a.state, decided),
        &(state, state != ApprovalState::Pending),
    )?;
    let recorded = decisions.iter().any(|d| d.step_up_ref == u.step_up_ref);
    check_eq(case, "decision row", &recorded, &true)?;
    let grew = after.outbox.len() - before.outbox.len().min(after.outbox.len());
    check_eq(
        case,
        "outbox rows written",
        &grew,
        &(written(u, want) + voided_now),
    )?;
    let granted = matches!(want, DecideRow::Approved { .. });
    let grant_ids: Vec<_> = after.grants.iter().map(|g| g.id).collect();
    let active = u.grant.as_ref().is_some_and(|g| grant_ids.contains(&g.id));
    check_eq(case, "grant active", &active, &granted)?;
    if let Some(c) = after.challenge {
        let consumed = (c.state, c.consumed_at.is_some());
        check_eq(
            case,
            "challenge consumed",
            &consumed,
            &(ChallengeState::Completed, true),
        )?;
    }
    Ok(())
}

async fn human_decision_on_fort_probe<S: ApprovalStore>(s: &S) -> Outcome {
    const CASE: &str = "decide_refuses_human_on_fort_probe";
    let w = world(s, true, CASE).await?;
    let a = approval(&w, 1, 4, CASE)?;
    let _ = s.open(&a, &[]).await.ctx(CASE)?;
    let human = human_unit(&a, &w, w.principal, None, 10, CASE)?;
    refused(s, &human, &Ok(DecideRow::ProbeOnly), "human decision", CASE).await?;
    // A probe decision is only approve and run.
    let mut deny = probe_unit(&a, 12, CASE)?;
    (deny.decision, deny.scope, deny.grant) = (Decision::Deny, GrantScope::Once, None);
    let mut once = probe_unit(&a, 13, CASE)?;
    once.scope = GrantScope::Once;
    if let Some(g) = once.grant.as_mut() {
        g.scope = GrantScope::Once;
    }
    for (what, u) in [("probe deny", deny), ("probe once", once)] {
        refused(s, &u, &Ok(DecideRow::NotProbe), what, CASE).await?;
    }
    let probe = probe_unit(&a, 11, CASE)?;
    let grant = probe.grant.as_ref().map(|g| g.id).ctx(CASE)?;
    committed(
        s,
        &probe,
        DecideRow::Approved { grant },
        ApprovalState::Approved,
        CASE,
    )
    .await?;
    let again = probe_unit(&a, 14, CASE)?;
    let decided = Ok(DecideRow::NotPending(ApprovalState::Approved));
    refused(s, &again, &decided, "decided approval", CASE).await
}

/// A second user who may decide.
pub(super) async fn other_user<S: ApprovalStore>(
    s: &S,
    case: &'static str,
) -> Result<PrincipalId, super::Failure> {
    user(s, 901, "bob", case).await
}

/// User `n` with subject `sub`, who may decide.
pub(super) async fn user<S: ApprovalStore>(
    s: &S,
    n: u128,
    sub: &str,
    case: &'static str,
) -> Result<PrincipalId, super::Failure> {
    let id = PrincipalId::from_ulid(super::fixtures::ulid(n));
    let user = NewUser {
        id,
        org_id: OrgId::default(),
        iss: IssuerUrl::new("https://idp.example.com").ctx(case)?,
        sub: sub.to_owned(),
        display: String::new(),
        placeholder: false,
        created_by: ActorRef::system(),
        now: super::fixtures::at(T0),
    };
    s.create_user(&user, super::fixtures::draft(case)?)
        .await
        .ctx(case)?;
    Ok(id)
}
