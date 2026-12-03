//! `BundleRepo` and `ProbeRepo`: bundles are stored once by hash (POL-001), applies are
//! compare-and-swap on the active bundle, `commit_apply` moves `policy_apply_id` on any policy
//! change (R73) and restarts a changed crashed or failed agent (row 26, SPA-331), and probe rows
//! stay out of `desired_all` (design/06 §3.5.1).

use fort_core::runtime::ApplyId;
use fort_core::{ActorRef, OrgId, PrincipalId};

use fort_core::ledger::payload::{AgentChange::Changed, AgentSection, EntryKind};

use super::agents::moved;
use super::applies;
use super::fixtures::{T0, added, agent, apply, at, bundle, hashes, probe_rows, try_apply, ulid};
use super::{Ctx, Failure, Outcome, check_eq};
use crate::error::StoreError;
use crate::repos::{AgentRepo, BundleRepo, LedgerOutboxRepo, ProbeRepo, ToolServerRepo};
use crate::types::{AgentRecord, AgentStatus, Page, StageApply};

/// Runs every bundle and probe-row case, each on a fresh store.
pub async fn run<S>(fresh: impl AsyncFn() -> S) -> Outcome
where
    S: BundleRepo + ProbeRepo + AgentRepo + ToolServerRepo + LedgerOutboxRepo,
{
    put_is_idempotent_by_hash(&fresh().await).await?;
    stage_checks_the_active_bundle(&fresh().await).await?;
    commit_moves_policy_apply_id(&fresh().await).await?;
    commit_restarts_a_changed_failed_agent(&fresh().await).await?;
    desired_all_excludes_fort_probe(&fresh().await).await?;
    applies::run(&fresh).await
}

fn stage(
    n: u128,
    b: crate::types::StoredBundle,
    expected: Option<fort_core::BundleHash>,
) -> StageApply {
    StageApply {
        apply_id: ApplyId::from_ulid(ulid(n)),
        org_id: OrgId::default(),
        bundle: b,
        expected_active: expected,
        applied_by: ActorRef::system(),
        request_id: None,
        diff_json: "{}".to_owned(),
        diff_version: 1,
        now: at(T0),
        step_up_use: None,
    }
}

async fn put_is_idempotent_by_hash<S: BundleRepo + ProbeRepo>(s: &S) -> Outcome {
    const CASE: &str = "bundle_put_is_idempotent_by_hash";
    let first = bundle(1, CASE)?;
    s.stage_apply(stage(1, first.clone(), None))
        .await
        .ctx(CASE)?;
    s.abort_apply(ApplyId::from_ulid(ulid(1)), "test", at(T0))
        .await
        .ctx(CASE)?;
    // Same bytes, a later upload by someone else: the first upload's row is kept.
    let mut later = first.clone();
    later.created_at = at(T0 + 5);
    later.created_by = ActorRef::principal(PrincipalId::from_ulid(ulid(9)));
    s.stage_apply(stage(2, later.clone(), None))
        .await
        .ctx(CASE)?;
    s.put_bundle(&later).await.ctx(CASE)?;
    let stored = BundleRepo::get(s, &first.hash).await.ctx(CASE)?;
    check_eq(CASE, "stored bundle", &stored, &Some(first))?;
    let listed = BundleRepo::list(s, Page::default()).await.ctx(CASE)?;
    check_eq(CASE, "bundles listed", &listed.items.len(), &1)?;
    check_eq(
        CASE,
        "active after staging only",
        &s.active(&OrgId::default()).await.ctx(CASE)?,
        &None,
    )
}

async fn stage_checks_the_active_bundle<S: BundleRepo>(s: &S) -> Outcome {
    const CASE: &str = "stage_apply_checks_the_active_bundle";
    let b1 = bundle(1, CASE)?;
    let a = added(("proj", "worker"), hashes(1), CASE)?;
    apply(s, 1, b1.clone(), None, vec![a], CASE).await?;
    let active = s
        .active(&OrgId::default())
        .await
        .ctx(CASE)?
        .map(|a| a.bundle_hash);
    check_eq(CASE, "active bundle", &active, &Some(b1.hash))?;
    let stale = s
        .stage_apply(stage(2, bundle(2, CASE)?, None))
        .await
        .map(|r| r.id);
    check_eq(
        CASE,
        "stage against a stale active bundle",
        &stale,
        &Err(StoreError::Conflict),
    )?;
    let staged = s
        .stage_apply(stage(3, bundle(2, CASE)?, Some(b1.hash)))
        .await
        .ctx(CASE)?;
    let pending: Vec<_> = s
        .staged_applies()
        .await
        .ctx(CASE)?
        .iter()
        .map(|r| r.id)
        .collect();
    check_eq(CASE, "staged applies", &pending, &vec![staged.id])
}

async fn commit_moves_policy_apply_id<S: BundleRepo + AgentRepo + LedgerOutboxRepo>(
    s: &S,
) -> Outcome {
    const CASE: &str = "commit_apply_moves_policy_apply_id";
    let key = ("proj", "worker");
    let rules = Some(Changed);
    // Apply n declares the agent as below; want (policy_apply_id, bundle_hash) after it.
    let steps = [
        ("the add", added(key, hashes(1), CASE)?, (1, 1)),
        // Same intent hashes: the runtime bundle stays (R9), the policy apply moves (R73).
        (
            "a rules-only change",
            agent(key, hashes(1), rules, &[AgentSection::Rules], CASE)?,
            (2, 1),
        ),
        (
            "an unrelated apply",
            agent(key, hashes(1), None, &[], CASE)?,
            (2, 1),
        ),
        (
            "a runtime change",
            agent(
                key,
                hashes(2),
                rules,
                &[AgentSection::Network, AgentSection::Static],
                CASE,
            )?,
            (4, 4),
        ),
    ];
    let mut first = None;
    for (n, (what, a, (want_apply, want_bundle))) in (1u8..).zip(steps) {
        let previous = (n > 1)
            .then(|| bundle(n - 1, CASE).map(|b| b.hash))
            .transpose()?;
        let ids = apply(s, n.into(), bundle(n, CASE)?, previous, vec![a], CASE).await?;
        let id = *first.get_or_insert(ids.values().next().map(|r| r.id).ctx(CASE)?);
        check_eq(
            CASE,
            "agent ids are stable",
            &ids.values().map(|r| r.id).collect(),
            &vec![id],
        )?;
        let rec = AgentRepo::get(s, id).await.ctx(CASE)?.ctx(CASE)?;
        let want = (
            Some(ApplyId::from_ulid(ulid(want_apply))),
            bundle(want_bundle, CASE)?.hash,
        );
        check_eq(
            CASE,
            &format!("after {what}"),
            &(rec.policy_apply_id, rec.bundle_hash),
            &want,
        )?;
    }
    // One `record` per apply, and one `agent_desired` per apply that changed the agent.
    check_eq(
        CASE,
        "(agent_desired, all) outbox rows",
        &outbox_kinds(s, CASE).await?,
        &(3, 7),
    )
}

/// `agent_desired` rows and all rows in the outbox.
/// Moves the agents, in order, to `crashed` and `failed` with failure counters set.
async fn hold<'a, S: AgentRepo>(
    s: &S,
    agents: impl Iterator<Item = &'a fort_core::AgentRef>,
    case: &'static str,
) -> Result<Vec<AgentRecord>, Failure> {
    let mut held = vec![];
    for (agent, status) in agents.zip([AgentStatus::Crashed, AgentStatus::Failed]) {
        let rec = AgentRepo::get(s, agent.id).await.ctx(case)?.ctx(case)?;
        let mut t = moved(&rec, status, T0 + 5);
        "crash_loop".clone_into(&mut t.status_reason);
        (t.failure_count, t.failure_window_start) = (3, Some(at(T0 + 1)));
        t.next_attempt_at = Some(at(T0 + 60));
        held.push(s.transition(t).await.ctx(case)?);
    }
    Ok(held)
}

/// Row 26 (design/06 §3.5; owner decision on #106): an apply that changes a crashed or failed
/// agent's intent hashes moves it to `pending` with its failure counters reset; a rules-only
/// change, or no change, keeps its status and counters.
async fn commit_restarts_a_changed_failed_agent<S: BundleRepo + AgentRepo>(s: &S) -> Outcome {
    const CASE: &str = "commit_apply_restarts_a_changed_failed_agent";
    let (crashed, failed) = (("proj", "crashed"), ("proj", "failed"));
    let first = vec![
        added(crashed, hashes(1), CASE)?,
        added(failed, hashes(2), CASE)?,
    ];
    let ids = apply(s, 1, bundle(1, CASE)?, None, first, CASE).await?;
    let held = hold(s, ids.values(), CASE).await?;
    let kept = |r: &AgentRecord| {
        (
            r.status,
            r.status_reason.clone(),
            r.failure_count,
            r.failure_window_start,
            r.next_attempt_at,
        )
    };
    let reset = (AgentStatus::Pending, String::new(), 0, None, None);
    let previous = |n: u8| bundle(n - 1, CASE).map(|b| Some(b.hash));
    let rules = Some(Changed);
    // Apply 2: rules only for one, nothing for the other. Both keep status and counters.
    let second = vec![
        agent(crashed, hashes(1), rules, &[AgentSection::Rules], CASE)?,
        agent(failed, hashes(2), None, &[], CASE)?,
    ];
    apply(s, 2, bundle(2, CASE)?, previous(2)?, second, CASE).await?;
    for before in &held {
        let now = AgentRepo::get(s, before.agent.id)
            .await
            .ctx(CASE)?
            .ctx(CASE)?;
        check_eq(CASE, "unchanged intent keeps", &kept(&now), &kept(before))?;
    }
    // Apply 3, then 4: a runtime change of each in turn restarts it; the other is untouched.
    let runtime = &[AgentSection::Network, AgentSection::Static];
    for (n, key, other, h) in [(3u8, crashed, 1, 5), (4, failed, 0, 6)] {
        let declared = vec![agent(key, hashes(h), rules, runtime, CASE)?];
        apply(s, n.into(), bundle(n, CASE)?, previous(n)?, declared, CASE).await?;
        let mine = held.get(1 - other).ctx(CASE)?;
        let now = AgentRepo::get(s, mine.agent.id)
            .await
            .ctx(CASE)?
            .ctx(CASE)?;
        check_eq(CASE, "changed intent restarts", &kept(&now), &reset)?;
        if n == 3 {
            let untouched = held.get(other).ctx(CASE)?;
            let still = AgentRepo::get(s, untouched.agent.id)
                .await
                .ctx(CASE)?
                .ctx(CASE)?;
            check_eq(CASE, "another agent keeps", &kept(&still), &kept(untouched))?;
        }
    }
    Ok(())
}

async fn outbox_kinds(
    s: &impl LedgerOutboxRepo,
    case: &'static str,
) -> Result<(usize, usize), Failure> {
    let items = s.pending(500).await.ctx(case)?;
    let desired = items
        .iter()
        .filter(|i| i.draft.kind() == EntryKind::AgentDesired);
    Ok((desired.count(), items.len()))
}

async fn desired_all_excludes_fort_probe<S>(s: &S) -> Outcome
where
    S: BundleRepo + ProbeRepo + AgentRepo + ToolServerRepo,
{
    const CASE: &str = "desired_all_excludes_fort_probe";
    // A bundle may not declare rows in `fort-probe`: `ProbeRepo` is their only writer.
    let intruder = added(("fort-probe", "intruder"), hashes(5), CASE)?;
    let refused = try_apply(s, 9, bundle(9, CASE)?, None, vec![intruder].into(), CASE).await?;
    let probe_only = Err(StoreError::Constraint("fort_probe_only"));
    check_eq(
        CASE,
        "bundle agent in fort-probe",
        &refused.map(|r| r.0.id),
        &probe_only,
    )?;
    s.abort_apply(ApplyId::from_ulid(ulid(9)), "test", at(T0))
        .await
        .ctx(CASE)?;
    let a = added(("proj", "worker"), hashes(1), CASE)?;
    let ids = apply(s, 1, bundle(1, CASE)?, None, vec![a], CASE).await?;
    let run = probe_rows(s, 2, CASE).await?;
    let probe = run.agents.values().next().cloned().ctx(CASE)?;
    let desired: Vec<_> = AgentRepo::desired_all(s)
        .await
        .ctx(CASE)?
        .into_iter()
        .map(|r| r.agent)
        .collect();
    check_eq(
        CASE,
        "desired agents",
        &desired,
        &ids.into_values().collect(),
    )?;
    let probe_rec = AgentRepo::get(s, probe.id).await.ctx(CASE)?.ctx(CASE)?;
    check_eq(
        CASE,
        "probe policy_apply_id",
        &probe_rec.policy_apply_id,
        &None,
    )?;
    let servers = ToolServerRepo::desired_all(s).await.ctx(CASE)?;
    if servers.iter().any(|t| t.project_id == probe.project_id) {
        return Err(Failure {
            case: CASE,
            detail: "ToolServerRepo::desired_all lists the fort-probe tool server".to_owned(),
        });
    }
    check_eq(
        CASE,
        "probe runs left",
        &s.leftovers().await.ctx(CASE)?,
        &vec![run],
    )
}
