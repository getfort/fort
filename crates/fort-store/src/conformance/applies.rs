//! The apply lifecycle of `BundleRepo` (run by [`super::bundles::run`]): the request id is the
//! retry key (API-007), an abort finishes an apply once, only a staged apply on the current
//! active bundle commits, and a name re-added while its removal is unfinished is refused
//! (S9, R55).

use fort_core::ledger::payload::AgentChange::{Changed, Removed};
use fort_core::ledger::payload::AgentSection;
use fort_core::ledger::payload::{
    AuthorisedBy, AuthorisedKind, BundleApplied, BundleDiff, EntryBody, StepUpRecordMethod,
};
use fort_core::ledger::{Actor, LedgerDraft, StreamId, Via};
use fort_core::runtime::{ApplyId, OpId};
use fort_core::{ActorRef, AgentId, BundleHash, OrgId, PrincipalId};

use super::fixtures::{
    Declared, T0, added, agent, at, bundle, draft, hashes, tool_server, try_apply, ulid,
};
use super::{Ctx, Failure, Outcome, check_eq};
use crate::error::StoreError;
use crate::repos::{AgentRepo, BundleRepo, LedgerOutboxRepo, ToolServerRepo};
use crate::types::{ApplyRecord, ApplyState, CommitApply, Desired, DesiredToolServer, StageApply};

/// Runs every apply-lifecycle case, each on a fresh store.
pub(super) async fn run<S>(fresh: &impl AsyncFn() -> S) -> Outcome
where
    S: BundleRepo + AgentRepo + ToolServerRepo + LedgerOutboxRepo,
{
    retry_key(&fresh().await).await?;
    abort_finishes_once(&fresh().await).await?;
    commit_refusals(&fresh().await).await?;
    commit_records_authorised_by(&fresh().await).await?;
    commit_records_widening_apply(&fresh().await).await?;
    readd_waits_for_removal(&fresh().await).await
}

pub(super) fn id(n: u128) -> ApplyId {
    ApplyId::from_ulid(ulid(n))
}

/// Apply `n` of bundle `n`, staged on `expected`.
pub(super) fn stage(
    n: u8,
    expected: Option<BundleHash>,
    request: Option<OpId>,
    case: &'static str,
) -> Result<StageApply, Failure> {
    Ok(StageApply {
        apply_id: id(n.into()),
        org_id: OrgId::default(),
        bundle: bundle(n, case)?,
        expected_active: expected,
        applied_by: ActorRef::system(),
        request_id: request,
        diff_json: "{}".to_owned(),
        diff_version: 1,
        now: at(T0),
        step_up_use: None,
    })
}

/// `commit_apply` of apply `n`, declaring nothing.
async fn commit(
    s: &impl BundleRepo,
    n: u128,
    case: &'static str,
) -> Result<Result<ApplyRecord, StoreError>, Failure> {
    let c = CommitApply {
        apply_id: id(n),
        org_id: OrgId::default(),
        projects: vec![],
        agents: vec![],
        tool_servers: vec![],
        labels: vec![],
        record: draft(case)?,
        now: at(T0 + 9),
    };
    Ok(s.commit_apply(c).await.map(|r| r.0))
}

async fn staged_ids(s: &impl BundleRepo, case: &'static str) -> Result<Vec<ApplyId>, Failure> {
    let staged = s.staged_applies().await.ctx(case)?;
    Ok(staged.into_iter().map(|a| a.id).collect())
}

/// Staging records the retry key, and a second stage with the same request id or apply id is
/// refused (API-007, store side).
async fn retry_key(s: &impl BundleRepo) -> Outcome {
    const CASE: &str = "apply_request_id_is_the_retry_key";
    let org = OrgId::default();
    let r: OpId = "00000000-0000-4000-8000-000000000001".parse().ctx(CASE)?;
    let staged = s
        .stage_apply(stage(1, None, Some(r), CASE)?)
        .await
        .ctx(CASE)?;
    let got = (staged.state, staged.previous_hash, staged.request_id);
    check_eq(CASE, "staged", &got, &(ApplyState::Staged, None, Some(r)))?;
    check_eq(CASE, "applied by", &staged.applied_by, &ActorRef::system())?;
    let found = s.find_apply_by_request(&org, &r).await.ctx(CASE)?;
    check_eq(CASE, "found by request", &found, &Some(staged.clone()))?;
    let other: OpId = "00000000-0000-4000-8000-000000000002".parse().ctx(CASE)?;
    let none = s.find_apply_by_request(&org, &other).await.ctx(CASE)?;
    check_eq(CASE, "other request", &none, &None)?;
    let got = s.get_apply(staged.id).await.ctx(CASE)?;
    check_eq(CASE, "get_apply", &got, &Some(staged.clone()))?;
    let again = s.stage_apply(stage(2, None, Some(r), CASE)?).await;
    let refused = Err(StoreError::Constraint("applies_request"));
    check_eq(CASE, "same request id", &again.map(|a| a.id), &refused)?;
    let mut same_id = stage(2, None, None, CASE)?;
    same_id.apply_id = staged.id;
    let again = s.stage_apply(same_id).await.map(|a| a.id);
    let refused = Err(StoreError::Constraint("applies_pkey"));
    check_eq(CASE, "same apply id", &again, &refused)?;
    s.stage_apply(stage(2, None, None, CASE)?).await.ctx(CASE)?;
    check_eq(
        CASE,
        "staged",
        &staged_ids(s, CASE).await?,
        &vec![id(1), id(2)],
    )
}

/// An abort finishes a staged apply once and records why and when.
async fn abort_finishes_once(s: &impl BundleRepo) -> Outcome {
    const CASE: &str = "abort_apply_finishes_once";
    for n in [1, 2] {
        s.stage_apply(stage(n, None, None, CASE)?).await.ctx(CASE)?;
    }
    let abort = async |n| s.abort_apply(id(n), "test", at(T0 + 5)).await;
    check_eq(CASE, "abort", &abort(1).await, &Ok(()))?;
    check_eq(
        CASE,
        "abort again",
        &abort(1).await,
        &Err(StoreError::Conflict),
    )?;
    check_eq(
        CASE,
        "abort unknown",
        &abort(99).await,
        &Err(StoreError::NotFound),
    )?;
    let aborted = s.get_apply(id(1)).await.ctx(CASE)?.ctx(CASE)?;
    let got = (
        aborted.state,
        aborted.abort_reason.as_str(),
        aborted.finished_at,
    );
    let want = (ApplyState::Aborted, "test", Some(at(T0 + 5)));
    check_eq(CASE, "aborted", &got, &want)?;
    check_eq(
        CASE,
        "staged after",
        &staged_ids(s, CASE).await?,
        &vec![id(2)],
    )
}

/// Only a staged apply on the current active bundle commits: a finished, unknown or stale one
/// is refused (API-006, API-007, store side).
async fn commit_refusals(s: &impl BundleRepo) -> Outcome {
    const CASE: &str = "commit_apply_refusals";
    for n in [1, 2, 3] {
        s.stage_apply(stage(n, None, None, CASE)?).await.ctx(CASE)?;
    }
    s.abort_apply(id(1), "test", at(T0)).await.ctx(CASE)?;
    let conflict = Err(StoreError::Conflict);
    let aborted = commit(s, 1, CASE).await?.map(|a| a.id);
    check_eq(CASE, "commit of an aborted apply", &aborted, &conflict)?;
    let unknown = commit(s, 99, CASE).await?.map(|a| a.id);
    check_eq(
        CASE,
        "commit of an unknown apply",
        &unknown,
        &Err(StoreError::NotFound),
    )?;
    let done = commit(s, 2, CASE).await?.ctx(CASE)?;
    check_eq(CASE, "committed", &done.state, &ApplyState::Committed)?;
    let twice = commit(s, 2, CASE).await?.map(|a| a.id);
    check_eq(CASE, "commit twice", &twice, &conflict)?;
    // Apply 3 was staged on no active bundle; apply 2 is active now.
    let stale = commit(s, 3, CASE).await?.map(|a| a.id);
    check_eq(CASE, "commit of a stale apply", &stale, &conflict)?;
    let active = s.active(&OrgId::default()).await.ctx(CASE)?;
    check_eq(CASE, "active", &active.map(|a| a.apply_id), &Some(id(2)))
}

/// A `bundle_applied` record of bundle `n` on `previous`, pre-approved by `by` (SPA-626).
pub(super) fn preapproved(
    n: u8,
    previous: Option<BundleHash>,
    by: PrincipalId,
    case: &'static str,
) -> Result<LedgerDraft, Failure> {
    let authorised_by = AuthorisedBy {
        kind: AuthorisedKind::Preapproval,
        principal: by,
        method: StepUpRecordMethod::OidcDevice,
        idp_iss: None,
        auth_time: None,
        step_up_ref: "pre-1".to_owned(),
    };
    let diff = BundleDiff {
        projects_added: vec![],
        projects_removed: vec![],
        agents_added: vec![],
        agents_changed: vec![],
        agents_removed: vec![],
        tools_added: vec![],
        tools_changed: vec![],
        tools_removed: vec![],
    };
    let b = bundle(n, case)?;
    let body = EntryBody::BundleApplied(
        BundleApplied {
            bundle_hash: b.hash,
            previous_bundle_hash: previous,
            schema_version: b.schema_version,
            engine_id: b.engine_id,
            diff,
            authorised_by: Some(authorised_by),
        }
        .into(),
    );
    let actor = Actor::Principal {
        principal_id: PrincipalId::from_ulid(ulid(901)),
        via: Via::Cli,
        display: None,
    };
    let stream = StreamId::new("system").ctx(case)?;
    LedgerDraft::new(stream, at(T0), actor, None, body).ctx(case)
}

/// A commit keeps who pre-approved the apply, from its `bundle_applied` record, and reads it
/// back; an apply with no pre-approval keeps none (SPA-626, APR-003).
async fn commit_records_authorised_by(s: &impl BundleRepo) -> Outcome {
    const CASE: &str = "commit_apply_records_authorised_by";
    let by = PrincipalId::from_ulid(ulid(900));
    let staged = s.stage_apply(stage(1, None, None, CASE)?).await.ctx(CASE)?;
    check_eq(CASE, "staged", &staged.authorised_by, &None)?;
    let mut c = CommitApply {
        apply_id: id(1),
        org_id: OrgId::default(),
        projects: vec![],
        agents: vec![],
        tool_servers: vec![],
        labels: vec![],
        record: preapproved(1, None, by, CASE)?,
        now: at(T0 + 9),
    };
    let (done, ..) = s.commit_apply(c.clone()).await.ctx(CASE)?;
    check_eq(CASE, "committed", &done.authorised_by, &Some(by))?;
    let read = s.get_apply(id(1)).await.ctx(CASE)?.ctx(CASE)?;
    check_eq(CASE, "read back", &read.authorised_by, &Some(by))?;
    let first = bundle(1, CASE)?.hash;
    s.stage_apply(stage(2, Some(first), None, CASE)?)
        .await
        .ctx(CASE)?;
    c.apply_id = id(2);
    c.record = draft(CASE)?;
    let (plain, ..) = s.commit_apply(c).await.ctx(CASE)?;
    check_eq(CASE, "no pre-approval", &plain.authorised_by, &None)?;
    let read = s.get_apply(id(2)).await.ctx(CASE)?.ctx(CASE)?;
    check_eq(CASE, "none read back", &read.authorised_by, &None)
}

/// Commits apply `n` on bundle `n - 1` (none for 1) with `record`, declaring `agents` in
/// project `proj`; returns the agent ids it reports.
async fn commit_with(
    s: &impl BundleRepo,
    n: u8,
    record: LedgerDraft,
    agents: Vec<crate::types::DesiredAgent>,
    case: &'static str,
) -> Result<fort_core::gate::AgentIds, Failure> {
    let previous = match n {
        1 => None,
        _ => Some(bundle(n - 1, case)?.hash),
    };
    s.stage_apply(stage(n, previous, None, case)?)
        .await
        .ctx(case)?;
    let c = CommitApply {
        apply_id: id(n.into()),
        org_id: OrgId::default(),
        projects: vec![crate::types::DesiredProject {
            name: fort_core::policy_ir::ProjectName::new("proj").ctx(case)?,
            desired: Desired::Present,
        }],
        agents,
        tool_servers: vec![],
        labels: vec![],
        record,
        now: at(T0 + i64::from(n)),
    };
    Ok(s.commit_apply(c).await.ctx(case)?.1)
}

/// `agents.widening_apply_id` (SPA-636, APR-003 rule a'): an apply that carried a widening proof
/// names itself on every agent it adds or changes; a later apply that widens nothing, changing
/// the agent or not, keeps it, while `policy_apply_id` moves; an agent only plain applies
/// touched has none.
async fn commit_records_widening_apply<S: BundleRepo + AgentRepo>(s: &S) -> Outcome {
    const CASE: &str = "commit_apply_records_widening_apply";
    let by = PrincipalId::from_ulid(ulid(900));
    let ids = commit_with(
        s,
        1,
        preapproved(1, None, by, CASE)?,
        vec![added(KEY, hashes(1), CASE)?],
        CASE,
    )
    .await?;
    let worker = ids.values().next().map(|r| r.id).ctx(CASE)?;
    check_eq(
        CASE,
        "widening add",
        &owners(s, worker, CASE).await?,
        &both(1, 1),
    )?;
    let ids = commit_with(
        s,
        2,
        draft(CASE)?,
        vec![
            rules(KEY, CASE)?,
            added(("proj", "other"), hashes(2), CASE)?,
        ],
        CASE,
    )
    .await?;
    check_eq(
        CASE,
        "plain change keeps it",
        &owners(s, worker, CASE).await?,
        &both(2, 1),
    )?;
    let plain = ids
        .iter()
        .find(|(k, _)| k.agent.as_str() == "other")
        .map(|(_, r)| r.id)
        .ctx(CASE)?;
    check_eq(
        CASE,
        "plain add has none",
        &owners(s, plain, CASE).await?,
        &(Some(id(2)), None),
    )?;
    widening_apply_moves_only_on_widening(s, worker, plain, by, CASE).await
}

/// `(policy_apply_id, widening_apply_id)` of agent `a`.
async fn owners(
    s: &impl AgentRepo,
    a: AgentId,
    case: &'static str,
) -> Result<(Option<ApplyId>, Option<ApplyId>), Failure> {
    let r = AgentRepo::get(s, a).await.ctx(case)?.ctx(case)?;
    Ok((r.policy_apply_id, r.widening_apply_id))
}

fn both(p: u128, w: u128) -> (Option<ApplyId>, Option<ApplyId>) {
    (Some(id(p)), Some(id(w)))
}

/// A rules-only change of agent `key`.
fn rules(key: (&str, &str), case: &'static str) -> Result<crate::types::DesiredAgent, Failure> {
    agent(key, hashes(1), Some(Changed), &[AgentSection::Rules], case)
}

/// The second half of [`commit_records_widening_apply`]: an unchanged agent keeps its last
/// widening, and a later widening apply names itself only on the agents it changes.
async fn widening_apply_moves_only_on_widening<S: BundleRepo + AgentRepo>(
    s: &S,
    worker: AgentId,
    plain: AgentId,
    by: PrincipalId,
    case: &'static str,
) -> Outcome {
    commit_with(
        s,
        3,
        draft(case)?,
        vec![agent(KEY, hashes(1), None, &[], case)?],
        case,
    )
    .await?;
    check_eq(
        case,
        "unchanged keeps it",
        &owners(s, worker, case).await?,
        &both(2, 1),
    )?;
    commit_with(
        s,
        4,
        preapproved(4, Some(bundle(3, case)?.hash), by, case)?,
        vec![rules(("proj", "other"), case)?],
        case,
    )
    .await?;
    check_eq(
        case,
        "widening change names it",
        &owners(s, plain, case).await?,
        &both(4, 4),
    )?;
    check_eq(
        case,
        "untouched keeps its own",
        &owners(s, worker, case).await?,
        &both(2, 1),
    )
}

/// Re-adding an agent or tool server whose removal is unfinished, or adding a live agent, is
/// `Conflict` and writes nothing: the old rows stay live for the reconciler to finish (S9,
/// R55).
async fn readd_waits_for_removal<S>(s: &S) -> Outcome
where
    S: BundleRepo + AgentRepo + ToolServerRepo + LedgerOutboxRepo,
{
    const CASE: &str = "commit_apply_readd_waits_for_removal";
    let (agent_id, server) = added_then_removed(s, CASE).await?;
    let servers = async || -> Result<Vec<_>, Failure> {
        let all = ToolServerRepo::desired_all(s).await.ctx(CASE)?;
        Ok(all.into_iter().map(|t| (t.id, t.desired)).collect())
    };
    let server_id = servers().await?.first().map(|t| t.0).ctx(CASE)?;
    let b3 = bundle(3, CASE)?.hash;
    let outbox = s.pending(500).await.ctx(CASE)?.len();
    let readds: [(u8, &str, Declared); 2] = [
        (
            4,
            "agent re-added",
            vec![added(KEY, hashes(1), CASE)?].into(),
        ),
        (
            5,
            "tool server re-added",
            Declared {
                tool_servers: vec![server],
                ..Declared::default()
            },
        ),
    ];
    for (n, what, declared) in readds {
        let got = try_apply(s, n.into(), bundle(n, CASE)?, Some(b3), declared, CASE).await?;
        check_eq(CASE, what, &got.map(|r| r.0.id), &Err(StoreError::Conflict))?;
        s.abort_apply(id(n.into()), "test", at(T0))
            .await
            .ctx(CASE)?;
    }
    let rec = AgentRepo::get(s, agent_id).await.ctx(CASE)?.ctx(CASE)?;
    let got = (rec.desired, rec.deleted_at);
    check_eq(
        CASE,
        "agent after refused re-adds",
        &got,
        &(Desired::Absent, None),
    )?;
    let want = vec![(server_id, Desired::Absent)];
    check_eq(
        CASE,
        "tool server after refused re-adds",
        &servers().await?,
        &want,
    )?;
    let after = s.pending(500).await.ctx(CASE)?.len();
    check_eq(
        CASE,
        "outbox rows written by refused commits",
        &after,
        &outbox,
    )?;
    let active = s.active(&OrgId::default()).await.ctx(CASE)?;
    check_eq(CASE, "active", &active.map(|a| a.apply_id), &Some(id(3)))
}

const KEY: (&str, &str) = ("proj", "worker");

/// Apply 1 adds agent [`KEY`] and tool server `proj/ops`; apply 2 adds the live agent again
/// (`Conflict`, aborted); apply 3 removes both, which the reconciler has not finished. Returns
/// the agent's id and the tool server as declared.
async fn added_then_removed<S: BundleRepo>(
    s: &S,
    case: &'static str,
) -> Result<(AgentId, DesiredToolServer), Failure> {
    let server = tool_server("proj", case)?;
    let both = |agent, server| Declared {
        agents: vec![agent],
        tool_servers: vec![server],
        ..Declared::default()
    };
    let b = |n| bundle(n, case).map(|b| b.hash);
    let first = try_apply(
        s,
        1,
        bundle(1, case)?,
        None,
        both(added(KEY, hashes(1), case)?, server.clone()),
        case,
    )
    .await?
    .ctx(case)?;
    let agent_id = first.1.values().next().map(|r| r.id).ctx(case)?;

    let conflict = Err(StoreError::Conflict);
    let live_added = vec![added(KEY, hashes(1), case)?].into();
    let got = try_apply(s, 2, bundle(2, case)?, Some(b(1)?), live_added, case).await?;
    check_eq(case, "add of a live agent", &got.map(|r| r.0.id), &conflict)?;
    s.abort_apply(id(2), "test", at(T0)).await.ctx(case)?;

    // Apply 3 removes both; the reconciler has not finished either removal.
    let removed = agent(KEY, hashes(1), Some(Removed), &[], case)?;
    let gone = DesiredToolServer {
        desired: Desired::Absent,
        ..server.clone()
    };
    try_apply(
        s,
        3,
        bundle(3, case)?,
        Some(b(1)?),
        both(removed, gone),
        case,
    )
    .await?
    .ctx(case)?;
    Ok((agent_id, server))
}
