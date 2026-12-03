//! `AgentRepo`'s lifecycle: `transition` is compare-and-swap on `(status, generation)` and a
//! move to `deleted` finishes the removal (`deleted_at`, design/06 §6), `begin_generation`
//! writes the generation and its `create_sandbox` op together, and `refresh_intent_hashes`
//! counts only the live, non-probe rows it changed (design/06 §3.13, R90).

use fort_core::{AgentRef, Generation, OrgId};

use super::fixtures::{T0, added, apply, at, bundle, hashes, op, probe_rows, ulid};
use super::{Ctx, Failure, Outcome, check_eq};
use crate::error::StoreError;
use crate::repos::{AgentRepo, BundleRepo, ProbeRepo, RuntimeOpRepo};
use crate::types::{
    AgentQuery, AgentRecord, AgentStatus, AgentTransition, BeginGeneration, DeploymentRead, OpKind,
    OpState, Page, RestartMode, RestartRequest, RestartWrite,
};

/// Runs every lifecycle case, each on a fresh store.
pub async fn run<S>(fresh: impl AsyncFn() -> S) -> Outcome
where
    S: BundleRepo + ProbeRepo + AgentRepo + RuntimeOpRepo,
{
    transition_cas(&fresh().await).await?;
    transition_keeps_newer_restart(&fresh().await).await?;
    recreate_outranks_in_place(&fresh().await).await?;
    transition_checks_deployment(&fresh().await).await?;
    removal_completes(&fresh().await).await?;
    begin_generation_issues_create_op(&fresh().await).await?;
    refresh_counts_changes(&fresh().await).await
}

/// Agents `proj/<name>` of one apply, in name order.
async fn agents<S: BundleRepo>(
    s: &S,
    names: &[&str],
    case: &'static str,
) -> Result<Vec<AgentRef>, Failure> {
    let mut declared = vec![];
    for (n, name) in (1u8..).zip(names) {
        declared.push(added(("proj", name), hashes(n), case)?);
    }
    let ids = apply(s, 1, bundle(1, case)?, None, declared, case).await?;
    Ok(ids.into_values().collect())
}

async fn one_agent<S: BundleRepo>(s: &S, case: &'static str) -> Result<AgentRef, Failure> {
    agents(s, &["worker"], case)
        .await?
        .into_iter()
        .next()
        .ctx(case)
}

async fn get<S: AgentRepo>(
    s: &S,
    a: &AgentRef,
    case: &'static str,
) -> Result<AgentRecord, Failure> {
    AgentRepo::get(s, a.id).await.ctx(case)?.ctx(case)
}

/// A move of `rec` to `status` at `now`, everything else as read.
pub(super) fn moved(rec: &AgentRecord, status: AgentStatus, now: i64) -> AgentTransition {
    AgentTransition {
        id: rec.agent.id,
        expected_status: rec.status,
        expected_generation: rec.generation,
        status,
        status_reason: String::new(),
        failure_count: rec.failure_count,
        failure_window_start: rec.failure_window_start,
        next_attempt_at: rec.next_attempt_at,
        restart_request: rec.restart_request.clone(),
        last_restart_count: rec.last_restart_count,
        stable_restart_count: rec.stable_restart_count,
        stable_since: rec.stable_since,
        read_restart: rec.restart_request.as_ref().map(|r| r.request_id),
        read_deployment: None,
        now: at(now),
    }
}

async fn transition_cas<S: BundleRepo + AgentRepo>(s: &S) -> Outcome {
    const CASE: &str = "agent_transition_cas";
    let a = one_agent(s, CASE).await?;
    let before = get(s, &a, CASE).await?;
    let restart = RestartRequest {
        mode: RestartMode::InPlace,
        request_id: op(7, CASE)?,
    };
    let t = AgentTransition {
        status_reason: "waiting_for_project".to_owned(),
        failure_count: 2,
        failure_window_start: Some(at(T0 + 1)),
        next_attempt_at: Some(at(T0 + 2)),
        restart_request: Some(restart.clone()),
        last_restart_count: 3,
        stable_restart_count: Some(4),
        stable_since: Some(at(T0 + 3)),
        ..moved(&before, AgentStatus::Crashed, T0 + 5)
    };
    let got = s.transition(t.clone()).await.ctx(CASE)?;
    let mut want = before.clone();
    want.status = AgentStatus::Crashed;
    "waiting_for_project".clone_into(&mut want.status_reason);
    want.failure_count = 2;
    want.failure_window_start = Some(at(T0 + 1));
    want.next_attempt_at = Some(at(T0 + 2));
    want.restart_request = Some(restart);
    want.last_restart_count = 3;
    want.stable_restart_count = Some(4);
    want.stable_since = Some(at(T0 + 3));
    want.updated_at = at(T0 + 5);
    check_eq(CASE, "moved row", &got, &want)?;
    check_eq(CASE, "stored row", &get(s, &a, CASE).await?, &want)?;

    // The caller read `pending`; the row moved on: nothing is written.
    let stale = s.transition(t.clone()).await.map(|r| r.status);
    check_eq(CASE, "stale status", &stale, &Err(StoreError::Conflict))?;
    let gen_stale = AgentTransition {
        expected_status: AgentStatus::Crashed,
        expected_generation: Some(Generation::FIRST),
        ..t.clone()
    };
    let got = s.transition(gen_stale).await.map(|r| r.status);
    check_eq(CASE, "stale generation", &got, &Err(StoreError::Conflict))?;
    check_eq(CASE, "row after refusals", &get(s, &a, CASE).await?, &want)?;
    let mut unknown = t;
    unknown.id = fort_core::AgentId::from_ulid(ulid(999));
    let got = s.transition(unknown).await.map(|r| r.status);
    check_eq(CASE, "unknown agent", &got, &Err(StoreError::NotFound))
}

/// A transition that names the deployment it acted on is written only while the row still
/// holds it: another one (an apply since) is `Conflict` and leaves the row as it was.
async fn transition_checks_deployment<S: BundleRepo + AgentRepo>(s: &S) -> Outcome {
    const CASE: &str = "agent_transition_checks_deployment";
    let a = one_agent(s, CASE).await?;
    let before = get(s, &a, CASE).await?;
    let mut other = DeploymentRead::of(&before);
    other.bundle_hash = fort_core::BundleHash::from_bytes([9; 32]);
    let stale = AgentTransition {
        read_deployment: Some(other),
        ..moved(&before, AgentStatus::Failed, T0 + 5)
    };
    let got = s.transition(stale).await.map(|r| r.status);
    check_eq(CASE, "another deployment", &got, &Err(StoreError::Conflict))?;
    check_eq(CASE, "row unchanged", &get(s, &a, CASE).await?, &before)?;
    let same = AgentTransition {
        read_deployment: Some(DeploymentRead::of(&before)),
        ..moved(&before, AgentStatus::Failed, T0 + 5)
    };
    let got = s.transition(same).await.map(|r| r.status);
    check_eq(CASE, "its own deployment", &got, &Ok(AgentStatus::Failed))
}

/// Owner decision 9 on #166: a transition prepared before a `request_restart` and committed
/// after it keeps the newer request; one that read the current request may consume it.
async fn transition_keeps_newer_restart<S: BundleRepo + AgentRepo>(s: &S) -> Outcome {
    // contract: API-007
    const CASE: &str = "conformance_agent_transition_keeps_newer_restart";
    let a = one_agent(s, CASE).await?;
    let read = get(s, &a, CASE).await?;
    let request = RestartRequest {
        mode: RestartMode::Recreate,
        request_id: op(3, CASE)?,
    };
    let w = RestartWrite {
        agent: a.id,
        request: request.clone(),
        key: None,
        result_json: "{}".to_owned(),
        at: at(T0 + 1),
        since: at(0),
    };
    s.request_restart(w).await.ctx(CASE)?;
    // Prepared from the earlier read (no request): every other column moves, the request stays.
    let stale = moved(&read, AgentStatus::Crashed, T0 + 2);
    check_eq(CASE, "read none", &stale.read_restart, &None)?;
    let got = s.transition(stale).await.ctx(CASE)?;
    check_eq(CASE, "status moved", &got.status, &AgentStatus::Crashed)?;
    check_eq(CASE, "newer kept", &got.restart_request, &Some(request))?;
    check_eq(CASE, "stored", &get(s, &a, CASE).await?, &got)?;
    // Prepared from the current read: the request it read is consumed.
    let consume = AgentTransition {
        restart_request: None,
        ..moved(&got, AgentStatus::Pending, T0 + 3)
    };
    let got = s.transition(consume).await.ctx(CASE)?;
    check_eq(CASE, "consumed", &got.restart_request, &None)?;
    check_eq(CASE, "status", &got.status, &AgentStatus::Pending)
}

/// A pending recreate survives a later in-place request; a recreate replaces an in-place one.
async fn recreate_outranks_in_place<S: BundleRepo + AgentRepo>(s: &S) -> Outcome {
    // contract: API-007
    const CASE: &str = "conformance_agent_recreate_outranks_in_place";
    let a = one_agent(s, CASE).await?;
    let write = |mode, n: u64, t| -> Result<RestartWrite, Failure> {
        Ok(RestartWrite {
            agent: a.id,
            request: RestartRequest {
                mode,
                request_id: op(n, CASE)?,
            },
            key: None,
            result_json: "{}".to_owned(),
            at: at(t),
            since: at(0),
        })
    };
    s.request_restart(write(RestartMode::InPlace, 3, T0 + 1)?)
        .await
        .ctx(CASE)?;
    s.request_restart(write(RestartMode::Recreate, 4, T0 + 2)?)
        .await
        .ctx(CASE)?;
    let held = get(s, &a, CASE).await?.restart_request;
    check_eq(
        CASE,
        "recreate replaces in-place",
        &held.as_ref().map(|r| r.mode),
        &Some(RestartMode::Recreate),
    )?;
    s.request_restart(write(RestartMode::InPlace, 5, T0 + 3)?)
        .await
        .ctx(CASE)?;
    let held = get(s, &a, CASE).await?.restart_request;
    check_eq(
        CASE,
        "in-place leaves the recreate",
        &held.as_ref().map(|r| r.request_id),
        &Some(op(4, CASE)?),
    )
}

async fn removal_completes<S: BundleRepo + AgentRepo + RuntimeOpRepo>(s: &S) -> Outcome {
    const CASE: &str = "agent_removal_completes";
    let a = one_agent(s, CASE).await?;
    let rec = get(s, &a, CASE).await?;
    let deleting = s
        .transition(moved(&rec, AgentStatus::Deleting, T0 + 1))
        .await
        .ctx(CASE)?;
    check_eq(
        CASE,
        "deleting keeps the row live",
        &deleting.deleted_at,
        &None,
    )?;
    let deleted = s
        .transition(moved(&deleting, AgentStatus::Deleted, T0 + 2))
        .await
        .ctx(CASE)?;
    check_eq(CASE, "deleted_at", &deleted.deleted_at, &Some(at(T0 + 2)))?;
    check_eq(
        CASE,
        "get after removal",
        &get(s, &a, CASE).await?,
        &deleted,
    )?;
    let desired = AgentRepo::desired_all(s).await.ctx(CASE)?;
    check_eq(CASE, "desired after removal", &desired.len(), &0)?;
    let query = |include_deleted| AgentQuery {
        org: OrgId::default(),
        project: None,
        status: None,
        include_deleted,
        page: Page::default(),
    };
    let live = AgentRepo::list(s, query(false)).await.ctx(CASE)?.items;
    check_eq(CASE, "live list", &live.len(), &0)?;
    let all = AgentRepo::list(s, query(true)).await.ctx(CASE)?.items;
    check_eq(CASE, "list with deleted", &all, &vec![deleted.clone()])?;
    // A removed agent never gets a new sandbox (code review).
    let refused = s
        .begin_generation(begin(&deleted, 9, CASE)?)
        .await
        .map(|r| r.1.id);
    check_eq(
        CASE,
        "begin on a removed agent",
        &refused,
        &Err(StoreError::Conflict),
    )?;
    check_eq(CASE, "no op", &s.open_ops().await.ctx(CASE)?.len(), &0)?;
    // `deleted` is absorbing; a repeated completion keeps the first time.
    let again = s
        .transition(moved(&deleted, AgentStatus::Deleted, T0 + 9))
        .await
        .ctx(CASE)?;
    check_eq(
        CASE,
        "deleted_at kept",
        &again.deleted_at,
        &Some(at(T0 + 2)),
    )
}

pub(super) fn begin(
    rec: &AgentRecord,
    n: u64,
    case: &'static str,
) -> Result<BeginGeneration, Failure> {
    Ok(BeginGeneration {
        id: rec.agent.id,
        expected_status: rec.status,
        expected_generation: rec.generation,
        op: op(n, case)?,
        target: fort_core::runtime::SandboxName::new(format!("a{n:018}")).ctx(case)?,
        payload_digest: [u8::try_from(n).unwrap_or(0); 32],
        now: at(T0 + 1),
    })
}

/// The restart counts a new sandbox starts from (design/15 §2.2.2).
fn counts(r: &AgentRecord) -> (u32, Option<u32>, Option<fort_core::TimestampMs>) {
    (r.last_restart_count, r.stable_restart_count, r.stable_since)
}

async fn begin_generation_issues_create_op<S: BundleRepo + AgentRepo + RuntimeOpRepo>(
    s: &S,
) -> Outcome {
    const CASE: &str = "begin_generation_issues_create_op";
    let a = one_agent(s, CASE).await?;
    let rec = get(s, &a, CASE).await?;
    let rec = s
        .transition(AgentTransition {
            status_reason: "waiting_for_project".to_owned(),
            last_restart_count: 5,
            stable_restart_count: Some(6),
            stable_since: Some(at(T0)),
            ..moved(&rec, AgentStatus::Pending, T0)
        })
        .await
        .ctx(CASE)?;
    let b1 = begin(&rec, 1, CASE)?;
    let (first, op1) = s.begin_generation(b1.clone()).await.ctx(CASE)?;
    // A new sandbox counts its restarts from zero (design/15 §2.2.2).
    check_eq(CASE, "restart counts", &counts(&first), &(0, None, None))?;
    check_eq(
        CASE,
        "first generation",
        &(first.generation, first.status, first.status_reason.as_str()),
        &(Some(Generation::FIRST), AgentStatus::Creating, ""),
    )?;
    check_eq(
        CASE,
        "create op",
        &(
            op1.kind,
            op1.agent_id,
            op1.project_id,
            op1.generation,
            op1.target.as_str(),
        ),
        &(
            OpKind::CreateSandbox,
            Some(a.id),
            Some(a.project_id),
            Some(Generation::FIRST),
            b1.target.as_str(),
        ),
    )?;
    check_eq(
        CASE,
        "op state",
        &(
            op1.state,
            op1.attempts,
            op1.payload_digest,
            op1.org_id.clone(),
        ),
        &(OpState::Issued, 0, [1; 32], OrgId::default()),
    )?;
    let open: Vec<_> = s.open_ops().await.ctx(CASE)?;
    check_eq(CASE, "open ops", &open, &vec![op1])?;
    begin_generation_refusals(s, &rec, &first).await
}

/// `rec` is the agent before generation 1, `first` after it.
async fn begin_generation_refusals<S: AgentRepo + RuntimeOpRepo>(
    s: &S,
    rec: &AgentRecord,
    first: &AgentRecord,
) -> Outcome {
    const CASE: &str = "begin_generation_issues_create_op";
    let a = &first.agent;
    // A stale read, then a taken op id: each refused, the generation and the journal unchanged.
    let stale = s
        .begin_generation(begin(rec, 2, CASE)?)
        .await
        .map(|r| r.1.id);
    check_eq(CASE, "stale begin", &stale, &Err(StoreError::Conflict))?;
    let mut taken = begin(first, 1, CASE)?;
    taken.target = fort_core::runtime::SandboxName::new(format!("a{:018}", 3)).ctx(CASE)?;
    let taken = s.begin_generation(taken).await.map(|r| r.1.id);
    let pkey = Err(StoreError::Constraint("runtime_ops_pkey"));
    check_eq(CASE, "taken op id", &taken, &pkey)?;
    check_eq(CASE, "after refusals", &get(s, a, CASE).await?, first)?;
    check_eq(
        CASE,
        "open after refusals",
        &s.open_ops().await.ctx(CASE)?.len(),
        &1,
    )?;

    let (second, op2) = s.begin_generation(begin(first, 2, CASE)?).await.ctx(CASE)?;
    let two = Generation::FIRST.next();
    check_eq(CASE, "second generation", &second.generation, &two)?;
    check_eq(CASE, "second op generation", &op2.generation, &two)
}

async fn refresh_counts_changes<S: BundleRepo + ProbeRepo + AgentRepo>(s: &S) -> Outcome {
    const CASE: &str = "refresh_intent_hashes_counts_changes";
    let rows = agents(s, &["a", "b", "c"], CASE).await?;
    let [changed, same, removed] = rows.as_slice() else {
        return Err(Failure {
            case: CASE,
            detail: format!("expected three agents, got {}", rows.len()),
        });
    };
    let gone = get(s, removed, CASE).await?;
    s.transition(moved(&gone, AgentStatus::Deleted, T0 + 1))
        .await
        .ctx(CASE)?;
    let probe = probe_rows(s, 50, CASE).await?;
    let probe = probe.agents.values().next().cloned().ctx(CASE)?;
    let before_same = get(s, same, CASE).await?;
    let before_probe = get(s, &probe, CASE).await?;
    let before_gone = get(s, removed, CASE).await?;
    let updates = [
        (changed.id, hashes(40)),
        (same.id, before_same.hashes),
        (probe.id, hashes(41)),
        (removed.id, hashes(42)),
        (fort_core::AgentId::from_ulid(ulid(998)), hashes(43)),
    ];
    let n = s.refresh_intent_hashes(&updates).await.ctx(CASE)?;
    check_eq(CASE, "rows changed", &n, &1)?;
    let got = get(s, changed, CASE).await?.hashes;
    check_eq(CASE, "changed hashes", &got, &hashes(40))?;
    check_eq(
        CASE,
        "unchanged row",
        &get(s, same, CASE).await?,
        &before_same,
    )?;
    check_eq(
        CASE,
        "probe row",
        &get(s, &probe, CASE).await?,
        &before_probe,
    )?;
    check_eq(
        CASE,
        "deleted row",
        &get(s, removed, CASE).await?,
        &before_gone,
    )?;
    let again = s.refresh_intent_hashes(&updates).await.ctx(CASE)?;
    check_eq(CASE, "repeat changes nothing", &again, &0)
}
