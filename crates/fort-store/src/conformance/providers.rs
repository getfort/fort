//! `ProviderRepo`: unique names per project, ✉ rows only with the change they record, a hard
//! delete, and (M10c) whole rows, creators, ops and a rotation's op issued and ended with the row
//! (`settle`'s other cases are in `provider_settle`).

use fort_core::provider::{
    CredentialMode, ProviderEnv, ProviderId, ProviderKind, ProviderName, ProviderParams,
    ProviderRecord, ProviderStatus,
};
use fort_core::{ActorRef, OrgId, ProjectId, TimestampMs};

use super::fixtures::{added, apply, bundle, draft, hashes, op, ulid};
pub use super::provider_settle::SettleStore;
use super::{Ctx, Failure, Outcome, check_eq};
use crate::error::StoreError;
use crate::repos::{BundleRepo, LedgerOutboxRepo, ProviderRepo, RuntimeOpRepo};
use crate::types::{
    BeginRotation, NewRuntimeOp, OpKind, OpOutcome, OpState, ProviderMeta, ProviderQuery,
    ProviderRow, Settle, Settled,
};

/// Runs every `ProviderRepo` case on a fresh store.
pub async fn run<S: SettleStore>(fresh: impl AsyncFn() -> S) -> Outcome {
    provider_rows(&fresh().await).await?;
    provider_writes(&fresh().await).await?;
    super::provider_settle::run(fresh).await
}

pub(super) fn record(
    n: u128,
    project: ProjectId,
    profile: &str,
) -> Result<ProviderRecord, Failure> {
    Ok(ProviderRecord {
        id: ProviderId::from_ulid(ulid(n)),
        project_id: project,
        name: ProviderName::new("anthropic").ctx(CASE)?,
        kind: ProviderKind::Anthropic,
        mode: CredentialMode::ApiKey,
        params: ProviderParams::Anthropic {
            auth: fort_core::provider::AnthropicAuth::XApiKey,
        },
        template_version: 1,
        profile_id: profile.to_owned(),
        profile_sha256: [3; 32],
        env: ProviderEnv::default(),
        status: ProviderStatus::Registering {},
    })
}

const CASE: &str = "provider_rows";

async fn rows(s: &impl LedgerOutboxRepo) -> Result<usize, Failure> {
    Ok(s.pending(500).await.ctx(CASE)?.len())
}

async fn provider_rows<S: ProviderRepo + BundleRepo + LedgerOutboxRepo>(s: &S) -> Outcome {
    let a = added(("proj", "worker"), hashes(1), CASE)?;
    let ids = apply(s, 1, bundle(1, CASE)?, None, vec![a], CASE).await?;
    let project = ids.values().next().map(|a| a.project_id).ctx(CASE)?;
    let q = ProviderQuery {
        org: OrgId::default(),
        project: Some(project),
        status: None,
    };
    let first = record(1, project, "fort-proj-anthropic")?;
    s.insert(&first, draft(CASE)?).await.ctx(CASE)?;
    let listed = ProviderRepo::list(s, q.clone()).await.ctx(CASE)?;
    check_eq(CASE, "listed", &listed, &vec![first.clone()])?;
    let before = rows(s).await?;
    let dup = record(2, project, "fort-proj-anthropic-2")?;
    let refused = s.insert(&dup, draft(CASE)?).await;
    check_eq(
        CASE,
        "same name",
        &refused,
        &Err(StoreError::Constraint("providers_name")),
    )?;
    check_eq(CASE, "outbox after the duplicate", &rows(s).await?, &before)?;
    status_and_delete(s, &first.id, q, before).await
}

/// A status change without a record writes no outbox row; delete is hard and once.
async fn status_and_delete<S: ProviderRepo + LedgerOutboxRepo>(
    s: &S,
    id: &ProviderId,
    q: ProviderQuery,
    before: usize,
) -> Outcome {
    ProviderRepo::set_status(s, id, ProviderStatus::Ready {}, None)
        .await
        .ctx(CASE)?;
    check_eq(
        CASE,
        "status change without a record",
        &rows(s).await?,
        &before,
    )?;
    let listed = ProviderRepo::list(s, q.clone()).await.ctx(CASE)?;
    let statuses: Vec<_> = listed.into_iter().map(|p| p.status).collect();
    check_eq(CASE, "status", &statuses, &vec![ProviderStatus::Ready {}])?;
    ProviderRepo::delete(s, id, draft(CASE)?).await.ctx(CASE)?;
    check_eq(
        CASE,
        "after delete",
        &ProviderRepo::list(s, q).await.ctx(CASE)?,
        &vec![],
    )?;
    let again = ProviderRepo::delete(s, id, draft(CASE)?).await;
    check_eq(CASE, "delete again", &again, &Err(StoreError::NotFound))
}

const WRITES: &str = "provider_writes";

fn vertex(n: u128, project: ProjectId, email: &str) -> Result<ProviderRecord, Failure> {
    Ok(ProviderRecord {
        name: ProviderName::new("vertex").ctx(WRITES)?,
        kind: ProviderKind::Vertex,
        mode: CredentialMode::GcpServiceAccount,
        params: ProviderParams::Vertex {
            project_id: "acme-123".to_owned(),
            regions: vec!["us-east5".to_owned()],
            client_email: email.to_owned(),
        },
        ..record(n, project, "fort-proj-vertex")?
    })
}

fn rotation_op(n: u64, project: ProjectId) -> Result<NewRuntimeOp, Failure> {
    Ok(NewRuntimeOp {
        id: op(n, WRITES)?,
        kind: OpKind::RotateProvider,
        agent_id: None,
        project_id: Some(project),
        generation: None,
        target: "vertex".to_owned(),
        payload_digest: [7; 32],
        now: TimestampMs::from_millis(2_000),
    })
}

/// The row of `name` in `project`, which must exist.
async fn row_of<S: ProviderRepo>(
    s: &S,
    project: ProjectId,
    name: &ProviderName,
) -> Result<ProviderRow, Failure> {
    s.get_by_name(&project, name).await.ctx(WRITES)?.ctx(WRITES)
}

/// `register` keeps its creator and op; `get_by_name` and `rows` read them back.
async fn provider_writes<S>(s: &S) -> Outcome
where
    S: ProviderRepo + BundleRepo + LedgerOutboxRepo + RuntimeOpRepo,
{
    let a = added(("proj", "worker"), hashes(1), WRITES)?;
    let ids = apply(s, 1, bundle(1, WRITES)?, None, vec![a], WRITES).await?;
    let project = ids.values().next().map(|a| a.project_id).ctx(WRITES)?;
    let p = vertex(1, project, "a@acme.iam")?;
    let by = ActorRef::new("principal:01HZX3K4M5N6P7Q8R9S0T1V2W3").ctx(WRITES)?;
    let meta = ProviderMeta {
        op: op(1, WRITES)?,
        created_by: by.clone(),
        at: TimestampMs::from_millis(1_000),
    };
    let before = rows(s).await?;
    s.register(&p, &meta, Some(draft(WRITES)?))
        .await
        .ctx(WRITES)?;
    check_eq(
        WRITES,
        "register writes its record",
        &rows(s).await?,
        &(before + 1),
    )?;
    let row = row_of(s, project, &p.name).await?;
    check_eq(WRITES, "record", &row.record, &p)?;
    let made = (row.created_by.clone(), row.op, row.created_at);
    check_eq(
        WRITES,
        "creator, op, time",
        &made,
        &(by.clone(), meta.op, meta.at),
    )?;
    let rotated = (row.rotated_at, row.rotated_by.clone());
    check_eq(WRITES, "never rotated", &rotated, &(None, None))?;
    let q = ProviderQuery {
        org: OrgId::default(),
        project: Some(project),
        status: None,
    };
    check_eq(WRITES, "rows", &s.rows(q).await.ctx(WRITES)?, &vec![row])?;
    let other = ProviderName::new("missing").ctx(WRITES)?;
    let none = s.get_by_name(&project, &other).await.ctx(WRITES)?;
    check_eq(WRITES, "get none", &none, &None)?;
    op_and_status(s, &p, project).await?;
    begin_rotation(s, &p, project).await?;
    record_rotation(s, &p, project, &by).await?;
    legacy_insert(s, project).await
}

/// `set_op` moves only the op; a degraded status keeps its recovery text.
async fn op_and_status<S: ProviderRepo>(s: &S, p: &ProviderRecord, project: ProjectId) -> Outcome {
    let at = TimestampMs::from_millis(1_500);
    s.set_op(&p.id, op(2, WRITES)?, at).await.ctx(WRITES)?;
    check_eq(
        WRITES,
        "set_op",
        &row_of(s, project, &p.name).await?.op,
        &op(2, WRITES)?,
    )?;
    let degraded = ProviderStatus::Degraded {
        recovery: "reconfigure_interrupted".to_owned(),
    };
    s.set_status(&p.id, degraded.clone(), None)
        .await
        .ctx(WRITES)?;
    let status = row_of(s, project, &p.name).await?.record.status;
    check_eq(WRITES, "degraded keeps its recovery", &status, &degraded)
}

/// `begin_rotation` moves the params, the row's op and the issued op together, or nothing.
async fn begin_rotation<S: ProviderRepo + RuntimeOpRepo>(
    s: &S,
    p: &ProviderRecord,
    project: ProjectId,
) -> Outcome {
    let new = vertex(1, project, "b@acme.iam")?.params;
    let begin = BeginRotation {
        id: p.id,
        params: new.clone(),
        op: rotation_op(3, project)?,
    };
    s.begin_rotation(begin.clone()).await.ctx(WRITES)?;
    let row = row_of(s, project, &p.name).await?;
    check_eq(
        WRITES,
        "new params and op",
        &(row.record.params, row.op),
        &(new.clone(), begin.op.id),
    )?;
    let issued = RuntimeOpRepo::get(s, begin.op.id)
        .await
        .ctx(WRITES)?
        .ctx(WRITES)?;
    check_eq(WRITES, "op issued", &issued.state, &OpState::Issued)?;
    let again = BeginRotation {
        params: vertex(1, project, "c@acme.iam")?.params,
        ..begin
    };
    let refused = s.begin_rotation(again).await;
    let pkey = Err(StoreError::Constraint("runtime_ops_pkey"));
    check_eq(WRITES, "op issued twice", &refused, &pkey)?;
    let params = row_of(s, project, &p.name).await?.record.params;
    check_eq(WRITES, "params unchanged by the refusal", &params, &new)
}

/// `settle` with `Rotated` ends the op with the row and its record, or writes nothing.
async fn record_rotation<S: ProviderRepo + LedgerOutboxRepo + RuntimeOpRepo>(
    s: &S,
    p: &ProviderRecord,
    project: ProjectId,
    by: &ActorRef,
) -> Outcome {
    let at = TimestampMs::from_millis(3_000);
    let done = Settle {
        id: p.id,
        to: Settled::Rotated { by: by.clone() },
        op: Some((op(3, WRITES)?, OpOutcome::Succeeded)),
        rec: Some(draft(WRITES)?),
        request: None,
        at,
    };
    let before = rows(s).await?;
    s.settle(done.clone()).await.ctx(WRITES)?;
    check_eq(WRITES, "provider_rotated", &rows(s).await?, &(before + 1))?;
    let row = row_of(s, project, &p.name).await?;
    check_eq(
        WRITES,
        "ready again",
        &row.record.status,
        &ProviderStatus::Ready {},
    )?;
    let rotated = (row.rotated_at, row.rotated_by);
    check_eq(WRITES, "rotated", &rotated, &(Some(at), Some(by.clone())))?;
    let ended = RuntimeOpRepo::get(s, op(3, WRITES)?)
        .await
        .ctx(WRITES)?
        .ctx(WRITES)?;
    check_eq(WRITES, "op ended", &ended.state, &OpState::Succeeded)?;
    let twice = s.settle(done.clone()).await;
    check_eq(WRITES, "ended op", &twice, &Err(StoreError::Conflict))?;
    let unknown = Settle {
        op: Some((op(9, WRITES)?, OpOutcome::Succeeded)),
        ..done
    };
    let missing = s.settle(unknown).await;
    check_eq(WRITES, "unknown op", &missing, &Err(StoreError::NotFound))?;
    check_eq(
        WRITES,
        "refusals write nothing",
        &rows(s).await?,
        &(before + 1),
    )
}

/// `insert` is `register` by fortd at the record's time.
async fn legacy_insert<S: ProviderRepo>(s: &S, project: ProjectId) -> Outcome {
    let p = ProviderRecord {
        name: ProviderName::new("openai").ctx(WRITES)?,
        kind: ProviderKind::Openai,
        params: ProviderParams::Openai {},
        ..record(5, project, "fort-proj-openai")?
    };
    s.insert(&p, draft(WRITES)?).await.ctx(WRITES)?;
    let created_by = row_of(s, project, &p.name).await?.created_by;
    check_eq(WRITES, "fortd created it", &created_by, &ActorRef::system())
}
