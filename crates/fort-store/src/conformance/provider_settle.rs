//! `ProviderRepo::settle` (M10c C1): a provider write's last transaction completes its own
//! pending request record with the row change, the op's end and the ledger row, and a record
//! another request owns refuses the whole transaction.

use fort_core::ProjectId;
use fort_core::provider::{ProviderRecord, ProviderStatus};

use super::fixtures::{T0, added, apply, at, bundle, draft, hashes, op};
use super::providers::record;
use super::{Ctx, Failure, Outcome, check_eq};
use crate::error::StoreError;
use crate::repos::{ApiRequestRepo, BundleRepo, LedgerOutboxRepo, ProviderRepo, RuntimeOpRepo};
use crate::types::{
    NewRuntimeOp, OpKind, OpOutcome, OpState, PENDING, ProviderMeta, RequestDone, RequestKey,
    Reserve, Settle, Settled,
};

/// What the cases need: providers, their ops, the outbox and the request records.
pub trait SettleStore:
    ProviderRepo + BundleRepo + LedgerOutboxRepo + RuntimeOpRepo + ApiRequestRepo
{
}
impl<T> SettleStore for T where
    T: ProviderRepo + BundleRepo + LedgerOutboxRepo + RuntimeOpRepo + ApiRequestRepo
{
}

/// Runs every case, each on a fresh store.
pub(super) async fn run<S: SettleStore>(fresh: impl AsyncFn() -> S) -> Outcome {
    status_completes_request(&fresh().await).await?;
    deleted_ends_op(&fresh().await).await?;
    other_request_writes_nothing(&fresh().await).await
}

const CASE: &str = "provider_settle";
const METHOD: &str = "fort.v1.ProviderService/RegisterProvider";

fn key(n: u64, fp: u8) -> Result<RequestKey, Failure> {
    Ok(RequestKey {
        request_id: op(n, CASE)?,
        method: METHOD,
        fingerprint: [fp; 32],
        key_id: "sha256".to_owned(),
    })
}

fn new_op(n: u64, project: ProjectId) -> Result<NewRuntimeOp, Failure> {
    Ok(NewRuntimeOp {
        id: op(n, CASE)?,
        kind: OpKind::RegisterProvider,
        agent_id: None,
        project_id: Some(project),
        generation: None,
        target: "anthropic".to_owned(),
        payload_digest: [7; 32],
        now: at(T0),
    })
}

async fn outbox(s: &impl LedgerOutboxRepo) -> Result<usize, Failure> {
    Ok(s.pending(500).await.ctx(CASE)?.len())
}

/// A registering provider with op 1 issued and request 50 reserved with fingerprint 1.
async fn setup<S: SettleStore>(s: &S) -> Result<ProviderRecord, Failure> {
    let a = added(("proj", "worker"), hashes(1), CASE)?;
    let ids = apply(s, 1, bundle(1, CASE)?, None, vec![a], CASE).await?;
    let project = ids.values().next().map(|a| a.project_id).ctx(CASE)?;
    let p = record(1, project, "fort-proj-anthropic")?;
    let meta = ProviderMeta {
        op: op(1, CASE)?,
        created_by: fort_core::ActorRef::system(),
        at: at(T0),
    };
    s.register(&p, &meta, Some(draft(CASE)?)).await.ctx(CASE)?;
    RuntimeOpRepo::issue(s, new_op(1, project)?)
        .await
        .ctx(CASE)?;
    let reserved = s.reserve(&key(50, 1)?, at(T0), at(0)).await.ctx(CASE)?;
    check_eq(CASE, "reserved", &reserved, &Reserve::Reserved)?;
    Ok(p)
}

fn settle(p: &ProviderRecord, to: Settled, fp: u8) -> Result<Settle, Failure> {
    Ok(Settle {
        id: p.id,
        to,
        op: Some((op(1, CASE)?, OpOutcome::Succeeded)),
        rec: Some(draft(CASE)?),
        request: Some(RequestDone {
            key: key(50, fp)?,
            result_json: r#"{"name":"anthropic"}"#.to_owned(),
            since: at(0),
        }),
        at: at(T0 + 1),
    })
}

async fn op_state<S: RuntimeOpRepo>(s: &S) -> Result<OpState, Failure> {
    let op = RuntimeOpRepo::get(s, op(1, CASE)?).await.ctx(CASE)?;
    Ok(op.ctx(CASE)?.state)
}

async fn result_of<S: ApiRequestRepo>(s: &S) -> Result<String, Failure> {
    let row = ApiRequestRepo::get(s, &op(50, CASE)?, at(0)).await;
    Ok(row.ctx(CASE)?.ctx(CASE)?.result_json)
}

/// `Status(Ready)` with a request: the row, the op, the record and the pending row together.
async fn status_completes_request<S: SettleStore>(s: &S) -> Outcome {
    let p = setup(s).await?;
    let before = outbox(s).await?;
    let to = Settled::Status(ProviderStatus::Ready {});
    s.settle(settle(&p, to, 1)?).await.ctx(CASE)?;
    let row = s.get_by_name(&p.project_id, &p.name).await.ctx(CASE)?;
    let status = row.ctx(CASE)?.record.status;
    check_eq(CASE, "ready", &status, &ProviderStatus::Ready {})?;
    check_eq(CASE, "op ended", &op_state(s).await?, &OpState::Succeeded)?;
    check_eq(CASE, "record", &outbox(s).await?, &(before + 1))?;
    let result = result_of(s).await?;
    check_eq(
        CASE,
        "request completed",
        &result.as_str(),
        &r#"{"name":"anthropic"}"#,
    )
}

/// `Deleted` removes the row and ends its op.
async fn deleted_ends_op<S: SettleStore>(s: &S) -> Outcome {
    let p = setup(s).await?;
    s.settle(settle(&p, Settled::Deleted, 1)?).await.ctx(CASE)?;
    let row = s.get_by_name(&p.project_id, &p.name).await.ctx(CASE)?;
    check_eq(CASE, "row deleted", &row, &None)?;
    check_eq(CASE, "op ended", &op_state(s).await?, &OpState::Succeeded)
}

/// A record of the id owned by another fingerprint refuses the transaction: nothing is written.
async fn other_request_writes_nothing<S: SettleStore>(s: &S) -> Outcome {
    let p = setup(s).await?;
    let before = outbox(s).await?;
    let to = Settled::Status(ProviderStatus::Ready {});
    let refused = s.settle(settle(&p, to, 2)?).await;
    let constraint = Err(StoreError::Constraint("api_requests"));
    check_eq(CASE, "another's record", &refused, &constraint)?;
    let row = s.get_by_name(&p.project_id, &p.name).await.ctx(CASE)?;
    let status = row.ctx(CASE)?.record.status;
    check_eq(
        CASE,
        "row unchanged",
        &status,
        &ProviderStatus::Registering {},
    )?;
    check_eq(CASE, "op still open", &op_state(s).await?, &OpState::Issued)?;
    check_eq(CASE, "no record", &outbox(s).await?, &before)?;
    check_eq(
        CASE,
        "still pending",
        &result_of(s).await?.as_str(),
        &PENDING,
    )
}
