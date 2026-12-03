//! `ApiRequestRepo`'s reserve, finish and abandon (owner decision 1 on #166), and
//! `AgentRepo::request_restart`, which writes the restart request and its record together
//! (API-007). Only an unexpired row of an id is ever kept; nothing overwrites one.

use fort_core::AgentRef;
use fort_core::runtime::OpId;

use super::agents::moved;
use super::fixtures::{T0, added, apply, at, bundle, hashes, op, ulid};
use super::{Ctx, Failure, Outcome, check_eq};
use crate::error::StoreError;
use crate::repos::{AgentRepo, ApiRequestRepo, BundleRepo};
use crate::types::{
    AgentRecord, AgentStatus, ApiRequest, PENDING, RequestKey, Reserve, RestartMode,
    RestartRequest, RestartWrite,
};

/// What the suite needs: the records, and agents for `request_restart`.
pub trait RequestStore: ApiRequestRepo + AgentRepo + BundleRepo {}
impl<T: ApiRequestRepo + AgentRepo + BundleRepo> RequestStore for T {}

/// Runs every case, each on a fresh store.
pub async fn run<S: RequestStore>(fresh: impl AsyncFn() -> S) -> Outcome {
    reserve_then_finish(&fresh().await).await?;
    reserve_existing(&fresh().await).await?;
    finish_inserts_when_missing(&fresh().await).await?;
    finish_other_row_conflicts(&fresh().await).await?;
    finish_replaces_expired(&fresh().await).await?;
    abandon_own_pending_only(&fresh().await).await?;
    restart_records_in_one_transaction(&fresh().await).await
}

const METHOD: &str = "fort.v1.AgentService/StopAgent";
const CONSTRAINT: Result<(), StoreError> = Err(StoreError::Constraint("api_requests"));

/// Request `n` of [`METHOD`], fingerprint `[fp; 32]`, key `sha256`.
fn key(n: u64, fp: u8, case: &'static str) -> Result<RequestKey, Failure> {
    Ok(RequestKey {
        request_id: op(n, case)?,
        method: METHOD,
        fingerprint: [fp; 32],
        key_id: "sha256".to_owned(),
    })
}

/// The row of `id` as `get` sees it, nothing expired.
async fn row<S: ApiRequestRepo>(
    s: &S,
    id: &OpId,
    case: &'static str,
) -> Result<Option<ApiRequest>, Failure> {
    ApiRequestRepo::get(s, id, at(0)).await.ctx(case)
}

/// The row `k` leaves with `result_json` at `created`.
fn want(k: &RequestKey, result_json: &str, created: i64) -> ApiRequest {
    ApiRequest {
        request_id: k.request_id,
        method: k.method.to_owned(),
        fingerprint: k.fingerprint,
        key_id: k.key_id.clone(),
        result_json: result_json.to_owned(),
        created_at: at(created),
    }
}

async fn reserve_then_finish<S: RequestStore>(s: &S) -> Outcome {
    // contract: API-007
    const CASE: &str = "conformance_api_request_reserve_then_finish";
    let k = key(1, 1, CASE)?;
    let got = s.reserve(&k, at(T0), at(0)).await.ctx(CASE)?;
    check_eq(CASE, "reserve", &got, &Reserve::Reserved)?;
    let pending = row(s, &k.request_id, CASE).await?.ctx(CASE)?;
    check_eq(CASE, "pending row", &pending, &want(&k, PENDING, T0))?;
    check_eq(CASE, "is_pending", &pending.is_pending(), &true)?;
    s.finish(&k, r#"{"stop_id":"s1"}"#, at(T0 + 5), at(0))
        .await
        .ctx(CASE)?;
    let done = row(s, &k.request_id, CASE).await?.ctx(CASE)?;
    // The row keeps its reservation time: its 24 h run from the first call.
    check_eq(
        CASE,
        "finished row",
        &done,
        &want(&k, r#"{"stop_id":"s1"}"#, T0),
    )?;
    check_eq(CASE, "no longer pending", &done.is_pending(), &false)?;
    // Our own finished row takes a new answer (a replacement stop's id), keeping its time.
    s.finish(&k, r#"{"stop_id":"s2"}"#, at(T0 + 6), at(0))
        .await
        .ctx(CASE)?;
    let kept = row(s, &k.request_id, CASE).await?;
    check_eq(
        CASE,
        "refinished",
        &kept,
        &Some(want(&k, r#"{"stop_id":"s2"}"#, T0)),
    )
}

async fn reserve_existing<S: RequestStore>(s: &S) -> Outcome {
    // contract: API-007
    const CASE: &str = "conformance_api_request_reserve_existing";
    let k = key(1, 1, CASE)?;
    s.reserve(&k, at(T0), at(0)).await.ctx(CASE)?;
    let pending = want(&k, PENDING, T0);
    // The same key, another payload, another method: the unexpired row comes back unchanged.
    let other = key(1, 2, CASE)?;
    let restart = RequestKey {
        method: "fort.v1.AgentService/RestartAgent",
        ..k.clone()
    };
    for (what, k) in [("same", &k), ("payload", &other), ("method", &restart)] {
        let got = s.reserve(k, at(T0 + 1), at(T0)).await.ctx(CASE)?;
        check_eq(CASE, what, &got, &Reserve::Existing(pending.clone()))?;
    }
    s.finish(&k, "{}", at(T0 + 2), at(0)).await.ctx(CASE)?;
    let got = s.reserve(&other, at(T0 + 3), at(T0)).await.ctx(CASE)?;
    let done = Reserve::Existing(want(&k, "{}", T0));
    check_eq(CASE, "finished row", &got, &done)?;
    // Once expired (committed before `since`), the row is replaced by the new reservation.
    let got = s.reserve(&other, at(T0 + 10), at(T0 + 1)).await.ctx(CASE)?;
    check_eq(CASE, "expired", &got, &Reserve::Reserved)?;
    let now = row(s, &k.request_id, CASE).await?;
    check_eq(
        CASE,
        "replaced",
        &now,
        &Some(want(&other, PENDING, T0 + 10)),
    )
}

async fn finish_inserts_when_missing<S: RequestStore>(s: &S) -> Outcome {
    // contract: API-007
    const CASE: &str = "conformance_api_request_finish_inserts_when_missing";
    let k = key(3, 3, CASE)?;
    // The backlog writer after an outage: no reservation was ever made.
    s.finish(&k, r#"{"persisted":true}"#, at(T0 + 4), at(0))
        .await
        .ctx(CASE)?;
    let got = row(s, &k.request_id, CASE).await?;
    let inserted = want(&k, r#"{"persisted":true}"#, T0 + 4);
    check_eq(CASE, "inserted", &got, &Some(inserted))
}

async fn finish_other_row_conflicts<S: RequestStore>(s: &S) -> Outcome {
    // contract: API-007
    const CASE: &str = "conformance_api_request_finish_other_row_conflicts";
    let k = key(4, 4, CASE)?;
    s.reserve(&k, at(T0), at(0)).await.ctx(CASE)?;
    let pending = Some(want(&k, PENDING, T0));
    let payload = key(4, 5, CASE)?;
    let method = RequestKey {
        method: "fort.v1.AgentService/StopAll",
        ..k.clone()
    };
    let key_id = RequestKey {
        key_id: "kek-2".to_owned(),
        ..k.clone()
    };
    for (what, other) in [("payload", payload), ("method", method), ("key", key_id)] {
        let got = s.finish(&other, "{}", at(T0 + 1), at(0)).await;
        check_eq(CASE, what, &got, &CONSTRAINT)?;
        check_eq(
            CASE,
            "untouched",
            &row(s, &k.request_id, CASE).await?,
            &pending,
        )?;
    }
    Ok(())
}

async fn finish_replaces_expired<S: RequestStore>(s: &S) -> Outcome {
    // contract: API-007
    const CASE: &str = "conformance_api_request_finish_replaces_expired";
    let old = key(5, 5, CASE)?;
    s.finish(&old, r#"{"n":1}"#, at(T0), at(0))
        .await
        .ctx(CASE)?;
    // Expired but not yet purged: another payload's answer replaces it.
    let new = key(5, 6, CASE)?;
    s.finish(&new, r#"{"n":2}"#, at(T0 + 10), at(T0 + 1))
        .await
        .ctx(CASE)?;
    let got = ApiRequestRepo::get(s, &new.request_id, at(T0 + 1))
        .await
        .ctx(CASE)?;
    check_eq(
        CASE,
        "new answer",
        &got,
        &Some(want(&new, r#"{"n":2}"#, T0 + 10)),
    )
}

async fn abandon_own_pending_only<S: RequestStore>(s: &S) -> Outcome {
    // contract: API-007
    const CASE: &str = "conformance_api_request_abandon_own_pending_only";
    let k = key(6, 6, CASE)?;
    s.reserve(&k, at(T0), at(0)).await.ctx(CASE)?;
    let pending = Some(want(&k, PENDING, T0));
    let payload = key(6, 7, CASE)?;
    let key_id = RequestKey {
        key_id: "kek-2".to_owned(),
        ..k.clone()
    };
    for (what, other) in [("payload", payload), ("key", key_id)] {
        s.abandon(&other).await.ctx(CASE)?;
        check_eq(CASE, what, &row(s, &k.request_id, CASE).await?, &pending)?;
    }
    s.abandon(&k).await.ctx(CASE)?;
    check_eq(
        CASE,
        "abandoned",
        &row(s, &k.request_id, CASE).await?,
        &None,
    )?;
    // A finished row is never abandoned; an id with no row is a no-op.
    s.finish(&k, "{}", at(T0 + 1), at(0)).await.ctx(CASE)?;
    s.abandon(&k).await.ctx(CASE)?;
    let done = Some(want(&k, "{}", T0 + 1));
    check_eq(
        CASE,
        "finished kept",
        &row(s, &k.request_id, CASE).await?,
        &done,
    )?;
    s.abandon(&key(99, 1, CASE)?).await.ctx(CASE)
}

/// Agent `proj/worker`, as the apply created it.
async fn worker<S: RequestStore>(s: &S, case: &'static str) -> Result<AgentRecord, Failure> {
    let declared = vec![added(("proj", "worker"), hashes(1), case)?];
    let ids = apply(s, 1, bundle(1, case)?, None, declared, case).await?;
    let a: AgentRef = ids.into_values().next().ctx(case)?;
    AgentRepo::get(s, a.id).await.ctx(case)?.ctx(case)
}

/// A restart of `agent` as request `n`, recorded with `key` at `T0 + 1`.
fn restart(
    agent: &AgentRecord,
    n: u64,
    key: Option<RequestKey>,
    case: &'static str,
) -> Result<RestartWrite, Failure> {
    Ok(RestartWrite {
        agent: agent.agent.id,
        request: RestartRequest {
            mode: RestartMode::Recreate,
            request_id: op(n, case)?,
        },
        key,
        result_json: r#"{"agent":"worker"}"#.to_owned(),
        at: at(T0 + 1),
        since: at(0),
    })
}

const RESTART: &str = "conformance_api_request_restart_records_in_one_transaction";

async fn restart_records_in_one_transaction<S: RequestStore>(s: &S) -> Outcome {
    // contract: API-007
    const CASE: &str = RESTART;
    let before = worker(s, CASE).await?;
    let id = before.agent.id;
    let k = RequestKey {
        method: "fort.v1.AgentService/RestartAgent",
        ..key(7, 7, CASE)?
    };
    let w = restart(&before, 7, Some(k.clone()), CASE)?;
    s.request_restart(w.clone()).await.ctx(CASE)?;
    // The column only: counters, status, generation and the rest are as read.
    let mut after = before.clone();
    after.restart_request = Some(w.request);
    let got = AgentRepo::get(s, id).await.ctx(CASE)?;
    check_eq(CASE, "agent", &got, &Some(after.clone()))?;
    let recorded = Some(want(&k, r#"{"agent":"worker"}"#, T0 + 1));
    check_eq(
        CASE,
        "record",
        &row(s, &k.request_id, CASE).await?,
        &recorded,
    )?;

    // An unexpired record of the id refuses the write: the column is not written either.
    let taken = key(8, 8, CASE)?;
    s.reserve(&taken, at(T0), at(0)).await.ctx(CASE)?;
    let got = s
        .request_restart(restart(&before, 8, Some(taken), CASE)?)
        .await;
    check_eq(CASE, "taken id", &got, &CONSTRAINT)?;
    let got = AgentRepo::get(s, id).await.ctx(CASE)?;
    check_eq(CASE, "agent after refusal", &got, &Some(after.clone()))?;

    // Without a key, the column alone.
    let w = restart(&before, 9, None, CASE)?;
    s.request_restart(w.clone()).await.ctx(CASE)?;
    after.restart_request = Some(w.request);
    let got = AgentRepo::get(s, id).await.ctx(CASE)?;
    check_eq(CASE, "keyless", &got, &Some(after.clone()))?;
    check_eq(
        CASE,
        "keyless record",
        &row(s, &op(9, CASE)?, CASE).await?,
        &None,
    )?;

    restart_not_found(s, &after).await
}

/// An unknown agent, and a removed one: `NotFound`, no record.
async fn restart_not_found<S: RequestStore>(s: &S, after: &AgentRecord) -> Outcome {
    const CASE: &str = RESTART;
    let id = after.agent.id;
    let mut unknown = restart(after, 10, Some(key(10, 1, CASE)?), CASE)?;
    unknown.agent = fort_core::AgentId::from_ulid(ulid(999));
    let got = s.request_restart(unknown).await;
    check_eq(CASE, "unknown agent", &got, &Err(StoreError::NotFound))?;
    check_eq(
        CASE,
        "no record",
        &row(s, &op(10, CASE)?, CASE).await?,
        &None,
    )?;
    let gone = s
        .transition(moved(after, AgentStatus::Deleted, T0 + 2))
        .await
        .ctx(CASE)?;
    let removed = restart(&gone, 11, Some(key(11, 1, CASE)?), CASE)?;
    let got = s.request_restart(removed).await;
    check_eq(CASE, "removed agent", &got, &Err(StoreError::NotFound))?;
    check_eq(
        CASE,
        "no record",
        &row(s, &op(11, CASE)?, CASE).await?,
        &None,
    )?;
    let got = AgentRepo::get(s, id).await.ctx(CASE)?;
    check_eq(CASE, "removed agent kept", &got, &Some(gone))
}
