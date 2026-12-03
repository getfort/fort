//! The write side of `AgentRepo` (design/06 §3.5, §3.6, §3.13): `transition` and
//! `begin_generation` are compare-and-swap on `(status, generation)`, and a move to `deleted`
//! finishes the removal (`deleted_at`, design/06 §6); `request_restart` sets the pending restart
//! and records its request. Each method is one transaction.

use fort_core::runtime::IntentHashes;
use fort_core::{AgentId, Generation, OrgId};

use super::agents::{PROBE, fetch};
use super::api_requests::insert_request;
use super::approvals::rows::{Tx, begin, commit, db_error, gen_col};
use super::pool::SqliteDb;
use super::runtime_ops::insert_op;
use crate::error::StoreError;
use crate::types::{
    AgentRecord, AgentStatus, AgentTransition, BeginGeneration, DeploymentRead, NewRuntimeOp,
    OpKind, RestartRequest, RestartWrite, RuntimeOp, TimestampMs,
};

/// `{mode, request_id}`, the shape `agents.rs` reads back.
fn restart_json(r: &RestartRequest) -> String {
    let v = serde_json::json!({
        "mode": r.mode.as_str(),
        "request_id": r.request_id.to_string(),
    });
    v.to_string()
}

/// After a CAS changed no row: `NotFound` for an unknown agent, else `Conflict`.
async fn moved_or_missing(tx: &mut Tx, id: AgentId) -> StoreError {
    match fetch(tx, id).await {
        Ok(Some(_)) => StoreError::Conflict,
        Ok(None) => StoreError::NotFound,
        Err(e) => e,
    }
}

/// `AgentRepo::transition`.
pub(super) async fn transition(
    db: &SqliteDb,
    t: AgentTransition,
) -> Result<AgentRecord, StoreError> {
    let (id, status, expected) = (
        t.id.to_string(),
        t.status.as_str(),
        t.expected_status.as_str(),
    );
    let expected_gen = t.expected_generation.map_or(0, gen_col);
    let (failures, window, retry) = (
        i64::from(t.failure_count),
        t.failure_window_start.map(TimestampMs::as_millis),
        t.next_attempt_at.map(TimestampMs::as_millis),
    );
    let restart = t.restart_request.as_ref().map(restart_json);
    let (restarts, now) = (i64::from(t.last_restart_count), t.now.as_millis());
    let stable = t.stable_restart_count.map(i64::from);
    let since = t.stable_since.map(TimestampMs::as_millis);
    let mut tx = begin(db).await?;
    // Owner decision 9 on #166: the request is replaced only while the agent still holds the one
    // the caller read, so a `request_restart` committed meanwhile is kept. The JSON is read here,
    // in the same transaction, not in SQL (ARC-016).
    let held = fetch(&mut tx, t.id).await?.ok_or(StoreError::NotFound)?;
    if t.read_deployment
        .is_some_and(|d| d != DeploymentRead::of(&held))
    {
        return Err(StoreError::Conflict);
    }
    let replace = held.restart_request.map(|r| r.request_id) == t.read_restart;
    let done = sqlx::query!(
        "UPDATE agents SET status = ?1, status_reason = ?2, failure_count = ?3,
           failure_window_start = ?4, next_attempt_at = ?5,
           restart_request_json = CASE WHEN ?14 THEN ?6 ELSE restart_request_json END,
           last_restart_count = ?7, updated_at = ?8, stable_restart_count = ?12,
           stable_since = ?13,
           deleted_at = CASE WHEN ?1 = 'deleted' THEN coalesce(deleted_at, ?8) ELSE deleted_at END
         WHERE id = ?9 AND status = ?10 AND generation = ?11",
        status,
        t.status_reason,
        failures,
        window,
        retry,
        restart,
        restarts,
        now,
        id,
        expected,
        expected_gen,
        stable,
        since,
        replace,
    )
    .execute(&mut *tx)
    .await
    .map_err(db_error)?;
    if done.rows_affected() != 1 {
        return Err(moved_or_missing(&mut tx, t.id).await);
    }
    let rec = fetch(&mut tx, t.id).await?.ok_or(StoreError::Corrupt)?;
    commit(tx).await?;
    Ok(rec)
}

/// `AgentRepo::request_restart`: the agent's `restart_request_json` alone and, with a key, its
/// request record, in one transaction. A missing or removed agent is `NotFound`. A pending
/// `Recreate` is never replaced by an in-place request: the recreate subsumes it.
pub(super) async fn request_restart(db: &SqliteDb, r: RestartWrite) -> Result<(), StoreError> {
    let (id, json) = (r.agent.to_string(), restart_json(&r.request));
    let mut tx = begin(db).await?;
    let current = fetch(&mut tx, r.agent)
        .await?
        .filter(|a| a.deleted_at.is_none())
        .ok_or(StoreError::NotFound)?;
    if !current
        .restart_request
        .as_ref()
        .is_some_and(|held| held.survives(&r.request))
    {
        let done = sqlx::query!(
            "UPDATE agents SET restart_request_json = ?1 WHERE id = ?2 AND deleted_at IS NULL",
            json,
            id,
        )
        .execute(&mut *tx)
        .await
        .map_err(db_error)?;
        if done.rows_affected() != 1 {
            return Err(StoreError::NotFound);
        }
    }
    if let Some(key) = &r.key {
        let org = OrgId::default();
        insert_request(&mut tx, &org, key, &r.result_json, r.at, r.since).await?;
    }
    commit(tx).await
}

/// `AgentRepo::begin_generation`: the next generation, `creating` and its `create_sandbox` op.
pub(super) async fn begin_generation(
    db: &SqliteDb,
    b: BeginGeneration,
) -> Result<(AgentRecord, RuntimeOp), StoreError> {
    let mut tx = begin(db).await?;
    let rec = fetch(&mut tx, b.id).await?.ok_or(StoreError::NotFound)?;
    // A removed agent never gets a new sandbox.
    let stale = rec.status != b.expected_status || rec.generation != b.expected_generation;
    if stale || rec.deleted_at.is_some() {
        return Err(StoreError::Conflict);
    }
    let next = match rec.generation {
        None => Generation::FIRST,
        Some(g) => g
            .next()
            .ok_or(StoreError::Constraint("agents_generation"))?,
    };
    let (id, now) = (b.id.to_string(), b.now.as_millis());
    let (next_col, status) = (gen_col(next), b.expected_status.as_str());
    let expected_gen = b.expected_generation.map_or(0, gen_col);
    let creating = AgentStatus::Creating.as_str();
    let done = sqlx::query!(
        "UPDATE agents SET generation = ?1, status = ?2, status_reason = '', updated_at = ?3,
           last_restart_count = 0, stable_restart_count = NULL, stable_since = NULL
         WHERE id = ?4 AND status = ?5 AND generation = ?6 AND deleted_at IS NULL",
        next_col,
        creating,
        now,
        id,
        status,
        expected_gen,
    )
    .execute(&mut *tx)
    .await
    .map_err(db_error)?;
    if done.rows_affected() != 1 {
        return Err(StoreError::Conflict);
    }
    let op = NewRuntimeOp {
        id: b.op,
        kind: OpKind::CreateSandbox,
        agent_id: Some(b.id),
        project_id: Some(rec.agent.project_id),
        generation: Some(next),
        target: b.target.as_str().to_owned(),
        payload_digest: b.payload_digest,
        now: b.now,
    };
    let op = insert_op(&mut tx, op).await?;
    let rec = fetch(&mut tx, b.id).await?.ok_or(StoreError::Corrupt)?;
    commit(tx).await?;
    Ok((rec, op))
}

/// `AgentRepo::refresh_intent_hashes`: live, non-probe rows whose hashes differ; returns how
/// many changed. `updated_at` is left alone (the method has no clock; the fake does the same).
pub(super) async fn refresh_intent_hashes(
    db: &SqliteDb,
    updates: &[(AgentId, IntentHashes)],
) -> Result<u32, StoreError> {
    let mut tx = begin(db).await?;
    let mut changed = 0u32;
    for (id, h) in updates {
        let (id, st, net) = (
            id.to_string(),
            h.static_hash.as_slice(),
            h.network_hash.as_slice(),
        );
        let done = sqlx::query!(
            "UPDATE agents SET intent_static_hash = ?1, intent_network_hash = ?2
             WHERE id = ?3 AND deleted_at IS NULL
               AND project_id NOT IN (SELECT id FROM projects WHERE name = ?4)
               AND (intent_static_hash <> ?1 OR intent_network_hash <> ?2)",
            st,
            net,
            id,
            PROBE,
        )
        .execute(&mut *tx)
        .await
        .map_err(db_error)?;
        let n = u32::try_from(done.rows_affected()).unwrap_or(u32::MAX);
        changed = changed.saturating_add(n);
    }
    commit(tx).await?;
    Ok(changed)
}
