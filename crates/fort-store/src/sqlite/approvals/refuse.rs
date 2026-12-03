//! Refusing approvals, revoking grants and expiring both, each conditional on the row's state
//! and each with the outbox fact the store itself adds (design/04 §2.3: on the agent's stream,
//! actor `system`; a failed challenge's `step_up_failed` names its challenger). Shared by `ApprovalRepo`, `GrantRepo` and `StopRepo`.

use fort_core::approval::{ChallengeState, RefusalReason, StepUpFailure};
use fort_core::ledger::payload::{
    ApprovalExpired, ApprovalRefused, EntryBody, GrantExpired, GrantRevoked,
};
use fort_core::ledger::{Actor, LedgerDraft, StreamRef};
use fort_core::{AgentId, ApprovalId, Generation, GrantId};
use sqlx::SqliteConnection;

use super::super::outbox;
use super::super::stepup::end_challenge;
use super::rows::{db_error, gen_col, parse};
use crate::error::StoreError;
use crate::types::{EngageRow, TimestampMs, step_up_cause};

fn on_agent(agent: AgentId, ts: TimestampMs, body: EntryBody) -> Result<LedgerDraft, StoreError> {
    LedgerDraft::new(
        StreamRef::Agent(agent).id(),
        ts,
        Actor::System {},
        None,
        body,
    )
    .map_err(|_| StoreError::Corrupt)
}

/// How a challenge of a refused approval fails.
fn failure_for(r: RefusalReason) -> StepUpFailure {
    match r {
        RefusalReason::AgentStopped | RefusalReason::GlobalStop => StepUpFailure::AgentStopped,
        _ => StepUpFailure::NotPending,
    }
}

/// Waiting challenges `ids` → failed with `r`'s failure, each with its `step_up_failed`.
async fn fail_challenges(
    conn: &mut SqliteConnection,
    ids: Vec<String>,
    r: RefusalReason,
    now: TimestampMs,
) -> Result<(), StoreError> {
    let f = failure_for(r);
    for id in ids {
        end_challenge(
            conn,
            &id,
            ChallengeState::Failed,
            Some(f),
            step_up_cause(f),
            now,
        )
        .await?;
    }
    Ok(())
}

/// A pending approval → `refused(r)` and its waiting challenges → failed, with
/// `approval_refused`; `false` (nothing written) when it is missing or not pending.
pub(in crate::sqlite) async fn refuse_approval(
    conn: &mut SqliteConnection,
    id: ApprovalId,
    r: RefusalReason,
    now: TimestampMs,
) -> Result<bool, StoreError> {
    let (key, cause, at) = (id.to_string(), r.as_str(), now.as_millis());
    let agent = sqlx::query_scalar!(
        "UPDATE approvals SET state = 'refused', refusal_reason = ?1, decided_at = ?2
         WHERE id = ?3 AND state = 'pending' RETURNING agent_id",
        cause,
        at,
        key,
    )
    .fetch_optional(&mut *conn)
    .await
    .map_err(db_error)?;
    let Some(agent) = agent else {
        return Ok(false);
    };
    let waiting = sqlx::query_scalar!(
        "SELECT id FROM step_up_challenges WHERE approval_id = ?1 AND state = 'waiting'
         ORDER BY id",
        key,
    )
    .fetch_all(&mut *conn)
    .await
    .map_err(db_error)?;
    fail_challenges(conn, waiting, r, now).await?;
    let body = EntryBody::ApprovalRefused(ApprovalRefused {
        approval_id: id,
        cause: r,
    });
    outbox::insert(conn, &[on_agent(parse(&agent)?, now, body)?]).await?;
    Ok(true)
}

/// An active grant → revoked(r), with `grant_revoked`; `false` (nothing written) when it is
/// missing or not active.
pub(in crate::sqlite) async fn revoke_grant(
    conn: &mut SqliteConnection,
    id: GrantId,
    r: RefusalReason,
    now: TimestampMs,
) -> Result<bool, StoreError> {
    let (key, cause) = (id.to_string(), r.as_str());
    let row = sqlx::query!(
        "UPDATE grants SET state = 'revoked', revoked_reason = ?1
         WHERE id = ?2 AND state = 'active' RETURNING agent_id, approval_id",
        cause,
        key,
    )
    .fetch_optional(&mut *conn)
    .await
    .map_err(db_error)?;
    let Some(row) = row else {
        return Ok(false);
    };
    let body = EntryBody::GrantRevoked(GrantRevoked {
        grant_id: id,
        approval_id: parse(&row.approval_id)?,
        cause: r,
    });
    outbox::insert(conn, &[on_agent(parse(&row.agent_id)?, now, body)?]).await?;
    Ok(true)
}

/// The agent's pending approvals → refused and its active grants → revoked, of generations
/// before `before` (or all), by id; then every challenge still waiting on those generations'
/// approvals (one already approved or expired, too) → failed (STP-005).
pub(in crate::sqlite) async fn refuse_agent(
    conn: &mut SqliteConnection,
    agent: AgentId,
    before: Option<Generation>,
    r: RefusalReason,
    now: TimestampMs,
) -> Result<EngageRow, StoreError> {
    let (key, before) = (agent.to_string(), before.map(gen_col));
    let approvals = sqlx::query_scalar!(
        "SELECT id FROM approvals WHERE agent_id = ?1 AND state = 'pending'
         AND (?2 IS NULL OR generation < ?2) ORDER BY id",
        key,
        before,
    )
    .fetch_all(&mut *conn)
    .await
    .map_err(db_error)?;
    let grants = sqlx::query_scalar!(
        "SELECT id FROM grants WHERE agent_id = ?1 AND state = 'active'
         AND (?2 IS NULL OR generation < ?2) ORDER BY id",
        key,
        before,
    )
    .fetch_all(&mut *conn)
    .await
    .map_err(db_error)?;
    let mut out = EngageRow::default();
    for id in approvals {
        let id = parse(&id)?;
        if refuse_approval(conn, id, r, now).await? {
            out.refused.push(id);
        }
    }
    for id in grants {
        let id = parse(&id)?;
        if revoke_grant(conn, id, r, now).await? {
            out.revoked.push(id);
        }
    }
    let waiting = sqlx::query_scalar!(
        "SELECT id FROM step_up_challenges WHERE state = 'waiting' AND approval_id IN (
           SELECT id FROM approvals WHERE agent_id = ?1 AND (?2 IS NULL OR generation < ?2))
         ORDER BY id",
        key,
        before,
    )
    .fetch_all(&mut *conn)
    .await
    .map_err(db_error)?;
    fail_challenges(conn, waiting, r, now).await?;
    Ok(out)
}

/// Up to `limit` pending approvals with `expires_at <= now` → `expired`, oldest first, each with
/// `approval_expired`.
pub(in crate::sqlite) async fn expire_approvals(
    conn: &mut SqliteConnection,
    now: TimestampMs,
    limit: u32,
) -> Result<Vec<ApprovalId>, StoreError> {
    let (at, limit) = (now.as_millis(), i64::from(limit));
    let due = sqlx::query!(
        "SELECT id, agent_id FROM approvals WHERE state = 'pending' AND expires_at <= ?1
         ORDER BY expires_at, id LIMIT ?2",
        at,
        limit,
    )
    .fetch_all(&mut *conn)
    .await
    .map_err(db_error)?;
    let mut out = Vec::with_capacity(due.len());
    for row in due {
        let done = sqlx::query!(
            "UPDATE approvals SET state = 'expired' WHERE id = ?1 AND state = 'pending'",
            row.id,
        )
        .execute(&mut *conn)
        .await
        .map_err(db_error)?;
        if done.rows_affected() != 1 {
            continue;
        }
        let id: ApprovalId = parse(&row.id)?;
        let body = EntryBody::ApprovalExpired(ApprovalExpired {
            approval_id: id,
            expired_at: now,
        });
        outbox::insert(conn, &[on_agent(parse(&row.agent_id)?, now, body)?]).await?;
        out.push(id);
    }
    Ok(out)
}

/// Up to `limit` active grants with `expires_at <= now` → `expired`, oldest first, each with
/// `grant_expired`.
pub(in crate::sqlite) async fn expire_grants(
    conn: &mut SqliteConnection,
    now: TimestampMs,
    limit: u32,
) -> Result<Vec<GrantId>, StoreError> {
    let (at, limit) = (now.as_millis(), i64::from(limit));
    let due = sqlx::query!(
        "SELECT id, agent_id, approval_id FROM grants WHERE state = 'active' AND expires_at <= ?1
         ORDER BY expires_at, id LIMIT ?2",
        at,
        limit,
    )
    .fetch_all(&mut *conn)
    .await
    .map_err(db_error)?;
    let mut out = Vec::with_capacity(due.len());
    for row in due {
        let done = sqlx::query!(
            "UPDATE grants SET state = 'expired' WHERE id = ?1 AND state = 'active'",
            row.id,
        )
        .execute(&mut *conn)
        .await
        .map_err(db_error)?;
        if done.rows_affected() != 1 {
            continue;
        }
        let id: GrantId = parse(&row.id)?;
        let body = EntryBody::GrantExpired(GrantExpired {
            grant_id: id,
            approval_id: parse(&row.approval_id)?,
        });
        outbox::insert(conn, &[on_agent(parse(&row.agent_id)?, now, body)?]).await?;
        out.push(id);
    }
    Ok(out)
}
