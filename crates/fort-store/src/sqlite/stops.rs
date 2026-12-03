//! `StopRepo` over `stops` (design/03 §2.3, STP-002, STP-003, STP-005).

use async_trait::async_trait;
use fort_core::approval::{RefusalReason, StopReason, StopRecord, StopScope};
use fort_core::{ActorRef, AgentId, StopId};

use super::approvals::refuse;
use super::approvals::rows::{Tx, begin, commit, constraint, db_error, parse, ts, ts_opt};
use super::outbox;
use super::shells::SqliteStore;
use crate::error::StoreError;
use crate::repos::StopRepo;
use crate::types::{EngageRow, ReleaseUnit, StopUnit};

/// The agents a stop covers, by id, and the refusal cause it gives their rows.
async fn covered(
    tx: &mut Tx,
    org: &str,
    scope: StopScope,
) -> Result<(Vec<AgentId>, RefusalReason), StoreError> {
    match scope {
        StopScope::Agent(a) => Ok((vec![a], RefusalReason::AgentStopped)),
        StopScope::All => {
            let ids =
                sqlx::query_scalar!("SELECT id FROM agents WHERE org_id = ?1 ORDER BY id", org)
                    .fetch_all(&mut **tx)
                    .await
                    .map_err(db_error)?;
            let ids = ids.iter().map(|id| parse(id)).collect::<Result<_, _>>()?;
            Ok((ids, RefusalReason::GlobalStop))
        }
    }
}

/// Sets `agents.stopped` from the active stops (the column is a cache; `stops` is authoritative).
async fn refresh_stopped(tx: &mut Tx, agent: AgentId) -> Result<(), StoreError> {
    let id = agent.to_string();
    sqlx::query!(
        "UPDATE agents SET stopped = CASE WHEN EXISTS (
           SELECT 1 FROM stops s WHERE s.released_at IS NULL
           AND ((s.scope = 'agent' AND s.target = agents.id)
             OR (s.scope = 'all' AND s.org_id = agents.org_id))) THEN 1 ELSE 0 END
         WHERE id = ?1",
        id,
    )
    .execute(&mut **tx)
    .await
    .map_err(db_error)?;
    Ok(())
}

async fn engage_in(tx: &mut Tx, u: &StopUnit) -> Result<EngageRow, StoreError> {
    let s = &u.stop;
    let (id, org, scope, target) = (
        s.id.to_string(),
        u.org_id.as_str(),
        s.scope.as_str(),
        s.scope.target(),
    );
    let n = sqlx::query!(
        r#"SELECT
             (SELECT count(*) FROM stops WHERE org_id = ?2 AND scope = ?3 AND target = ?4
                AND released_at IS NULL) AS "active!: i64",
             (SELECT count(*) FROM stops WHERE id = ?1) AS "taken!: i64""#,
        id,
        org,
        scope,
        target,
    )
    .fetch_one(&mut **tx)
    .await
    .map_err(db_error)?;
    let checks: [(bool, &'static str); 3] = [
        (n.active == 0, "stops_one_active"),
        (
            s.released_at.is_none() && s.released_by.is_none(),
            "stops_released",
        ),
        (n.taken == 0, "stops_pkey"),
    ];
    if let Some((_, name)) = checks.into_iter().find(|(ok, _)| !ok) {
        return Err(StoreError::Constraint(name));
    }
    let (via, reason) = (s.via.as_str(), s.reason.as_ref().map(StopReason::as_str));
    let (at, by) = (s.stopped_at.as_millis(), s.stopped_by.as_str());
    sqlx::query!(
        "INSERT INTO stops (id, org_id, scope, target, via, reason, stopped_at, stopped_by)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
        id,
        org,
        scope,
        target,
        via,
        reason,
        at,
        by,
    )
    .execute(&mut **tx)
    .await
    .map_err(constraint("stops"))?;
    outbox::insert(tx, &u.outbox).await?;
    let (agents, cause) = covered(tx, org, s.scope).await?;
    let mut out = EngageRow::default();
    for agent in agents {
        refresh_stopped(tx, agent).await?;
        let row = refuse::refuse_agent(tx, agent, None, cause, s.stopped_at).await?;
        out.refused.extend(row.refused);
        out.revoked.extend(row.revoked);
    }
    Ok(out)
}

async fn release_in(tx: &mut Tx, u: &ReleaseUnit) -> Result<(), StoreError> {
    let id = u.stop_id.to_string();
    let row = sqlx::query!(
        "SELECT org_id, scope, target, released_at FROM stops WHERE id = ?1",
        id
    )
    .fetch_optional(&mut **tx)
    .await
    .map_err(db_error)?
    .ok_or(StoreError::NotFound)?;
    if row.released_at.is_some() {
        return Err(StoreError::Conflict);
    }
    let (at, by) = (u.released_at.as_millis(), u.released_by.as_str());
    sqlx::query!(
        "UPDATE stops SET released_at = ?1, released_by = ?2 WHERE id = ?3 AND released_at IS NULL",
        at,
        by,
        id,
    )
    .execute(&mut **tx)
    .await
    .map_err(db_error)?;
    let scope = StopScope::from_parts(&row.scope, &row.target).map_err(|_| StoreError::Corrupt)?;
    let (agents, _) = covered(tx, &row.org_id, scope).await?;
    for agent in agents {
        refresh_stopped(tx, agent).await?;
    }
    outbox::insert(tx, &u.outbox).await
}

#[async_trait]
impl StopRepo for SqliteStore {
    async fn engage(&self, u: &StopUnit) -> Result<EngageRow, StoreError> {
        let mut tx = begin(&self.state).await?;
        let row = engage_in(&mut tx, u).await?;
        commit(tx).await?;
        Ok(row)
    }

    async fn release(&self, u: &ReleaseUnit) -> Result<(), StoreError> {
        let mut tx = begin(&self.state).await?;
        release_in(&mut tx, u).await?;
        commit(tx).await
    }

    async fn load_active(&self) -> Result<Vec<StopRecord>, StoreError> {
        let rows = sqlx::query!(
            "SELECT id, scope, target, via, reason, stopped_at, stopped_by, released_at, released_by
             FROM stops WHERE released_at IS NULL ORDER BY id"
        )
        .fetch_all(self.state.reader())
        .await
        .map_err(db_error)?;
        rows.into_iter()
            .map(|r| {
                Ok(StopRecord {
                    id: parse(&r.id)?,
                    scope: StopScope::from_parts(&r.scope, &r.target)
                        .map_err(|_| StoreError::Corrupt)?,
                    stopped_by: ActorRef::new(r.stopped_by).map_err(|_| StoreError::Corrupt)?,
                    via: parse(&r.via)?,
                    // A stored reason is read like any other: sanitized, never refused (R52).
                    reason: r.reason.as_deref().and_then(StopReason::sanitized),
                    stopped_at: ts(r.stopped_at),
                    released_by: r
                        .released_by
                        .map(ActorRef::new)
                        .transpose()
                        .map_err(|_| StoreError::Corrupt)?,
                    released_at: ts_opt(r.released_at),
                })
            })
            .collect()
    }

    async fn exists(&self, id: StopId) -> Result<bool, StoreError> {
        let id = id.to_string();
        let row = sqlx::query_scalar!("SELECT COUNT(*) AS n FROM stops WHERE id = ?1", id)
            .fetch_one(self.state.reader())
            .await
            .map_err(db_error)?;
        Ok(row > 0)
    }
}
