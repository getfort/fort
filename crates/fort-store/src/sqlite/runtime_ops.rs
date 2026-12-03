//! `RuntimeOpRepo`: the op journal (RTM-002, RTM-006; design/06 §3.11). An id is issued once,
//! only an `issued` op counts attempts or ends, and only final ops are purged.

use async_trait::async_trait;
use fort_core::OrgId;
use fort_core::runtime::OpId;
use sqlx::SqliteConnection;

use super::approvals::rows::{
    begin, bytes32, commit, constraint, db_error, gen_col, generation, parse, parse_opt, ts, uint,
};
use super::projects::Res;
use super::shells::SqliteStore;
use crate::error::StoreError;
use crate::repos::RuntimeOpRepo;
use crate::types::{NewRuntimeOp, OpKind, OpOutcome, OpState, RuntimeOp, TimestampMs};

/// One `runtime_ops` row.
struct RuntimeOpRow {
    id: String,
    org_id: String,
    kind: String,
    agent_id: Option<String>,
    project_id: Option<String>,
    generation: Option<i64>,
    target: String,
    payload_digest: Vec<u8>,
    state: String,
    attempts: i64,
    last_error: String,
    created_at: i64,
    updated_at: i64,
}

impl TryFrom<RuntimeOpRow> for RuntimeOp {
    type Error = StoreError;

    fn try_from(r: RuntimeOpRow) -> Result<Self, StoreError> {
        Ok(Self {
            id: parse(&r.id)?,
            org_id: OrgId::new(r.org_id).map_err(|_| StoreError::Corrupt)?,
            kind: OpKind::parse(&r.kind).ok_or(StoreError::Corrupt)?,
            agent_id: parse_opt(r.agent_id.as_deref())?,
            project_id: parse_opt(r.project_id.as_deref())?,
            generation: r.generation.map(generation).transpose()?,
            target: r.target,
            payload_digest: bytes32(&r.payload_digest)?,
            state: OpState::parse(&r.state).ok_or(StoreError::Corrupt)?,
            attempts: uint(r.attempts)?,
            last_error: r.last_error,
            created_at: ts(r.created_at),
            updated_at: ts(r.updated_at),
        })
    }
}

/// The op `id`, read on `conn`.
pub(super) async fn fetch(
    conn: &mut SqliteConnection,
    id: &str,
) -> Result<Option<RuntimeOp>, StoreError> {
    let row = sqlx::query_as!(
        RuntimeOpRow,
        "SELECT id, org_id, kind, agent_id, project_id, generation, target, payload_digest, state,
           attempts, last_error, created_at, updated_at
         FROM runtime_ops WHERE id = ?1",
        id,
    )
    .fetch_optional(conn)
    .await
    .map_err(db_error)?;
    row.map(RuntimeOp::try_from).transpose()
}

async fn exists(conn: &mut SqliteConnection, id: &str) -> Result<bool, StoreError> {
    let row = sqlx::query_scalar!("SELECT 1 AS found FROM runtime_ops WHERE id = ?1", id)
        .fetch_optional(conn)
        .await
        .map_err(db_error)?;
    Ok(row.is_some())
}

/// Why a move of an `issued` op changed no row: `Conflict` when the op exists (it is final),
/// else `NotFound`.
pub(super) async fn missing_or_final(conn: &mut SqliteConnection, id: &str) -> StoreError {
    match exists(conn, id).await {
        Ok(true) => StoreError::Conflict,
        Ok(false) => StoreError::NotFound,
        Err(e) => e,
    }
}

/// Inserts `op` as `issued` inside the caller's transaction. Its org is its agent's, else its
/// project's, else `default` (`NewRuntimeOp` carries none). The fake's checks, in its order.
pub(super) async fn insert_op(
    conn: &mut SqliteConnection,
    op: NewRuntimeOp,
) -> Result<RuntimeOp, StoreError> {
    let (agent, project) = (
        op.agent_id.map(|a| a.to_string()),
        op.project_id.map(|p| p.to_string()),
    );
    let orgs = sqlx::query!(
        "SELECT (SELECT org_id FROM agents WHERE id = ?1) AS agent_org,
           (SELECT org_id FROM projects WHERE id = ?2) AS project_org",
        agent,
        project,
    )
    .fetch_one(&mut *conn)
    .await
    .map_err(db_error)?;
    let (agent_org, project_org) = (orgs.agent_org, orgs.project_org);
    if agent.is_some() && agent_org.is_none() {
        return Err(StoreError::Constraint("runtime_ops_agent"));
    }
    if project.is_some() && project_org.is_none() {
        return Err(StoreError::Constraint("runtime_ops_project"));
    }
    let id = op.id.to_string();
    if exists(conn, &id).await? {
        return Err(StoreError::Constraint("runtime_ops_pkey"));
    }
    let default = || OrgId::default().as_str().to_owned();
    let org = agent_org.or(project_org).unwrap_or_else(default);
    let (kind, generation) = (op.kind.as_str(), op.generation.map(gen_col));
    let (digest, now) = (op.payload_digest.as_slice(), op.now.as_millis());
    sqlx::query!(
        "INSERT INTO runtime_ops (id, org_id, kind, agent_id, project_id, generation, target,
           payload_digest, state, attempts, last_error, created_at, updated_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, 'issued', 0, '', ?9, ?9)",
        id,
        org,
        kind,
        agent,
        project,
        generation,
        op.target,
        digest,
        now,
    )
    .execute(&mut *conn)
    .await
    .map_err(constraint("runtime_ops"))?;
    fetch(conn, &id).await?.ok_or(StoreError::Corrupt)
}

/// Ends the `issued` op `id` inside the caller's transaction (`Conflict` when it is final,
/// `NotFound` when there is none).
pub(super) async fn finish_op(
    conn: &mut SqliteConnection,
    id: OpId,
    o: OpOutcome,
    now: TimestampMs,
) -> Result<(), StoreError> {
    super::runtime_stop::guard_finish(conn, id).await?;
    let id = id.to_string();
    let (state, reason) = match o {
        OpOutcome::Succeeded => (OpState::Succeeded, None),
        OpOutcome::Failed(reason) => (OpState::Failed, Some(reason)),
        OpOutcome::Abandoned => (OpState::Abandoned, None),
    };
    let (state, now) = (state.as_str(), now.as_millis());
    let done = sqlx::query!(
        "UPDATE runtime_ops SET state = ?2, last_error = coalesce(?3, last_error),
           updated_at = ?4 WHERE id = ?1 AND state = 'issued'",
        id,
        state,
        reason,
        now,
    )
    .execute(&mut *conn)
    .await
    .map_err(db_error)?;
    if done.rows_affected() != 1 {
        return Err(missing_or_final(conn, &id).await);
    }
    Ok(())
}

#[async_trait]
impl RuntimeOpRepo for SqliteStore {
    async fn observe_legacy_stop(
        &self,
        expected: RuntimeOp,
        observation: crate::types::LegacyStopObservationV1,
        now: TimestampMs,
    ) -> Res<crate::types::StopJournal> {
        super::runtime_stop_legacy::observe(self, expected, observation, now).await
    }
    async fn issue_stop(&self, op: NewRuntimeOp, c: crate::types::StopContextV1) -> Res<RuntimeOp> {
        super::runtime_stop::issue(self, op, c).await
    }
    async fn issue_unnamed_stop(
        &self,
        op: NewRuntimeOp,
        c: crate::types::StopContextV2,
    ) -> Res<RuntimeOp> {
        super::runtime_stop::issue_unnamed(self, op, c).await
    }
    async fn stop_journal(&self, id: OpId) -> Res<Option<crate::types::StopJournal>> {
        super::runtime_stop::get(self, id).await
    }
    async fn finish_stop(
        &self,
        id: OpId,
        expected: Option<crate::types::StopSettlementV1>,
        next: crate::types::StopSettlementV1,
        now: TimestampMs,
    ) -> Res<crate::types::StopJournal> {
        super::runtime_stop::finish(self, id, expected, next, now).await
    }
    async fn abandon_unsent_stop(&self, expected: RuntimeOp, now: TimestampMs) -> Res<RuntimeOp> {
        super::runtime_stop::abandon(self, expected, now).await
    }
    async fn issue(&self, op: NewRuntimeOp) -> Result<RuntimeOp, StoreError> {
        let mut tx = begin(&self.state).await?;
        let rec = insert_op(&mut tx, op).await?;
        commit(tx).await?;
        Ok(rec)
    }

    async fn open_ops(&self) -> Result<Vec<RuntimeOp>, StoreError> {
        // The id's text form is lowercase hyphenated hex: text order is the `OpId` order.
        let rows = sqlx::query_as!(
            RuntimeOpRow,
            "SELECT id, org_id, kind, agent_id, project_id, generation, target, payload_digest,
               state, attempts, last_error, created_at, updated_at
             FROM runtime_ops WHERE state = 'issued' ORDER BY created_at, id",
        )
        .fetch_all(self.state.reader())
        .await
        .map_err(db_error)?;
        rows.into_iter().map(RuntimeOp::try_from).collect()
    }

    async fn get(&self, id: OpId) -> Result<Option<RuntimeOp>, StoreError> {
        let mut conn = self.state.reader().acquire().await.map_err(db_error)?;
        fetch(&mut conn, &id.to_string()).await
    }

    async fn attempt(&self, id: OpId) -> Result<RuntimeOp, StoreError> {
        let id = id.to_string();
        let mut tx = begin(&self.state).await?;
        let done = sqlx::query!(
            "UPDATE runtime_ops SET attempts = attempts + 1 WHERE id = ?1 AND state = 'issued'",
            id,
        )
        .execute(&mut *tx)
        .await
        .map_err(db_error)?;
        if done.rows_affected() != 1 {
            return Err(missing_or_final(&mut tx, &id).await);
        }
        let rec = fetch(&mut tx, &id).await?.ok_or(StoreError::Corrupt)?;
        commit(tx).await?;
        Ok(rec)
    }

    async fn finish(&self, id: OpId, o: OpOutcome, now: TimestampMs) -> Res<()> {
        let mut tx = begin(&self.state).await?;
        finish_op(&mut tx, id, o, now).await?;
        commit(tx).await
    }

    async fn purge_final_before(&self, before: TimestampMs, limit: u32) -> Res<u64> {
        super::runtime_stop::purge(self, before, limit).await
    }
    async fn unsettled_writes(&self, since: TimestampMs) -> Res<Vec<RuntimeOp>> {
        let since = since.as_millis();
        let mut tx = self.state.reader().begin().await.map_err(db_error)?;
        // On `runtime_ops_final` (state <> 'issued', by updated_at): no new index.
        let rows = sqlx::query_as!(
            RuntimeOpRow,
            "SELECT id, org_id, kind, agent_id, project_id, generation, target, payload_digest,
               state, attempts, last_error, created_at, updated_at
             FROM runtime_ops
             WHERE state <> 'issued' AND updated_at >= ?1 AND attempts > 0
               AND (state = 'abandoned'
                 OR (state = 'failed' AND last_error IN ('unavailable', 'timeout', 'answer_lost'))
                 OR (kind = 'stop_sandbox' AND state = 'failed' AND last_error NOT IN ('denied', 'not_found')))
             ORDER BY updated_at, id",
            since,
        )
        .fetch_all(&mut *tx)
        .await
        .map_err(db_error)?;
        let rows = rows
            .into_iter()
            .map(RuntimeOp::try_from)
            .collect::<Res<Vec<_>>>()?;
        let rows =
            super::runtime_stop::unsettled(&mut tx, TimestampMs::from_millis(since), rows).await?;
        commit(tx).await?;
        Ok(rows)
    }
}
