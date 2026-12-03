//! `StepUpRepo` over `step_up_challenges` (design/03 §2.3, design/05 §2.9). Consumption is part
//! of `decide_and_grant`.

use async_trait::async_trait;
use fort_core::ChallengeId;
use fort_core::approval::{ChallengeState, StepUpChallenge, StepUpFailure};
use fort_core::identity::IssuerName;
use fort_core::ledger::payload::StepUpCause;
use sqlx::SqliteConnection;

use super::approvals::rows::{ChallengeRow, Tx, begin, commit, constraint, db_error, parse};
use super::outbox;
use super::shells::SqliteStore;
use crate::error::StoreError;
use crate::repos::StepUpRepo;
use crate::types::{Challenger, TimestampMs, step_up_cause, step_up_failed, step_up_started};

/// A waiting challenge → `state` (`failed` with `failure`, `cancelled` or `abandoned`), with its
/// `step_up_failed{cause}`; `false` (nothing written) when it was not waiting.
pub(in crate::sqlite) async fn end_challenge(
    conn: &mut SqliteConnection,
    id: &str,
    state: ChallengeState,
    failure: Option<StepUpFailure>,
    cause: StepUpCause,
    now: TimestampMs,
) -> Result<bool, StoreError> {
    let (state, failure) = (state.as_str(), failure.map(StepUpFailure::as_str));
    let row = sqlx::query!(
        "UPDATE step_up_challenges SET state = ?1, failure = ?2
         WHERE id = ?3 AND state = 'waiting' RETURNING approval_id, principal_id, method",
        state,
        failure,
        id,
    )
    .fetch_optional(&mut *conn)
    .await
    .map_err(db_error)?;
    let Some(row) = row else {
        return Ok(false);
    };
    let who = Challenger::from_row(parse(&row.principal_id)?, &row.method)?;
    let agent = sqlx::query_scalar!(
        "SELECT agent_id FROM approvals WHERE id = ?1",
        row.approval_id
    )
    .fetch_one(&mut *conn)
    .await
    .map_err(db_error)?;
    let draft = step_up_failed(
        parse(id)?,
        parse(&row.approval_id)?,
        parse(&agent)?,
        who,
        cause,
        now,
    )?;
    outbox::insert(conn, &[draft]).await?;
    Ok(true)
}

/// The challenge row, in its approval's org.
async fn insert(tx: &mut Tx, c: &StepUpChallenge) -> Result<(), StoreError> {
    let (id, approval, principal) = (
        c.id.to_string(),
        c.approval_id.to_string(),
        c.principal_id.to_string(),
    );
    let (decision, scope, method) = (c.decision.as_str(), c.scope.as_str(), c.method.as_str());
    let issuer = c.method.issuer().map(IssuerName::as_str);
    let (hash, digest) = (
        c.grant_hash.as_bytes().as_slice(),
        c.binding_digest.as_bytes().as_slice(),
    );
    let (state, failure) = (c.state.as_str(), c.failure.map(StepUpFailure::as_str));
    let (created, expires) = (c.created_at.as_millis(), c.expires_at.as_millis());
    let consumed = c.consumed_at.map(TimestampMs::as_millis);
    let epoch = c
        .local_credential_epoch
        .map(fort_core::local_auth::CredentialEpoch::get);
    sqlx::query!(
        "INSERT INTO step_up_challenges (id, org_id, approval_id, principal_id, decision,
               grant_scope, grant_hash, binding_digest, method, issuer, nonce, state, failure,
               created_at, expires_at, consumed_at,local_credential_epoch)
             VALUES (?1, (SELECT org_id FROM approvals WHERE id = ?2), ?2, ?3, ?4, ?5, ?6, ?7, ?8,
               ?9, ?10, ?11, ?12, ?13, ?14, ?15,?16)",
        id,
        approval,
        principal,
        decision,
        scope,
        hash,
        digest,
        method,
        issuer,
        c.nonce,
        state,
        failure,
        created,
        expires,
        consumed,
        epoch,
    )
    .execute(&mut **tx)
    .await
    .map_err(constraint("step_up_challenges"))?;
    Ok(())
}

#[async_trait]
impl StepUpRepo for SqliteStore {
    async fn create(&self, c: &StepUpChallenge, max_open: u32) -> Result<(), StoreError> {
        let (id, approval, principal) = (
            c.id.to_string(),
            c.approval_id.to_string(),
            c.principal_id.to_string(),
        );
        let now = c.created_at.as_millis();
        let mut tx = begin(&self.state).await?;
        super::approvals::local_guard::challenge(&mut tx, c).await?;
        let n = sqlx::query!(
            r#"SELECT
                 (SELECT count(*) FROM step_up_challenges
                    WHERE principal_id = ?3 AND state = 'waiting' AND expires_at > ?4)
                   AS "open!: i64",
                 (SELECT count(*) FROM step_up_challenges WHERE id = ?1) AS "taken!: i64",
                 (SELECT count(*) FROM approvals WHERE id = ?2) AS "approval!: i64",
                 (SELECT count(*) FROM principals WHERE id = ?3) AS "principal!: i64",
                 (SELECT grant_hash FROM approvals WHERE id = ?2) AS "call: Vec<u8>""#,
            id,
            approval,
            principal,
            now,
        )
        .fetch_one(&mut *tx)
        .await
        .map_err(db_error)?;
        let waiting =
            c.state == ChallengeState::Waiting && c.failure.is_none() && c.consumed_at.is_none();
        let call = n.call.as_deref() == Some(c.grant_hash.as_bytes().as_slice());
        let checks: [(bool, &'static str); 7] = [
            (n.open < i64::from(max_open), "step_up_open"),
            (n.taken == 0, "step_up_challenges_pkey"),
            (n.approval > 0, "step_up_challenges_approval"),
            (n.principal > 0, "step_up_challenges_principal"),
            (c.expires_at > c.created_at, "step_up_challenges_expiry"),
            (waiting, "step_up_challenges_state"),
            (call, "step_up_challenges_grant_hash"),
        ];
        if let Some((_, name)) = checks.into_iter().find(|(ok, _)| !ok) {
            return Err(StoreError::Constraint(name));
        }
        let agent = sqlx::query_scalar!("SELECT agent_id FROM approvals WHERE id = ?1", approval)
            .fetch_one(&mut *tx)
            .await
            .map_err(db_error)?;
        insert(&mut tx, c).await?;
        outbox::insert(&mut tx, &[step_up_started(c, parse(&agent)?)?]).await?;
        commit(tx).await
    }

    async fn get(&self, id: ChallengeId) -> Result<Option<StepUpChallenge>, StoreError> {
        let key = id.to_string();
        sqlx::query_as!(
            ChallengeRow,
            "SELECT id, approval_id, principal_id, decision, grant_scope, grant_hash,
               binding_digest, method, issuer, nonce, state, failure, created_at, expires_at,
               consumed_at,local_credential_epoch
             FROM step_up_challenges WHERE id = ?1",
            key,
        )
        .fetch_optional(self.state.reader())
        .await
        .map_err(db_error)?
        .map(StepUpChallenge::try_from)
        .transpose()
    }

    async fn fail(
        &self,
        id: ChallengeId,
        f: StepUpFailure,
        now: TimestampMs,
    ) -> Result<(), StoreError> {
        let key = id.to_string();
        let mut tx = begin(&self.state).await?;
        let failed = Some(f);
        if !end_challenge(
            &mut tx,
            &key,
            ChallengeState::Failed,
            failed,
            step_up_cause(f),
            now,
        )
        .await?
        {
            let found = sqlx::query_scalar!("SELECT id FROM step_up_challenges WHERE id = ?1", key)
                .fetch_optional(&mut *tx)
                .await
                .map_err(db_error)?;
            return Err(found.map_or(StoreError::NotFound, |_| StoreError::Conflict));
        }
        commit(tx).await
    }

    async fn cancel(
        &self,
        id: ChallengeId,
        now: TimestampMs,
    ) -> Result<ChallengeState, StoreError> {
        let key = id.to_string();
        let mut tx = begin(&self.state).await?;
        let state = ChallengeState::Cancelled;
        if end_challenge(&mut tx, &key, state, None, StepUpCause::Cancelled, now).await? {
            commit(tx).await?;
            return Ok(state);
        }
        let state = sqlx::query_scalar!("SELECT state FROM step_up_challenges WHERE id = ?1", key)
            .fetch_optional(&mut *tx)
            .await
            .map_err(db_error)?
            .ok_or(StoreError::NotFound)?;
        state.parse().map_err(|_| StoreError::Corrupt)
    }

    async fn abandon_waiting(&self, now: TimestampMs) -> Result<u32, StoreError> {
        let mut tx = begin(&self.state).await?;
        let waiting = sqlx::query_scalar!(
            "SELECT id FROM step_up_challenges WHERE state = 'waiting' ORDER BY id"
        )
        .fetch_all(&mut *tx)
        .await
        .map_err(db_error)?;
        let mut n = 0u32;
        let state = ChallengeState::Abandoned;
        for id in waiting {
            if end_challenge(&mut tx, &id, state, None, StepUpCause::Abandoned, now).await? {
                n = n.saturating_add(1);
            }
        }
        commit(tx).await?;
        Ok(n)
    }

    async fn expire_due(
        &self,
        now: TimestampMs,
        limit: u32,
    ) -> Result<Vec<ChallengeId>, StoreError> {
        let (at, max) = (now.as_millis(), i64::from(limit));
        let mut tx = begin(&self.state).await?;
        let due = sqlx::query_scalar!(
            "SELECT id FROM step_up_challenges WHERE state = 'waiting' AND expires_at <= ?1
             ORDER BY expires_at, id LIMIT ?2",
            at,
            max,
        )
        .fetch_all(&mut *tx)
        .await
        .map_err(db_error)?;
        let (state, failed) = (ChallengeState::Failed, Some(StepUpFailure::Expired));
        let mut ended = Vec::with_capacity(due.len());
        for id in due {
            if end_challenge(&mut tx, &id, state, failed, StepUpCause::Expired, now).await? {
                ended.push(id.parse().map_err(|_| StoreError::Corrupt)?);
            }
        }
        commit(tx).await?;
        Ok(ended)
    }

    async fn purge_finished_before(
        &self,
        before: TimestampMs,
        limit: u32,
    ) -> Result<u64, StoreError> {
        let (before, limit) = (before.as_millis(), i64::from(limit));
        let done = sqlx::query!(
            "DELETE FROM step_up_challenges WHERE id IN (SELECT id FROM step_up_challenges
               WHERE state <> 'waiting' AND created_at < ?1 ORDER BY created_at LIMIT ?2)",
            before,
            limit,
        )
        .execute(self.state.writer())
        .await
        .map_err(db_error)?;
        Ok(done.rows_affected())
    }
}
