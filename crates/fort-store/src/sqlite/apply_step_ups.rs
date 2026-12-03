//! `ApplyStepUpRepo` over `apply_step_ups` (design/03 §3.18, AUTH-019). The rules (binding
//! check, completion, consumption) live in `types::apply_step_up`; this file reads and writes.

use std::time::Duration;

use async_trait::async_trait;
use fort_core::approval::{BindingDigest, ChallengeState, StepUpFailure, StepUpMethod};
use fort_core::identity::IssuerName;
use fort_core::local_auth::CredentialEpoch;
use fort_core::runtime::ApplyId;
use fort_core::stepup::StepUpProof;
use fort_core::{ActorRef, BundleHash, ChallengeId};
use sqlx::SqliteConnection;

use super::apply_step_up_local;
use super::approvals::rows::{
    Tx, begin, bytes32, commit, constraint, db_error, parse, parse_opt, ts, ts_opt,
};
use super::outbox;
use super::shells::SqliteStore;
use crate::error::StoreError;
use crate::repos::ApplyStepUpRepo;
use crate::types::{ApplyEvidence, ApplyKey, ApplyStepUp, TimestampMs};

/// One `apply_step_ups` row (without `org_id`).
struct Row {
    id: String,
    purpose: String,
    challenger_id: String,
    principal_id: String,
    bundle_hash: Vec<u8>,
    base_hash: Option<Vec<u8>>,
    widening_digest: Vec<u8>,
    summary_json: String,
    binding_digest: Vec<u8>,
    nonce: String,
    method: String,
    issuer: Option<String>,
    state: String,
    failure: Option<String>,
    evidence_json: Option<String>,
    local_credential_epoch: Option<i64>,
    created_at: i64,
    expires_at: i64,
    completed_at: Option<i64>,
    valid_until: Option<i64>,
    consumed_at: Option<i64>,
    consumed_by_apply: Option<String>,
}

impl TryFrom<Row> for ApplyStepUp {
    type Error = StoreError;

    fn try_from(r: Row) -> Result<Self, StoreError> {
        let issuer = r
            .issuer
            .map(IssuerName::new)
            .transpose()
            .map_err(|_| StoreError::Corrupt)?;
        Ok(Self {
            id: parse(&r.id)?,
            purpose: parse(&r.purpose)?,
            challenger: ActorRef::new(r.challenger_id).map_err(|_| StoreError::Corrupt)?,
            principal_id: parse(&r.principal_id)?,
            bundle_hash: BundleHash::from_bytes(bytes32(&r.bundle_hash)?),
            base_hash: r
                .base_hash
                .as_deref()
                .map(|b| bytes32(b).map(BundleHash::from_bytes))
                .transpose()?,
            widening_digest: bytes32(&r.widening_digest)?,
            summary_json: r.summary_json,
            binding_digest: BindingDigest::from_bytes(bytes32(&r.binding_digest)?),
            nonce: r.nonce,
            method: StepUpMethod::from_parts(&r.method, issuer).map_err(|_| StoreError::Corrupt)?,
            local_credential_epoch: r
                .local_credential_epoch
                .map(CredentialEpoch::new)
                .transpose()
                .map_err(|_| StoreError::Corrupt)?,
            state: parse(&r.state)?,
            failure: parse_opt(r.failure.as_deref())?,
            evidence: r
                .evidence_json
                .as_deref()
                .map(ApplyEvidence::from_json)
                .transpose()?,
            created_at: ts(r.created_at),
            expires_at: ts(r.expires_at),
            completed_at: ts_opt(r.completed_at),
            valid_until: ts_opt(r.valid_until),
            consumed_at: ts_opt(r.consumed_at),
            consumed_by_apply: parse_opt(r.consumed_by_apply.as_deref())?,
        })
    }
}

/// The row `id`, on a reader or inside a transaction.
async fn fetch<'e, E: sqlx::SqliteExecutor<'e>>(
    e: E,
    id: &str,
) -> Result<Option<ApplyStepUp>, StoreError> {
    sqlx::query_as!(
        Row,
        "SELECT id, purpose, challenger_id, principal_id, bundle_hash, base_hash, widening_digest,
           summary_json, binding_digest, nonce, method, issuer, state, failure, evidence_json,
           local_credential_epoch, created_at, expires_at, completed_at, valid_until, consumed_at, consumed_by_apply
         FROM apply_step_ups WHERE id = ?1",
        id,
    )
    .fetch_optional(e)
    .await
    .map_err(db_error)?
    .map(ApplyStepUp::try_from)
    .transpose()
}

/// Spends row `id` for apply `by` inside the caller's transaction: the row must be valid,
/// intact and `key`'s (`ApplyStepUp::consumed`), and the conditional update must change it.
/// `ApplyStepUpRepo::consume` and `stage_apply` (O1, M08h4) both run exactly this.
pub(super) async fn consume_in(
    conn: &mut SqliteConnection,
    id: ChallengeId,
    key: &ApplyKey,
    by: ApplyId,
    now: TimestampMs,
) -> Result<ApplyStepUp, StoreError> {
    let id = id.to_string();
    let row = fetch(&mut *conn, &id).await?.ok_or(StoreError::NotFound)?;
    let done = row.consumed(key, by, now)?;
    // The approver's account is re-read in this transaction: a local row is spent only while
    // the account is active at the epoch it was begun against.
    apply_step_up_local::holds(conn, &row, StoreError::Constraint("local_epoch")).await?;
    let (at, apply) = (now.as_millis(), by.to_string());
    let updated = sqlx::query!(
        "UPDATE apply_step_ups SET consumed_at = ?1, consumed_by_apply = ?2
             WHERE id = ?3 AND state = 'completed' AND consumed_at IS NULL AND valid_until > ?1",
        at,
        apply,
        id,
    )
    .execute(&mut *conn)
    .await
    .map_err(constraint("apply_step_ups"))?;
    if updated.rows_affected() != 1 {
        return Err(StoreError::Conflict);
    }
    Ok(done)
}

/// A waiting row → `state` (with `failure`); `false` (nothing written) when it was not waiting.
async fn end(
    conn: &mut SqliteConnection,
    id: &str,
    state: ChallengeState,
    failure: Option<StepUpFailure>,
) -> Result<bool, StoreError> {
    let (state, failure) = (state.as_str(), failure.map(StepUpFailure::as_str));
    let done = sqlx::query!(
        "UPDATE apply_step_ups SET state = ?1, failure = ?2 WHERE id = ?3 AND state = 'waiting'",
        state,
        failure,
        id,
    )
    .execute(&mut *conn)
    .await
    .map_err(db_error)?;
    Ok(done.rows_affected() == 1)
}

async fn insert(tx: &mut Tx, c: &ApplyStepUp) -> Result<(), StoreError> {
    let (id, principal) = (c.id.to_string(), c.principal_id.to_string());
    let challenger = c.challenger.as_str();
    let (purpose, method) = (c.purpose.as_str(), c.method.as_str());
    let issuer = c.method.issuer().map(IssuerName::as_str);
    let bundle = c.bundle_hash.as_bytes().as_slice();
    let base = c.base_hash.as_ref().map(|h| h.as_bytes().as_slice());
    let (digest, binding) = (
        c.widening_digest.as_slice(),
        c.binding_digest.as_bytes().as_slice(),
    );
    let (state, failure) = (c.state.as_str(), c.failure.map(StepUpFailure::as_str));
    let (created, expires) = (c.created_at.as_millis(), c.expires_at.as_millis());
    let epoch = c.local_credential_epoch.map(CredentialEpoch::get);
    sqlx::query!(
        "INSERT INTO apply_step_ups (id, purpose, challenger_id, principal_id, bundle_hash,
               base_hash, widening_digest, summary_json, binding_digest, nonce, method, issuer,
               state, failure, local_credential_epoch, created_at, expires_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17)",
        id,
        purpose,
        challenger,
        principal,
        bundle,
        base,
        digest,
        c.summary_json,
        binding,
        c.nonce,
        method,
        issuer,
        state,
        failure,
        epoch,
        created,
        expires,
    )
    .execute(&mut **tx)
    .await
    .map_err(constraint("apply_step_ups"))?;
    Ok(())
}

#[async_trait]
impl ApplyStepUpRepo for SqliteStore {
    async fn create(&self, c: &ApplyStepUp, max_open: u32) -> Result<(), StoreError> {
        let (id, principal) = (c.id.to_string(), c.principal_id.to_string());
        let challenger = c.challenger.as_str();
        let now = c.created_at.as_millis();
        let mut tx = begin(&self.state).await?;
        let n = sqlx::query!(
            r#"SELECT
                 (SELECT count(*) FROM apply_step_ups
                    WHERE challenger_id = ?3 AND state = 'waiting' AND expires_at > ?4)
                   AS "open!: i64",
                 (SELECT count(*) FROM apply_step_ups WHERE id = ?1) AS "taken!: i64",
                 (SELECT count(*) FROM principals WHERE id = ?2) AS "principal!: i64""#,
            id,
            principal,
            challenger,
            now,
        )
        .fetch_one(&mut *tx)
        .await
        .map_err(db_error)?;
        let waiting = c.state == ChallengeState::Waiting
            && c.failure.is_none()
            && c.evidence.is_none()
            && c.completed_at.is_none()
            && c.consumed_at.is_none();
        let checks: [(bool, &'static str); 7] = [
            (n.open < i64::from(max_open), "step_up_open"),
            (n.taken == 0, "apply_step_ups_pkey"),
            (n.principal > 0, "apply_step_ups_principal"),
            (c.expires_at > c.created_at, "apply_step_ups_expiry"),
            (waiting, "apply_step_ups_state"),
            (c.verify_binding().is_ok(), "binding_mismatch"),
            (c.verify_local().is_ok(), "local_apply_epoch"),
        ];
        if let Some((_, name)) = checks.into_iter().find(|(ok, _)| !ok) {
            return Err(StoreError::Constraint(name));
        }
        // A local row is begun only for an approver active at its epoch; an OIDC row never
        // names a local user.
        apply_step_up_local::holds(&mut tx, c, StoreError::Conflict).await?;
        insert(&mut tx, c).await?;
        commit(tx).await
    }

    async fn open_count(&self, challenger: &ActorRef, now: TimestampMs) -> Result<u32, StoreError> {
        let (who, now) = (challenger.as_str(), now.as_millis());
        let n = sqlx::query_scalar!(
            r#"SELECT count(*) AS "n!: i64" FROM apply_step_ups
               WHERE challenger_id = ?1 AND state = 'waiting' AND expires_at > ?2"#,
            who,
            now,
        )
        .fetch_one(self.state.reader())
        .await
        .map_err(db_error)?;
        u32::try_from(n).map_err(|_| StoreError::Corrupt)
    }

    async fn get(&self, id: ChallengeId) -> Result<Option<ApplyStepUp>, StoreError> {
        fetch(self.state.reader(), &id.to_string()).await
    }

    async fn fail(
        &self,
        id: ChallengeId,
        f: StepUpFailure,
        _now: TimestampMs,
    ) -> Result<(), StoreError> {
        let key = id.to_string();
        let mut tx = begin(&self.state).await?;
        if !end(&mut tx, &key, ChallengeState::Failed, Some(f)).await? {
            let found = fetch(&mut *tx, &key).await?;
            return Err(found.map_or(StoreError::NotFound, |_| StoreError::Conflict));
        }
        commit(tx).await
    }

    async fn cancel(
        &self,
        id: ChallengeId,
        _now: TimestampMs,
    ) -> Result<ChallengeState, StoreError> {
        let key = id.to_string();
        let mut tx = begin(&self.state).await?;
        if end(&mut tx, &key, ChallengeState::Cancelled, None).await? {
            commit(tx).await?;
            return Ok(ChallengeState::Cancelled);
        }
        let found = fetch(&mut *tx, &key).await?;
        found.map(|c| c.state).ok_or(StoreError::NotFound)
    }

    async fn abandon_waiting(&self, _now: TimestampMs) -> Result<u32, StoreError> {
        let done = sqlx::query!(
            "UPDATE apply_step_ups SET state = 'abandoned', failure = 'abandoned'
             WHERE state = 'waiting'"
        )
        .execute(self.state.writer())
        .await
        .map_err(db_error)?;
        u32::try_from(done.rows_affected()).map_err(|_| StoreError::Corrupt)
    }

    async fn expire_due(
        &self,
        now: TimestampMs,
        limit: u32,
    ) -> Result<Vec<ChallengeId>, StoreError> {
        let (at, max) = (now.as_millis(), i64::from(limit));
        let mut tx = begin(&self.state).await?;
        let due = sqlx::query_scalar!(
            "SELECT id FROM apply_step_ups WHERE state = 'waiting' AND expires_at <= ?1
             ORDER BY expires_at, id LIMIT ?2",
            at,
            max,
        )
        .fetch_all(&mut *tx)
        .await
        .map_err(db_error)?;
        let mut ended = Vec::with_capacity(due.len());
        for id in due {
            let failed = Some(StepUpFailure::Expired);
            if end(&mut tx, &id, ChallengeState::Failed, failed).await? {
                ended.push(parse(&id)?);
            }
        }
        commit(tx).await?;
        Ok(ended)
    }

    async fn complete(
        &self,
        id: ChallengeId,
        proof: &StepUpProof,
        ttl: Duration,
        now: TimestampMs,
    ) -> Result<ApplyStepUp, StoreError> {
        let key = id.to_string();
        let mut tx = begin(&self.state).await?;
        let row = fetch(&mut *tx, &key).await?.ok_or(StoreError::NotFound)?;
        let done = row.completed(proof, ttl, now)?;
        // The approver is re-read in this transaction (a reset, disable or revoke since the
        // challenge began refuses it).
        apply_step_up_local::holds(&mut tx, &row, StoreError::Conflict).await?;
        let evidence = done.evidence.as_ref().map(ApplyEvidence::to_json);
        let (at, until) = (
            done.completed_at.map(TimestampMs::as_millis),
            done.valid_until.map(TimestampMs::as_millis),
        );
        let state = done.state.as_str();
        let updated = sqlx::query!(
            "UPDATE apply_step_ups SET state = ?1, evidence_json = ?2, completed_at = ?3,
               valid_until = ?4 WHERE id = ?5 AND state = 'waiting'",
            state,
            evidence,
            at,
            until,
            key,
        )
        .execute(&mut *tx)
        .await
        .map_err(constraint("apply_step_ups"))?;
        if updated.rows_affected() != 1 {
            return Err(StoreError::Conflict);
        }
        if done.purpose == fort_core::stepup::ApplyPurpose::Preapprove {
            outbox::insert(&mut tx, &[done.preapproved_draft()?]).await?;
        }
        commit(tx).await?;
        Ok(done)
    }

    async fn find_valid(
        &self,
        key: &ApplyKey,
        now: TimestampMs,
    ) -> Result<Option<ApplyStepUp>, StoreError> {
        let purpose = key.purpose.as_str();
        let bundle = key.bundle_hash.as_bytes().as_slice();
        let base = key.base_hash.as_ref().map(|h| h.as_bytes().as_slice());
        let (digest, at) = (key.widening_digest.as_slice(), now.as_millis());
        let ids = sqlx::query_scalar!(
            "SELECT id FROM apply_step_ups
             WHERE state = 'completed' AND consumed_at IS NULL AND valid_until > ?1
               AND purpose = ?2 AND bundle_hash = ?3 AND base_hash IS ?4 AND widening_digest = ?5
             ORDER BY completed_at DESC, id DESC",
            at,
            purpose,
            bundle,
            base,
            digest,
        )
        .fetch_all(self.state.reader())
        .await
        .map_err(db_error)?;
        let mut conn = self.state.reader().acquire().await.map_err(db_error)?;
        for id in ids {
            let Some(row) = fetch(&mut *conn, &id).await? else {
                continue;
            };
            // A local row whose approver was reset, disabled or revoked since is not a candidate:
            // it must not shadow an older pre-approval that is still good.
            if row.is_valid_at(now)
                && row.matches(key)
                && row.verify_binding().is_ok()
                && row.verify_local().is_ok()
                && apply_step_up_local::holds(&mut conn, &row, StoreError::Conflict)
                    .await
                    .is_ok()
            {
                return Ok(Some(row));
            }
        }
        Ok(None)
    }

    async fn consume(
        &self,
        id: ChallengeId,
        key: &ApplyKey,
        by: ApplyId,
        now: TimestampMs,
    ) -> Result<ApplyStepUp, StoreError> {
        let mut tx = begin(&self.state).await?;
        let done = consume_in(&mut tx, id, key, by, now).await?;
        commit(tx).await?;
        Ok(done)
    }

    async fn purge_finished_before(
        &self,
        before: TimestampMs,
        limit: u32,
    ) -> Result<u64, StoreError> {
        let (before, limit) = (before.as_millis(), i64::from(limit));
        let done = sqlx::query!(
            "DELETE FROM apply_step_ups WHERE id IN (SELECT id FROM apply_step_ups
               WHERE state <> 'waiting' AND created_at < ?1
                 AND coalesce(valid_until, expires_at) < ?1 ORDER BY created_at LIMIT ?2)",
            before,
            limit,
        )
        .execute(self.state.writer())
        .await
        .map_err(db_error)?;
        Ok(done.rows_affected())
    }
}
