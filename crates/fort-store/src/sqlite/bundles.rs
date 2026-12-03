//! `BundleRepo` over `bundles`, `applies` and `active_bundle` (design/15 §2.2, design/06
//! §3.13); `commit_apply`'s body is in `applies`.

use async_trait::async_trait;
use fort_core::gate::AgentIds;
use fort_core::policy_ir::{CompilerVersion, IrHash};
use fort_core::runtime::{ApplyId, OpId};
use fort_core::{ActorRef, AgentId, BundleHash, EngineId, OrgId};
use sqlx::SqliteConnection;

use super::applies;
use super::apply_step_ups;
use super::approvals::rows::{begin, bytes32, commit, constraint, db_error, parse, parse_opt};
use super::approvals::rows::{ts, ts_opt, uint};
use super::projects::{Res, bad_token, page_of, token_parts};
use super::shells::SqliteStore;
use crate::error::StoreError;
use crate::repos::BundleRepo;
use crate::types::{
    ActiveBundle, ApplyRecord, ApplyState, BundleSummary, CommitApply, Page, PageOf, StageApply,
    StoredBundle, TimestampMs,
};

fn hash(b: &[u8]) -> Result<BundleHash, StoreError> {
    Ok(BundleHash::from_bytes(bytes32(b)?))
}

fn actor(s: String) -> Result<ActorRef, StoreError> {
    ActorRef::new(s).map_err(|_| StoreError::Corrupt)
}

/// One `applies` row.
pub(super) struct ApplyRow {
    id: String,
    org_id: String,
    bundle_hash: Vec<u8>,
    previous_hash: Option<Vec<u8>>,
    applied_by: String,
    authorised_by: Option<String>,
    request_id: Option<String>,
    state: String,
    diff_json: String,
    diff_version: i64,
    created_at: i64,
    finished_at: Option<i64>,
    abort_reason: String,
}

impl TryFrom<ApplyRow> for ApplyRecord {
    type Error = StoreError;

    fn try_from(r: ApplyRow) -> Result<Self, StoreError> {
        Ok(Self {
            id: parse(&r.id)?,
            org_id: OrgId::new(r.org_id).map_err(|_| StoreError::Corrupt)?,
            bundle_hash: hash(&r.bundle_hash)?,
            previous_hash: r.previous_hash.as_deref().map(hash).transpose()?,
            applied_by: actor(r.applied_by)?,
            authorised_by: parse_opt(r.authorised_by.as_deref())?,
            request_id: parse_opt(r.request_id.as_deref())?,
            state: ApplyState::parse(&r.state).ok_or(StoreError::Corrupt)?,
            diff_json: r.diff_json,
            diff_version: uint(r.diff_version)?,
            created_at: ts(r.created_at),
            finished_at: ts_opt(r.finished_at),
            abort_reason: r.abort_reason,
        })
    }
}

/// One apply, read on `conn`.
pub(super) async fn get_apply(
    conn: &mut SqliteConnection,
    id: ApplyId,
) -> Result<Option<ApplyRecord>, StoreError> {
    let id = id.to_string();
    let row = sqlx::query_as!(
        ApplyRow,
        "SELECT id, org_id, bundle_hash, previous_hash, applied_by, authorised_by, request_id, state, diff_json,
           diff_version, created_at, finished_at, abort_reason
         FROM applies WHERE id = ?1",
        id,
    )
    .fetch_optional(conn)
    .await
    .map_err(db_error)?;
    row.map(ApplyRecord::try_from).transpose()
}

/// The org's active bundle hash, read on `conn`.
pub(super) async fn active_hash(
    conn: &mut SqliteConnection,
    org: &OrgId,
) -> Result<Option<BundleHash>, StoreError> {
    let org = org.as_str();
    let row = sqlx::query_scalar!(
        "SELECT bundle_hash FROM active_bundle WHERE org_id = ?1",
        org
    )
    .fetch_optional(conn)
    .await
    .map_err(db_error)?;
    row.as_deref().map(hash).transpose()
}

pub(super) async fn insert_bundle(
    conn: &mut SqliteConnection,
    b: &StoredBundle,
) -> Result<(), StoreError> {
    let h = b.hash.as_bytes().as_slice();
    let ir = b.ir_hash.as_bytes().as_slice();
    let (schema, ir_version) = (i64::from(b.schema_version), i64::from(b.ir_version));
    let (compiler, engine) = (b.compiler_version.as_str(), b.engine_id.as_str());
    let (at, by) = (b.created_at.as_millis(), b.created_by.as_str());
    sqlx::query!(
        "INSERT INTO bundles (hash, ir_hash, schema_version, ir_version, compiler_version,
           engine_id, source_tar, ir_json, cedar_schema, cedar_policies, created_at, created_by)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)
         ON CONFLICT (hash) DO NOTHING",
        h,
        ir,
        schema,
        ir_version,
        compiler,
        engine,
        b.source_tar,
        b.ir_json,
        b.cedar_schema,
        b.cedar_policies,
        at,
        by,
    )
    .execute(conn)
    .await
    .map_err(constraint("bundles"))?;
    Ok(())
}

async fn stage(conn: &mut SqliteConnection, s: &StageApply) -> Result<ApplyRecord, StoreError> {
    let active = active_hash(conn, &s.org_id).await?;
    if active != s.expected_active {
        return Err(StoreError::Conflict);
    }
    let (id, org) = (s.apply_id.to_string(), s.org_id.as_str());
    let request = s.request_id.map(|r| r.to_string());
    let taken = sqlx::query!(
        r#"SELECT (SELECT count(*) FROM applies WHERE id = ?1) AS "id!: i64",
             (SELECT count(*) FROM applies WHERE org_id = ?2 AND request_id = ?3) AS "request!: i64""#,
        id,
        org,
        request,
    )
    .fetch_one(&mut *conn)
    .await
    .map_err(db_error)?;
    if taken.id > 0 {
        return Err(StoreError::Constraint("applies_pkey"));
    }
    if taken.request > 0 {
        return Err(StoreError::Constraint("applies_request"));
    }
    // The proof is spent last, after every check that can refuse the stage, in this same
    // transaction: a refusal anywhere rolls the spend back (O1, API-006).
    if let Some(u) = &s.step_up_use {
        apply_step_ups::consume_in(conn, u.challenge_id, &u.key, s.apply_id, s.now)
            .await
            .map_err(|e| match e {
                StoreError::Conflict | StoreError::NotFound | StoreError::Constraint(_) => {
                    StoreError::Constraint("step_up_use")
                }
                other => other,
            })?;
    }
    insert_bundle(conn, &s.bundle).await?;
    let h = s.bundle.hash.as_bytes().as_slice();
    let prev = active.map(|a| a.as_bytes().to_vec());
    let (by, now) = (s.applied_by.as_str(), s.now.as_millis());
    let version = i64::from(s.diff_version);
    sqlx::query!(
        "INSERT INTO applies (id, org_id, bundle_hash, previous_hash, applied_by, request_id,
           state, diff_json, diff_version, created_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, 'staged', ?7, ?8, ?9)",
        id,
        org,
        h,
        prev,
        by,
        request,
        s.diff_json,
        version,
        now,
    )
    .execute(&mut *conn)
    .await
    .map_err(constraint("applies"))?;
    get_apply(conn, s.apply_id)
        .await?
        .ok_or(StoreError::Corrupt)
}

#[async_trait]
impl BundleRepo for SqliteStore {
    async fn get(&self, h: &BundleHash) -> Result<Option<StoredBundle>, StoreError> {
        let h = h.as_bytes().as_slice();
        let row = sqlx::query!(
            "SELECT hash, ir_hash, schema_version, ir_version, compiler_version, engine_id,
               source_tar, ir_json, cedar_schema, cedar_policies, created_at, created_by
             FROM bundles WHERE hash = ?1",
            h,
        )
        .fetch_optional(self.state.reader())
        .await
        .map_err(db_error)?;
        let Some(r) = row else { return Ok(None) };
        Ok(Some(StoredBundle {
            hash: hash(&r.hash)?,
            ir_hash: IrHash::from_bytes(bytes32(&r.ir_hash)?),
            schema_version: uint(r.schema_version)?,
            ir_version: uint(r.ir_version)?,
            compiler_version: CompilerVersion::new(r.compiler_version)
                .map_err(|_| StoreError::Corrupt)?,
            engine_id: EngineId::new(r.engine_id).map_err(|_| StoreError::Corrupt)?,
            source_tar: r.source_tar,
            ir_json: r.ir_json,
            cedar_schema: r.cedar_schema,
            cedar_policies: r.cedar_policies,
            created_at: ts(r.created_at),
            created_by: actor(r.created_by)?,
        }))
    }

    async fn active(&self, org: &OrgId) -> Result<Option<ActiveBundle>, StoreError> {
        let org = org.as_str();
        let row = sqlx::query!(
            "SELECT org_id, bundle_hash, apply_id, activated_at FROM active_bundle WHERE org_id = ?1",
            org,
        )
        .fetch_optional(self.state.reader())
        .await
        .map_err(db_error)?;
        row.map(|r| {
            Ok(ActiveBundle {
                org_id: OrgId::new(r.org_id).map_err(|_| StoreError::Corrupt)?,
                bundle_hash: hash(&r.bundle_hash)?,
                apply_id: parse(&r.apply_id)?,
                activated_at: ts(r.activated_at),
            })
        })
        .transpose()
    }

    async fn list(&self, page: Page) -> Result<PageOf<BundleSummary>, StoreError> {
        let after = page.after.as_ref().map(token_parts::<2>).transpose()?;
        let after = after.map(|[ms, h]| {
            let h = h.parse::<BundleHash>().map_err(bad_token)?;
            Ok::<_, StoreError>((ms.parse::<i64>().map_err(bad_token)?, h.as_bytes().to_vec()))
        });
        let (after_ms, after_hash) = after.transpose()?.unzip();
        let limit = page.effective_limit();
        let fetch = i64::from(limit) + 1;
        let rows = sqlx::query!(
            "SELECT hash, engine_id, compiler_version, created_at, created_by FROM bundles
             WHERE ?1 IS NULL OR (created_at, hash) < (?1, ?2)
             ORDER BY created_at DESC, hash DESC LIMIT ?3",
            after_ms,
            after_hash,
            fetch,
        )
        .fetch_all(self.state.reader())
        .await
        .map_err(db_error)?;
        let items = rows.into_iter().map(|r| {
            Ok(BundleSummary {
                hash: hash(&r.hash)?,
                engine_id: EngineId::new(r.engine_id).map_err(|_| StoreError::Corrupt)?,
                compiler_version: CompilerVersion::new(r.compiler_version)
                    .map_err(|_| StoreError::Corrupt)?,
                created_at: ts(r.created_at),
                created_by: actor(r.created_by)?,
            })
        });
        let items = items.collect::<Result<_, StoreError>>()?;
        Ok(page_of(items, limit, |b: &BundleSummary| {
            format!("{}.{}", b.created_at.as_millis(), b.hash)
        }))
    }

    async fn get_apply(&self, id: ApplyId) -> Result<Option<ApplyRecord>, StoreError> {
        let mut conn = self.state.reader().acquire().await.map_err(db_error)?;
        get_apply(&mut conn, id).await
    }

    async fn legacy_wideners(&self, agent: AgentId) -> Result<Vec<ApplyId>, StoreError> {
        let agent = agent.to_string();
        let mut conn = self.state.reader().acquire().await.map_err(db_error)?;
        let rows = sqlx::query_scalar!(
            "SELECT apply_id FROM agent_legacy_wideners WHERE agent_id = ?1 ORDER BY apply_id",
            agent
        )
        .fetch_all(&mut *conn)
        .await
        .map_err(db_error)?;
        rows.iter().map(|r| parse(r)).collect()
    }

    async fn find_apply_by_request(&self, org: &OrgId, r: &OpId) -> Res<Option<ApplyRecord>> {
        let (org, r) = (org.as_str(), r.to_string());
        let row = sqlx::query_as!(
            ApplyRow,
            "SELECT id, org_id, bundle_hash, previous_hash, applied_by, authorised_by, request_id, state,
               diff_json, diff_version, created_at, finished_at, abort_reason
             FROM applies WHERE org_id = ?1 AND request_id = ?2",
            org,
            r,
        )
        .fetch_optional(self.state.reader())
        .await
        .map_err(db_error)?;
        row.map(ApplyRecord::try_from).transpose()
    }

    async fn stage_apply(&self, s: StageApply) -> Result<ApplyRecord, StoreError> {
        let mut tx = begin(&self.state).await?;
        let rec = stage(&mut tx, &s).await?;
        commit(tx).await?;
        Ok(rec)
    }

    async fn commit_apply(&self, c: CommitApply) -> Result<(ApplyRecord, AgentIds), StoreError> {
        applies::commit(&self.state, c).await
    }

    async fn abort_apply(&self, id: ApplyId, reason: &str, now: TimestampMs) -> Res<()> {
        let mut tx = begin(&self.state).await?;
        let apply = get_apply(&mut tx, id).await?.ok_or(StoreError::NotFound)?;
        if apply.state != ApplyState::Staged {
            return Err(StoreError::Conflict);
        }
        let (id, now) = (id.to_string(), now.as_millis());
        sqlx::query!(
            "UPDATE applies SET state = 'aborted', finished_at = ?1, abort_reason = ?2
             WHERE id = ?3 AND state = 'staged'",
            now,
            reason,
            id,
        )
        .execute(&mut *tx)
        .await
        .map_err(db_error)?;
        commit(tx).await
    }

    async fn staged_applies(&self) -> Result<Vec<ApplyRecord>, StoreError> {
        let rows = sqlx::query_as!(
            ApplyRow,
            "SELECT id, org_id, bundle_hash, previous_hash, applied_by, authorised_by, request_id, state,
               diff_json, diff_version, created_at, finished_at, abort_reason
             FROM applies WHERE state = 'staged' ORDER BY created_at, id"
        )
        .fetch_all(self.state.reader())
        .await
        .map_err(db_error)?;
        rows.into_iter().map(ApplyRecord::try_from).collect()
    }
}
