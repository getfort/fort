//! `ProviderRepo` (design/08 §6.1, M10c). No column holds a secret (RTM-005): parameters and
//! environment names only. Every ✉ write puts its ledger row in the same transaction, and a
//! write's op is issued and ended in the transactions that change the row, its last one with the
//! write's request record (`settle`).

use async_trait::async_trait;
use fort_core::ledger::SystemRecord;
use fort_core::provider::{
    ProviderEnv, ProviderId, ProviderName, ProviderParams, ProviderRecord, ProviderStatus,
};
use fort_core::runtime::OpId;
use fort_core::{ActorRef, ProjectId, TimestampMs};
use sqlx::SqliteConnection;

use super::api_requests::finish_request;
use super::approvals::rows::{begin, bytes32, commit, constraint, db_error, parse, ts, uint};
use super::outbox;
use super::projects::Res;
use super::runtime_ops::{finish_op, insert_op};
use super::shells::SqliteStore;
use crate::error::StoreError;
use crate::repos::ProviderRepo;
use crate::types::{BeginRotation, ProviderMeta, ProviderQuery, ProviderRow, Settle, Settled};

/// The `spec_version` of `spec_json` (design/08 §2.1's `ProviderParams`).
const SPEC_VERSION: i64 = 1;

/// One `providers` row as read.
struct Row {
    id: String,
    project_id: String,
    name: String,
    kind: String,
    credential_mode: String,
    spec_json: String,
    env_json: String,
    template_version: i64,
    profile_id: String,
    profile_sha256: Vec<u8>,
    status: String,
    recovery: Option<String>,
    openshell_request_id: String,
    created_at: i64,
    created_by: String,
    rotated_at: Option<i64>,
    rotated_by: Option<String>,
}

/// A `kebab-case` enum's text, as `fort-core` serializes it.
fn text(v: serde_json::Result<serde_json::Value>, what: &'static str) -> Res<String> {
    match v {
        Ok(serde_json::Value::String(s)) => Ok(s),
        _ => Err(StoreError::Constraint(what)),
    }
}

/// A stored enum text as a JSON string, for `serde_json::from_value`.
fn text_value(s: &str) -> serde_json::Value {
    serde_json::Value::String(s.to_owned())
}

/// `status` and `recovery` of `s`.
fn status_cols(s: &ProviderStatus) -> (&'static str, Option<&str>) {
    match s {
        ProviderStatus::Registering {} => ("registering", None),
        ProviderStatus::Ready {} => ("ready", None),
        ProviderStatus::Degraded { recovery } => ("degraded", Some(recovery.as_str())),
        ProviderStatus::Orphaned {} => ("orphaned", None),
        ProviderStatus::Deleting {} => ("deleting", None),
    }
}

fn status_of(status: &str, recovery: Option<String>) -> Res<ProviderStatus> {
    Ok(match (status, recovery) {
        ("registering", None) => ProviderStatus::Registering {},
        ("ready", None) => ProviderStatus::Ready {},
        ("degraded", Some(recovery)) => ProviderStatus::Degraded { recovery },
        ("orphaned", None) => ProviderStatus::Orphaned {},
        ("deleting", None) => ProviderStatus::Deleting {},
        _ => return Err(StoreError::Corrupt),
    })
}

fn json(v: serde_json::Result<String>, what: &'static str) -> Res<String> {
    v.map_err(|_| StoreError::Constraint(what))
}

impl TryFrom<Row> for ProviderRow {
    type Error = StoreError;

    fn try_from(r: Row) -> Res<Self> {
        let params: ProviderParams =
            serde_json::from_str(&r.spec_json).map_err(|_| StoreError::Corrupt)?;
        let env: ProviderEnv =
            serde_json::from_str(&r.env_json).map_err(|_| StoreError::Corrupt)?;
        Ok(Self {
            record: ProviderRecord {
                id: parse(&r.id)?,
                project_id: parse(&r.project_id)?,
                name: parse(&r.name)?,
                kind: serde_json::from_value(text_value(&r.kind))
                    .map_err(|_| StoreError::Corrupt)?,
                mode: serde_json::from_value(text_value(&r.credential_mode))
                    .map_err(|_| StoreError::Corrupt)?,
                params,
                template_version: uint(r.template_version)?,
                profile_id: r.profile_id,
                profile_sha256: bytes32(&r.profile_sha256)?,
                env,
                status: status_of(&r.status, r.recovery)?,
            },
            op: parse(&r.openshell_request_id)?,
            created_at: ts(r.created_at),
            created_by: parse(&r.created_by)?,
            rotated_at: r.rotated_at.map(ts),
            rotated_by: r.rotated_by.as_deref().map(parse).transpose()?,
        })
    }
}

/// The named rules, in the fake's order, before the insert.
async fn check_new(conn: &mut SqliteConnection, p: &ProviderRecord) -> Res<()> {
    let (project, name, profile, id) = (
        p.project_id.to_string(),
        p.name.as_str(),
        p.profile_id.as_str(),
        p.id.to_string(),
    );
    let found = sqlx::query!(
        "SELECT (SELECT 1 FROM projects WHERE id = ?1) AS project,
           (SELECT 1 FROM providers WHERE project_id = ?1 AND name = ?2) AS name,
           (SELECT 1 FROM providers WHERE profile_id = ?3) AS profile,
           (SELECT 1 FROM providers WHERE id = ?4) AS pkey",
        project,
        name,
        profile,
        id,
    )
    .fetch_one(&mut *conn)
    .await
    .map_err(db_error)?;
    let rules = [
        (found.project.is_none(), "providers_project"),
        (found.name.is_some(), "providers_name"),
        (found.profile.is_some(), "providers_profile"),
        (found.pkey.is_some(), "providers_pkey"),
    ];
    match rules.into_iter().find(|(broken, _)| *broken) {
        Some((_, rule)) => Err(StoreError::Constraint(rule)),
        None => Ok(()),
    }
}

fn found(rows: u64) -> Res<()> {
    if rows == 0 {
        return Err(StoreError::NotFound);
    }
    Ok(())
}

/// Sets the status and recovery of `id` on `conn`; `updated_at` only with a time.
async fn update_status(
    conn: &mut SqliteConnection,
    id: &ProviderId,
    s: &ProviderStatus,
    now: Option<TimestampMs>,
) -> Res<()> {
    let (status, recovery) = status_cols(s);
    let (id, now) = (id.to_string(), now.map(TimestampMs::as_millis));
    let done = sqlx::query!(
        "UPDATE providers SET status = ?1, recovery = ?2, updated_at = coalesce(?3, updated_at)
         WHERE id = ?4",
        status,
        recovery,
        now,
        id,
    )
    .execute(&mut *conn)
    .await
    .map_err(db_error)?;
    found(done.rows_affected())
}

/// Records a rotation of `id` by `by` at `at` on `conn`: the status back to `ready`.
async fn rotated(
    conn: &mut SqliteConnection,
    id: &ProviderId,
    by: &ActorRef,
    at: TimestampMs,
) -> Res<()> {
    let (id, by, at) = (id.to_string(), by.as_str(), at.as_millis());
    let done = sqlx::query!(
        "UPDATE providers SET rotated_at = ?1, rotated_by = ?2, status = 'ready',
           recovery = NULL, updated_at = ?1 WHERE id = ?3",
        at,
        by,
        id,
    )
    .execute(&mut *conn)
    .await
    .map_err(db_error)?;
    found(done.rows_affected())
}

/// Hard-deletes `id` on `conn`.
async fn delete_row(conn: &mut SqliteConnection, id: &ProviderId) -> Res<()> {
    let id = id.to_string();
    let done = sqlx::query!("DELETE FROM providers WHERE id = ?1", id)
        .execute(&mut *conn)
        .await
        .map_err(db_error)?;
    found(done.rows_affected())
}

#[async_trait]
impl ProviderRepo for SqliteStore {
    async fn insert(&self, p: &ProviderRecord, rec: SystemRecord) -> Res<()> {
        let m = ProviderMeta {
            op: OpId::from_random([0; 16]),
            created_by: ActorRef::system(),
            at: rec.ts(),
        };
        self.register(p, &m, Some(rec)).await
    }

    async fn register(
        &self,
        p: &ProviderRecord,
        m: &ProviderMeta,
        rec: Option<SystemRecord>,
    ) -> Res<()> {
        let (status, recovery) = status_cols(&p.status);
        let (kind, mode) = (
            text(serde_json::to_value(p.kind), "providers_kind")?,
            text(serde_json::to_value(p.mode), "providers_mode")?,
        );
        let (spec, env) = (
            json(serde_json::to_string(&p.params), "providers_spec")?,
            json(serde_json::to_string(&p.env), "providers_env")?,
        );
        let (id, project, name) = (p.id.to_string(), p.project_id.to_string(), p.name.as_str());
        let (template, digest) = (i64::from(p.template_version), p.profile_sha256.as_slice());
        let (op, by, at) = (m.op.to_string(), m.created_by.as_str(), m.at.as_millis());
        let mut tx = begin(&self.state).await?;
        check_new(&mut tx, p).await?;
        sqlx::query!(
            "INSERT INTO providers (id, project_id, name, kind, credential_mode, spec_json,
               spec_version, env_json, template_version, profile_id, profile_sha256, status,
               recovery, openshell_request_id, created_at, created_by, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?15)",
            id,
            project,
            name,
            kind,
            mode,
            spec,
            SPEC_VERSION,
            env,
            template,
            p.profile_id,
            digest,
            status,
            recovery,
            op,
            at,
            by,
        )
        .execute(&mut *tx)
        .await
        .map_err(constraint("providers"))?;
        outbox::insert(&mut tx, rec.as_slice()).await?;
        commit(tx).await
    }

    async fn set_status(
        &self,
        id: &ProviderId,
        s: ProviderStatus,
        rec: Option<SystemRecord>,
    ) -> Res<()> {
        let now = rec.as_ref().map(SystemRecord::ts);
        let mut tx = begin(&self.state).await?;
        update_status(&mut tx, id, &s, now).await?;
        outbox::insert(&mut tx, rec.as_slice()).await?;
        commit(tx).await
    }

    async fn mark_rotated(&self, id: &ProviderId, by: &ActorRef, rec: SystemRecord) -> Res<()> {
        let (id, by, at) = (id.to_string(), by.as_str(), rec.ts().as_millis());
        let mut tx = begin(&self.state).await?;
        let done = sqlx::query!(
            "UPDATE providers SET rotated_at = ?1, rotated_by = ?2, updated_at = ?1 WHERE id = ?3",
            at,
            by,
            id,
        )
        .execute(&mut *tx)
        .await
        .map_err(db_error)?;
        found(done.rows_affected())?;
        outbox::insert(&mut tx, &[rec]).await?;
        commit(tx).await
    }

    async fn delete(&self, id: &ProviderId, rec: SystemRecord) -> Res<()> {
        let mut tx = begin(&self.state).await?;
        delete_row(&mut tx, id).await?;
        outbox::insert(&mut tx, &[rec]).await?;
        commit(tx).await
    }

    async fn list(&self, q: ProviderQuery) -> Res<Vec<ProviderRecord>> {
        Ok(self.rows(q).await?.into_iter().map(|r| r.record).collect())
    }

    async fn get_by_name(&self, p: &ProjectId, name: &ProviderName) -> Res<Option<ProviderRow>> {
        let (project, name) = (p.to_string(), name.as_str());
        let row = sqlx::query_as!(
            Row,
            "SELECT v.id, v.project_id, v.name, v.kind, v.credential_mode, v.spec_json, v.env_json,
               v.template_version, v.profile_id, v.profile_sha256, v.status, v.recovery,
               v.openshell_request_id, v.created_at, v.created_by, v.rotated_at, v.rotated_by
             FROM providers v JOIN projects p ON p.id = v.project_id
             WHERE v.project_id = ?1 AND v.name = ?2",
            project,
            name,
        )
        .fetch_optional(self.state.reader())
        .await
        .map_err(db_error)?;
        row.map(ProviderRow::try_from).transpose()
    }

    async fn rows(&self, q: ProviderQuery) -> Res<Vec<ProviderRow>> {
        let (org, project) = (q.org.as_str(), q.project.map(|p| p.to_string()));
        let status = q.status.as_ref().map(|s| status_cols(s).0);
        let rows = sqlx::query_as!(
            Row,
            "SELECT v.id, v.project_id, v.name, v.kind, v.credential_mode, v.spec_json, v.env_json,
               v.template_version, v.profile_id, v.profile_sha256, v.status, v.recovery,
               v.openshell_request_id, v.created_at, v.created_by, v.rotated_at, v.rotated_by
             FROM providers v JOIN projects p ON p.id = v.project_id
             WHERE p.org_id = ?1 AND (?2 IS NULL OR v.project_id = ?2)
               AND (?3 IS NULL OR v.status = ?3)
             ORDER BY p.name, v.name",
            org,
            project,
            status,
        )
        .fetch_all(self.state.reader())
        .await
        .map_err(db_error)?;
        rows.into_iter().map(ProviderRow::try_from).collect()
    }

    async fn set_op(&self, id: &ProviderId, op: OpId, at: TimestampMs) -> Res<()> {
        let (id, op, at) = (id.to_string(), op.to_string(), at.as_millis());
        let done = sqlx::query!(
            "UPDATE providers SET openshell_request_id = ?1, updated_at = ?2 WHERE id = ?3",
            op,
            at,
            id,
        )
        .execute(self.state.writer())
        .await
        .map_err(db_error)?;
        found(done.rows_affected())
    }

    async fn begin_rotation(&self, b: BeginRotation) -> Res<()> {
        let spec = json(serde_json::to_string(&b.params), "providers_spec")?;
        let (id, op, at) = (b.id.to_string(), b.op.id.to_string(), b.op.now.as_millis());
        let mut tx = begin(&self.state).await?;
        let done = sqlx::query!(
            "UPDATE providers SET spec_json = ?1, openshell_request_id = ?2, updated_at = ?3
             WHERE id = ?4",
            spec,
            op,
            at,
            id,
        )
        .execute(&mut *tx)
        .await
        .map_err(db_error)?;
        found(done.rows_affected())?;
        insert_op(&mut tx, b.op).await?;
        commit(tx).await
    }

    async fn settle(&self, d: Settle) -> Res<()> {
        let mut tx = begin(&self.state).await?;
        match &d.to {
            Settled::Status(st) => update_status(&mut tx, &d.id, st, Some(d.at)).await?,
            Settled::Rotated { by } => rotated(&mut tx, &d.id, by, d.at).await?,
            Settled::Deleted => delete_row(&mut tx, &d.id).await?,
        }
        if let Some((op, outcome)) = d.op {
            finish_op(&mut tx, op, outcome, d.at).await?;
        }
        outbox::insert(&mut tx, d.rec.as_slice()).await?;
        if let Some(r) = &d.request {
            finish_request(&mut tx, &r.key, &r.result_json, d.at, r.since).await?;
        }
        commit(tx).await
    }
}
