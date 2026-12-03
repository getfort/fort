//! `ToolSecretRepo` over `tool_secrets` (design/10 §6, design/15 §2.2). The rows hold sealed
//! bytes only; sealing and opening are `fort-toolhost`'s (TLH-005). Only the latest version is
//! kept, and each put or delete writes its ledger record in the same transaction (LED-017).

use async_trait::async_trait;
use fort_core::ledger::ToolsRecord;
use fort_core::toolhost::{SecretKind, SecretMeta, SecretName, ToolServerId};
use fort_core::{ActorRef, OrgId, ProjectId};

use super::approvals::rows::{Tx, begin, commit, constraint, db_error, parse, ts, uint};
use super::shells::SqliteStore;
use super::{api_requests, outbox};
use crate::error::StoreError;
use crate::repos::ToolSecretRepo;
use crate::types::{RequestKey, ResealError, SealedBlob, SecretOwner, StoredSecret};

/// The `tool_secrets.kind` text.
const fn kind_text(kind: SecretKind) -> &'static str {
    match kind {
        SecretKind::Opaque => "opaque",
        SecretKind::Registry => "registry",
    }
}

fn kind_of(text: &str) -> Result<SecretKind, StoreError> {
    match text {
        "opaque" => Ok(SecretKind::Opaque),
        "registry" => Ok(SecretKind::Registry),
        _ => Err(StoreError::Corrupt),
    }
}

/// The only sealing this store holds (design/15 §2.2 `alg`, `aad_context`): fort-toolhost
/// seals with AES-256-GCM under the v1 AAD, so a row naming another is refused (`Corrupt`)
/// before its ciphertext is returned or re-sealed.
const ALG: &str = "aes-256-gcm";
const AAD_CONTEXT: &str = "fort/toolsecret/v1";

/// One `tool_secrets` row.
struct Row {
    project_id: String,
    name: String,
    kind: String,
    version: i64,
    alg: String,
    aad_context: String,
    kek_id: String,
    nonce: Vec<u8>,
    ciphertext: Vec<u8>,
    created_at: i64,
    created_by: String,
    updated_at: i64,
    updated_by: String,
}

impl Row {
    fn meta(&self) -> Result<SecretMeta, StoreError> {
        Ok(SecretMeta {
            project: parse(&self.project_id)?,
            name: parse(&self.name)?,
            kind: kind_of(&self.kind)?,
            version: uint(self.version)?,
            created_by: parse(&self.created_by)?,
            updated_by: parse(&self.updated_by)?,
            created_at: ts(self.created_at),
            updated_at: ts(self.updated_at),
        })
    }

    fn stored(self) -> Result<StoredSecret, StoreError> {
        if self.alg != ALG || self.aad_context != AAD_CONTEXT {
            return Err(StoreError::Corrupt);
        }
        Ok(StoredSecret {
            owner: SecretOwner::Secret(self.meta()?),
            sealed: SealedBlob {
                nonce: self.nonce,
                ciphertext: self.ciphertext,
                kek_id: self.kek_id,
            },
        })
    }
}

/// One value `reseal_all` re-seals: a secret by `(project_id, name)` or a relay token by
/// tool-server id.
enum Key {
    Secret(String, String),
    RelayToken(String),
}

/// Every sealed value, read inside `tx`.
async fn sealed_values(tx: &mut Tx) -> Result<Vec<(Key, StoredSecret)>, StoreError> {
    let rows = sqlx::query_as!(
        Row,
        "SELECT project_id, name, kind, version, alg, aad_context, kek_id, nonce, ciphertext,
                created_at, created_by, updated_at, updated_by
         FROM tool_secrets ORDER BY project_id, name"
    )
    .fetch_all(&mut **tx)
    .await
    .map_err(db_error)?;
    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        let key = Key::Secret(row.project_id.clone(), row.name.clone());
        out.push((key, row.stored()?));
    }
    let tokens = sqlx::query!(
        r#"SELECT id, relay_token_nonce AS "nonce!", relay_token_ct AS "ct!",
                  relay_token_kek_id AS "kek_id!"
           FROM tool_servers WHERE relay_token_ct IS NOT NULL ORDER BY id"#
    )
    .fetch_all(&mut **tx)
    .await
    .map_err(db_error)?;
    for row in tokens {
        let owner = SecretOwner::RelayToken(parse::<ToolServerId>(&row.id)?);
        let sealed = SealedBlob {
            nonce: row.nonce,
            ciphertext: row.ct,
            kek_id: row.kek_id,
        };
        out.push((Key::RelayToken(row.id), StoredSecret { owner, sealed }));
    }
    Ok(out)
}

/// The re-sealed values; any `ResealError` is `Corrupt` and nothing is written.
fn reseal(
    values: Vec<(Key, StoredSecret)>,
    f: &(dyn for<'a> Fn(&'a StoredSecret) -> Result<SealedBlob, ResealError> + Sync),
) -> Result<Vec<(Key, SealedBlob)>, StoreError> {
    values
        .into_iter()
        .map(|(key, stored)| Ok((key, f(&stored).map_err(|_| StoreError::Corrupt)?)))
        .collect()
}

/// Writes re-sealed values inside `tx`.
async fn write_resealed(tx: &mut Tx, values: &[(Key, SealedBlob)]) -> Result<(), StoreError> {
    for (key, s) in values {
        match key {
            Key::Secret(project, name) => sqlx::query!(
                "UPDATE tool_secrets SET kek_id = ?3, nonce = ?4, ciphertext = ?5
                 WHERE project_id = ?1 AND name = ?2",
                project,
                name,
                s.kek_id,
                s.nonce,
                s.ciphertext,
            )
            .execute(&mut **tx)
            .await
            .map_err(constraint("tool_secrets"))?,
            Key::RelayToken(id) => sqlx::query!(
                "UPDATE tool_servers
                 SET relay_token_nonce = ?2, relay_token_ct = ?3, relay_token_kek_id = ?4
                 WHERE id = ?1",
                id,
                s.nonce,
                s.ciphertext,
                s.kek_id,
            )
            .execute(&mut **tx)
            .await
            .map_err(constraint("tool_servers"))?,
        };
    }
    Ok(())
}

/// Inserts version 1 of a secret of a live project; a missing or deleted project is
/// `NotFound` and nothing is written.
async fn insert_first(
    tx: &mut Tx,
    [project, name, kind, by]: [&str; 4],
    s: &SealedBlob,
    at: i64,
) -> Result<(), StoreError> {
    let inserted = sqlx::query!(
        "INSERT INTO tool_secrets (org_id, project_id, name, kind, version, kek_id, nonce,
                                   ciphertext, created_at, created_by, updated_at, updated_by)
         SELECT org_id, id, ?2, ?3, 1, ?4, ?5, ?6, ?7, ?8, ?7, ?8
         FROM projects WHERE id = ?1 AND deleted_at IS NULL",
        project,
        name,
        kind,
        s.kek_id,
        s.nonce,
        s.ciphertext,
        at,
        by,
    )
    .execute(&mut **tx)
    .await
    .map_err(constraint("tool_secrets"))?
    .rows_affected();
    if inserted == 0 {
        return Err(StoreError::NotFound);
    }
    Ok(())
}

#[async_trait]
impl ToolSecretRepo for SqliteStore {
    async fn put_sealed(
        &self,
        p: &ProjectId,
        n: &SecretName,
        k: SecretKind,
        s: &SealedBlob,
        version: u32,
        by: &ActorRef,
        rec: ToolsRecord,
        req: Option<&RequestKey>,
    ) -> Result<u32, StoreError> {
        let (project, name, kind) = (p.to_string(), n.as_str(), kind_text(k));
        let (by, at) = (by.to_string(), rec.ts().as_millis());
        let mut tx = begin(&self.state).await?;
        let current = sqlx::query_scalar!(
            "SELECT version FROM tool_secrets WHERE project_id = ?1 AND name = ?2",
            project,
            name,
        )
        .fetch_optional(&mut *tx)
        .await
        .map_err(db_error)?;
        let next = match current {
            Some(stored) => stored.checked_add(1).ok_or(StoreError::Corrupt)?,
            None => 1,
        };
        // Before any write: a value sealed for another version is refused, and dropping `tx`
        // rolls back, so no row, request or ledger record changes (TLH-005).
        if next != i64::from(version) {
            return Err(StoreError::Conflict);
        }
        // A secret of a missing or deleted project is refused on both paths: nothing is written.
        let version = if current.is_some() {
            uint(next)?;
            let updated = sqlx::query!(
                "UPDATE tool_secrets
                 SET kind = ?3, version = ?4, kek_id = ?5, nonce = ?6, ciphertext = ?7,
                     updated_at = ?8, updated_by = ?9, alg = ?10, aad_context = ?11
                 WHERE project_id = ?1 AND name = ?2
                   AND EXISTS (SELECT 1 FROM projects WHERE id = ?1 AND deleted_at IS NULL)",
                project,
                name,
                kind,
                next,
                s.kek_id,
                s.nonce,
                s.ciphertext,
                at,
                by,
                ALG,
                AAD_CONTEXT,
            )
            .execute(&mut *tx)
            .await
            .map_err(constraint("tool_secrets"))?
            .rows_affected();
            if updated == 0 {
                return Err(StoreError::NotFound);
            }
            next
        } else {
            insert_first(&mut tx, [&project, name, kind, &by], s, at).await?;
            1
        };
        if let Some(req) = req {
            record_request(&mut tx, req, [&project, name], at).await?;
        }
        outbox::insert(&mut tx, &[rec]).await?;
        commit(tx).await?;
        uint(version)
    }

    async fn get_sealed(
        &self,
        p: &ProjectId,
        n: &SecretName,
    ) -> Result<Option<StoredSecret>, StoreError> {
        let (project, name) = (p.to_string(), n.as_str());
        let row = sqlx::query_as!(
            Row,
            "SELECT project_id, name, kind, version, alg, aad_context, kek_id, nonce, ciphertext,
                    created_at, created_by, updated_at, updated_by
             FROM tool_secrets WHERE project_id = ?1 AND name = ?2",
            project,
            name,
        )
        .fetch_optional(self.state.reader())
        .await
        .map_err(db_error)?;
        row.map(Row::stored).transpose()
    }

    async fn list_meta(&self, p: &ProjectId) -> Result<Vec<SecretMeta>, StoreError> {
        let project = p.to_string();
        let rows = sqlx::query_as!(
            Row,
            "SELECT project_id, name, kind, version, alg, aad_context, kek_id, nonce, ciphertext,
                    created_at, created_by, updated_at, updated_by
             FROM tool_secrets WHERE project_id = ?1 ORDER BY name",
            project,
        )
        .fetch_all(self.state.reader())
        .await
        .map_err(db_error)?;
        rows.iter().map(Row::meta).collect()
    }

    async fn delete(
        &self,
        p: &ProjectId,
        n: &SecretName,
        _by: &ActorRef,
        rec: ToolsRecord,
    ) -> Result<(), StoreError> {
        let (project, name) = (p.to_string(), n.as_str());
        let mut tx = begin(&self.state).await?;
        // In the same write transaction as the delete (owner decision on #143): a tool server
        // the bundle still wants, in this project, that names the secret refuses it. An apply
        // committed first is seen; one after cannot be undone by this delete.
        let specs = sqlx::query_scalar!(
            "SELECT spec_json FROM tool_servers
             WHERE project_id = ?1 AND desired = 'present' AND deleted_at IS NULL",
            project,
        )
        .fetch_all(&mut *tx)
        .await
        .map_err(db_error)?;
        let mut in_use = false;
        for spec in &specs {
            in_use |= names_secret(spec, name)?;
        }
        if in_use {
            return Err(StoreError::Constraint("tool_secret_in_use"));
        }
        let deleted = sqlx::query!(
            "DELETE FROM tool_secrets WHERE project_id = ?1 AND name = ?2",
            project,
            name,
        )
        .execute(&mut *tx)
        .await
        .map_err(db_error)?
        .rows_affected();
        if deleted == 0 {
            return Err(StoreError::NotFound);
        }
        outbox::insert(&mut tx, &[rec]).await?;
        commit(tx).await
    }

    async fn reseal_all(
        &self,
        f: &(dyn for<'a> Fn(&'a StoredSecret) -> Result<SealedBlob, ResealError> + Sync),
    ) -> Result<u64, StoreError> {
        let mut tx = begin(&self.state).await?;
        let resealed = reseal(sealed_values(&mut tx).await?, f)?;
        write_resealed(&mut tx, &resealed).await?;
        commit(tx).await?;
        u64::try_from(resealed.len()).map_err(|_| StoreError::Corrupt)
    }
}

/// Whether a tool server's `spec_json` names `secret` as a credential or as `registry_auth`;
/// a spec that does not parse is `Corrupt`, so the delete is refused (ARC-016: JSON is read here).
fn names_secret(spec_json: &str, secret: &str) -> Result<bool, StoreError> {
    let spec: serde_json::Value =
        serde_json::from_str(spec_json).map_err(|_| StoreError::Corrupt)?;
    let named =
        |v: Option<&serde_json::Value>| v.and_then(serde_json::Value::as_str) == Some(secret);
    let credentials = spec
        .get("credentials")
        .and_then(serde_json::Value::as_array);
    Ok(named(spec.get("registry_auth"))
        || credentials.is_some_and(|c| c.iter().any(|c| named(c.get("secret")))))
}

/// How long a request record answers retries (API-007).
const REQUEST_TTL_MS: i64 = 24 * 60 * 60 * 1000;

/// Records `req` with the secret's metadata as just written, in the write's transaction. An
/// expired record of the same id is replaced; an unexpired one is `Constraint("api_requests")`.
async fn record_request(
    tx: &mut Tx,
    req: &RequestKey,
    [project, name]: [&str; 2],
    at: i64,
) -> Result<(), StoreError> {
    let row = sqlx::query_as!(
        Row,
        "SELECT project_id, name, kind, version, alg, aad_context, kek_id, nonce, ciphertext,
                created_at, created_by, updated_at, updated_by
         FROM tool_secrets WHERE project_id = ?1 AND name = ?2",
        project,
        name,
    )
    .fetch_one(&mut **tx)
    .await
    .map_err(db_error)?;
    let result = serde_json::to_string(&row.meta()?).map_err(|_| StoreError::Corrupt)?;
    let (at, since) = (ts(at), ts(at.saturating_sub(REQUEST_TTL_MS)));
    api_requests::insert_request(tx, &OrgId::default(), req, &result, at, since).await
}
