//! What the tool-secret tests add to the M05c harness: `projects` and `tool_servers` rows
//! seeded with plain SQL (M08f1 and M12d own those repositories), the records a put or delete
//! writes, and the directory that holds `state.db`.

use std::path::PathBuf;

use fort_core::ledger::payload::{EntryBody, ToolSecretDeleted, ToolSecretSet};
use fort_core::ledger::{Actor, LedgerDraft, StreamId, TimestampMs, ToolsRecord};
use fort_core::toolhost::{SecretKind, SecretName, ToolServerId};
use fort_core::{ActorRef, ProjectId};
use fort_store::StoreError;
use fort_store::repos::ToolSecretRepo;
use fort_store::types::SealedBlob;
use fort_toolhost::{SecretError, SecretRecords};
use ulid::Ulid;

use crate::support::Harness;

/// A live project.
pub async fn project(h: &Harness, n: u64) -> ProjectId {
    let id = ProjectId::from_ulid(Ulid::from_parts(1, n.into()));
    sqlx::query(
        "INSERT INTO projects (id, name, openshell_workspace, desired, state, created_at, \
         updated_at) VALUES (?, ?, ?, 'present', 'ready', 0, 0)",
    )
    .bind(id.to_string())
    .bind(format!("p{n}"))
    .bind(format!("ws{n}"))
    .execute(&h.raw)
    .await
    .expect("seed project");
    id
}

/// Soft-deletes `p`.
pub async fn soft_delete(h: &Harness, p: &ProjectId) {
    let sql = sqlx::query("UPDATE projects SET deleted_at = 1 WHERE id = ?");
    sql.bind(p.to_string())
        .execute(&h.raw)
        .await
        .expect("soft delete");
}

/// A tool server of `p` whose relay token is `token`.
pub async fn tool_server(h: &Harness, p: &ProjectId, token: &SealedBlob) -> ToolServerId {
    let id = ToolServerId::from_ulid(Ulid::from_parts(2, 1));
    sqlx::query(
        "INSERT INTO tool_servers (id, project_id, name, image_digest, spec_json, spec_version, \
         spec_hash, desired, status, relay_token_nonce, relay_token_ct, relay_token_kek_id, \
         created_at, updated_at) \
         VALUES (?, ?, 'ops', 'img@sha256:00', '{}', 1, ?, 'present', 'healthy', ?, ?, ?, 0, 0)",
    )
    .bind(id.to_string())
    .bind(p.to_string())
    .bind(vec![0_u8; 32])
    .bind(&token.nonce)
    .bind(&token.ciphertext)
    .bind(&token.kek_id)
    .execute(&h.raw)
    .await
    .expect("seed tool server");
    id
}

/// The stored relay token of `id`.
pub async fn relay_token(h: &Harness, id: &ToolServerId) -> SealedBlob {
    let (nonce, ciphertext, kek_id) = sqlx::query_as(
        "SELECT relay_token_nonce, relay_token_ct, relay_token_kek_id FROM tool_servers \
         WHERE id = ?",
    )
    .bind(id.to_string())
    .fetch_one(&h.raw)
    .await
    .expect("read relay token");
    SealedBlob {
        nonce,
        ciphertext,
        kek_id,
    }
}

/// The directory of `state.db` (and its WAL).
pub async fn state_dir(h: &Harness) -> PathBuf {
    let sql = "SELECT file FROM pragma_database_list WHERE name = 'main'";
    let file: String = sqlx::query_scalar(sql)
        .fetch_one(&h.raw)
        .await
        .expect("db path");
    PathBuf::from(file)
        .parent()
        .expect("a directory")
        .to_owned()
}

/// `put_sealed` with the record of `version`.
pub async fn put(
    h: &Harness,
    p: &ProjectId,
    n: &SecretName,
    kind: SecretKind,
    sealed: SealedBlob,
    version: u32,
) -> Result<u32, StoreError> {
    let by = ActorRef::system();
    let rec = Records.set(p, n, version, &by).expect("draft");
    h.store
        .put_sealed(p, n, kind, &sealed, version, &by, rec, None)
        .await
}

/// `delete` with its record.
pub async fn delete(h: &Harness, p: &ProjectId, n: &SecretName) -> Result<(), StoreError> {
    let by = ActorRef::system();
    let rec = Records.deleted(p, n, &by).expect("draft");
    ToolSecretRepo::delete(&h.store, p, n, &by, rec).await
}

/// A sealed-looking blob: `n` repeated, under `kek`.
pub fn blob(n: u8, kek: &str) -> SealedBlob {
    let kek_id = kek.to_owned();
    SealedBlob {
        nonce: vec![n; 12],
        ciphertext: vec![n; 32],
        kek_id,
    }
}

pub fn name(s: &str) -> SecretName {
    SecretName::new(s).expect("secret name")
}

/// `tool_secret_set`/`tool_secret_deleted` at `ts = 5` on the `system` stream.
pub struct Records;

fn draft(body: EntryBody) -> Result<ToolsRecord, SecretError> {
    let stream = StreamId::new("system");
    let (stream, actor) = (
        stream.map_err(|_| SecretError::Store)?,
        Actor::BreakGlass { uid: 0 },
    );
    LedgerDraft::new(stream, TimestampMs(5), actor, None, body).map_err(|_| SecretError::Store)
}

impl SecretRecords for Records {
    fn set(
        &self,
        p: &ProjectId,
        n: &SecretName,
        version: u32,
        by: &ActorRef,
    ) -> Result<ToolsRecord, SecretError> {
        let (project_id, name, by) = (*p, n.clone(), by.clone());
        draft(EntryBody::ToolSecretSet(
            ToolSecretSet {
                project_id,
                name,
                version,
                by,
            }
            .into(),
        ))
    }

    fn deleted(
        &self,
        p: &ProjectId,
        n: &SecretName,
        by: &ActorRef,
    ) -> Result<ToolsRecord, SecretError> {
        let (project_id, name, by) = (*p, n.clone(), by.clone());
        let body = ToolSecretDeleted {
            project_id,
            name,
            by,
        };
        draft(EntryBody::ToolSecretDeleted(body.into()))
    }
}

/// Each `ledger_outbox` row's kind and `payload_version` column, oldest first (`pending()` does
/// not return the column).
pub async fn outbox_versions(h: &Harness) -> Vec<(String, i64)> {
    sqlx::query_as("SELECT kind, payload_version FROM ledger_outbox ORDER BY id")
        .fetch_all(&h.raw)
        .await
        .expect("outbox versions")
}
