//! [`SealedSecrets`]: [`ToolSecrets`] over `ToolSecretRepo` and a [`Kek`] (design/10 §2.3). The
//! repository sees only sealed bytes; plaintext lives in [`SecretValue`] and zeroised buffers.

use std::sync::Arc;

use async_trait::async_trait;
use fort_core::ledger::ToolsRecord;
use fort_core::toolhost::{SecretKind, SecretMeta, SecretName, ToolServerName};
use fort_core::{ActorRef, ProjectId};
use fort_store::StoreError;
use fort_store::repos::ToolSecretRepo;
use fort_store::types::{RequestKey, SecretOwner, StoredSecret};
use serde::Deserialize;
use tokio::sync::Mutex;
use zeroize::Zeroizing;

use super::aad::{aad, from_blob, to_blob};
use super::{Kek, KekId, RevealKey, SecretError, SecretValue, ToolSecrets};

/// The largest value, in bytes (design/10 §2.3).
const MAX_VALUE: usize = 64 * 1024;
/// The most secrets one project holds (design/10 §2.3).
const MAX_PER_PROJECT: usize = 256;

/// Builds the ledger records a put or a delete writes in its own transaction
/// (`tool_secret_set {project_id, name, version, by}`, `tool_secret_deleted {project_id, name, by}`,
/// payload version 2, R52), on the
/// `system` stream (owner decision on PR #66). The caller supplies it because the record's
/// actor is the API caller, which only the RPC layer (M12a2) knows.
pub trait SecretRecords: Send + Sync {
    /// The record of setting `version` of a secret.
    fn set(
        &self,
        project: &ProjectId,
        name: &SecretName,
        version: u32,
        by: &ActorRef,
    ) -> Result<ToolsRecord, SecretError>;
    /// The record of deleting a secret.
    fn deleted(
        &self,
        project: &ProjectId,
        name: &SecretName,
        by: &ActorRef,
    ) -> Result<ToolsRecord, SecretError>;
}

/// The tool secret store: seals under `kek` with AAD bound to project, name, version and kind
/// (TLH-005), and persists only through `repo`.
pub struct SealedSecrets<R: ?Sized, K: ?Sized> {
    repo: Arc<R>,
    kek: Arc<K>,
    records: Arc<dyn SecretRecords>,
}

/// One writer at a time, across every [`SealedSecrets`] of the process: the version is sealed
/// into the value, so it is read, sealed and written under this lock, held by a task of its
/// own until the write finishes. `fortd` is the only process that writes `state.db`, and only
/// this store calls `put_sealed` and `delete`. The store itself also refuses, before writing, a
/// value sealed for another version than the next (`put_sealed`'s `version`), so even a second
/// writer could not leave a row that does not open.
static WRITER: Mutex<()> = Mutex::const_new(());

impl<R: ?Sized, K: ?Sized> SealedSecrets<R, K> {
    /// The store over `repo`, sealing with `kek` and recording through `records`.
    pub fn new(repo: Arc<R>, kek: Arc<K>, records: Arc<dyn SecretRecords>) -> Self {
        Self { repo, kek, records }
    }
}

/// A `registry` value: exactly these three strings, held in zeroised buffers while checked.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
#[allow(dead_code, reason = "parsed only to check the shape")]
struct RegistryValue {
    server: Zeroizing<String>,
    username: Zeroizing<String>,
    password: Zeroizing<String>,
}

/// Whether `bytes` is a JSON object of exactly the three registry strings. A derived struct
/// would also accept the array `["server","username","password"]`, so an object is required.
/// (`serde_json`'s scratch buffer for escaped strings is not zeroised; the value itself is.)
fn is_registry(bytes: &[u8]) -> bool {
    bytes.trim_ascii_start().first() == Some(&b'{')
        && serde_json::from_slice::<RegistryValue>(bytes).is_ok()
}

#[allow(clippy::needless_pass_by_value, reason = "the `map_err` adapter")]
fn store(e: StoreError) -> SecretError {
    match e {
        StoreError::NotFound => SecretError::NotFound,
        // The store's refusal does not say which tool server; no caller shows the name.
        StoreError::Constraint("tool_secret_in_use") => {
            ToolServerName::new("unnamed").map_or(SecretError::Store, SecretError::InUse)
        }
        _ => SecretError::Store,
    }
}

/// The metadata of a stored secret; a relay token under a secret's key is corrupt.
fn meta(stored: StoredSecret) -> Result<(SecretMeta, StoredSecret), SecretError> {
    match &stored.owner {
        SecretOwner::Secret(m) => Ok((m.clone(), stored)),
        SecretOwner::RelayToken(_) => Err(SecretError::Store),
    }
}

async fn read<R: ToolSecretRepo + ?Sized>(
    repo: &R,
    project: &ProjectId,
    name: &SecretName,
) -> Result<Option<(SecretMeta, StoredSecret)>, SecretError> {
    let stored = repo.get_sealed(project, name).await.map_err(store)?;
    stored.map(meta).transpose()
}

/// The version a put writes: one past the stored one, or 1 for a new name in a project that is
/// not full.
async fn next_version<R: ToolSecretRepo + ?Sized>(
    repo: &R,
    project: &ProjectId,
    name: &SecretName,
) -> Result<u32, SecretError> {
    if let Some((m, _)) = read(repo, project, name).await? {
        return m.version.checked_add(1).ok_or(SecretError::Store);
    }
    if repo.list_meta(project).await.map_err(store)?.len() >= MAX_PER_PROJECT {
        return Err(SecretError::TooLarge);
    }
    Ok(1)
}

/// What a put needs once it owns the writer lock.
struct Put {
    project: ProjectId,
    name: SecretName,
    kind: SecretKind,
    value: SecretValue,
    by: ActorRef,
    /// Recorded with the write, in its transaction (`put_recorded`).
    request: Option<RequestKey>,
}

impl<R, K> SealedSecrets<R, K>
where
    R: ToolSecretRepo + ?Sized + 'static,
    K: Kek + ?Sized + 'static,
{
    /// Read, seal and write under the writer lock. Runs in its own task (see `locked`).
    async fn put_locked(
        repo: &R,
        kek: &K,
        records: &dyn SecretRecords,
        p: Put,
    ) -> Result<SecretMeta, SecretError> {
        let (project, name, kind, by) = (&p.project, &p.name, p.kind, &p.by);
        let version = next_version(repo, project, name).await?;
        let sealed = kek.seal(&aad(project, name, version, kind), p.value.expose())?;
        drop(p.value);
        let rec = records.set(project, name, version, by)?;
        let blob = to_blob(sealed);
        let request = p.request.as_ref();
        let written = repo
            .put_sealed(project, name, kind, &blob, version, by, rec, request)
            .await;
        // The store refuses a stale `version` itself; a store that still wrote another one holds
        // a value that cannot open, so the put is not reported as done.
        if written.map_err(store)? != version {
            return Err(SecretError::Store);
        }
        match read(repo, project, name).await? {
            Some((m, _)) if m.version == version && m.kind == kind => Ok(m),
            _ => Err(SecretError::Store),
        }
    }

    /// Runs `work` in its own task holding the process-wide writer lock until it finishes, so
    /// a caller cancelled mid-commit cannot release the lock while its transaction is still
    /// queued and let another put seal for a version about to change.
    async fn locked<T, F>(work: F) -> Result<T, SecretError>
    where
        T: Send + 'static,
        F: Future<Output = Result<T, SecretError>> + Send + 'static,
    {
        let task = tokio::spawn(async move {
            let _writer = WRITER.lock().await;
            work.await
        });
        task.await.map_err(|_| SecretError::Store)?
    }

    /// `put` and `put_recorded`: the checks, then the locked write.
    #[allow(clippy::too_many_arguments, reason = "put's arguments and the request")]
    async fn put_with(
        &self,
        project: &ProjectId,
        name: &SecretName,
        kind: SecretKind,
        value: SecretValue,
        by: &ActorRef,
        request: Option<RequestKey>,
    ) -> Result<SecretMeta, SecretError> {
        if value.len() > MAX_VALUE {
            return Err(SecretError::TooLarge);
        }
        if kind == SecretKind::Registry && !is_registry(value.expose()) {
            return Err(SecretError::InvalidRegistry);
        }
        let (repo, kek, records) = (self.repo.clone(), self.kek.clone(), self.records.clone());
        let (project, name, by) = (*project, name.clone(), by.clone());
        let put = Put {
            project,
            name,
            kind,
            value,
            by,
            request,
        };
        Self::locked(async move { Self::put_locked(&*repo, &*kek, &*records, put).await }).await
    }
}

#[async_trait]
impl<R, K> ToolSecrets for SealedSecrets<R, K>
where
    R: ToolSecretRepo + ?Sized + 'static,
    K: Kek + ?Sized + 'static,
{
    async fn put(
        &self,
        project: &ProjectId,
        name: &SecretName,
        kind: SecretKind,
        value: SecretValue,
        by: &ActorRef,
    ) -> Result<SecretMeta, SecretError> {
        self.put_with(project, name, kind, value, by, None).await
    }

    async fn put_recorded(
        &self,
        project: &ProjectId,
        name: &SecretName,
        kind: SecretKind,
        value: SecretValue,
        by: &ActorRef,
        request: &RequestKey,
    ) -> Result<SecretMeta, SecretError> {
        let request = Some(request.clone());
        self.put_with(project, name, kind, value, by, request).await
    }

    fn fingerprint(
        &self,
        by: &ActorRef,
        project: &ProjectId,
        name: &SecretName,
        kind: SecretKind,
        value: &SecretValue,
    ) -> Result<([u8; 32], KekId), SecretError> {
        // The caller, project, name and kind are bound too: one value under another name is
        // another put, and another caller holding the id learns nothing about the value from it.
        let mut data = Zeroizing::new(Vec::with_capacity(96 + value.len()));
        for part in [
            by.as_str().as_bytes(),
            project.to_string().as_bytes(),
            name.as_str().as_bytes(),
            &[kind as u8],
        ] {
            data.extend_from_slice(part);
            data.push(0);
        }
        data.extend_from_slice(value.expose());
        Ok((self.kek.fingerprint(&data)?, self.kek.id()))
    }

    async fn list(&self, project: &ProjectId) -> Result<Vec<SecretMeta>, SecretError> {
        self.repo.list_meta(project).await.map_err(store)
    }

    async fn delete(
        &self,
        project: &ProjectId,
        name: &SecretName,
        by: &ActorRef,
    ) -> Result<(), SecretError> {
        let rec = self.records.deleted(project, name, by)?;
        let (repo, project, name, by) = (self.repo.clone(), *project, name.clone(), by.clone());
        let work = async move { repo.delete(&project, &name, &by, rec).await.map_err(store) };
        Self::locked(work).await
    }

    async fn reveal(
        &self,
        project: &ProjectId,
        name: &SecretName,
        key: &RevealKey,
    ) -> Result<(SecretValue, u32), SecretError> {
        let found = read(&*self.repo, project, name).await?;
        let (m, stored) = found.ok_or(SecretError::NotFound)?;
        if m.project != *project || m.name != *name {
            return Err(SecretError::Store);
        }
        let aad = aad(&m.project, &m.name, m.version, m.kind);
        let mut plain = self.kek.open(key, &aad, &from_blob(&stored.sealed)?)?;
        Ok((SecretValue::new(std::mem::take(&mut *plain)), m.version))
    }
}

#[cfg(test)]
#[path = "store_tests.rs"]
mod tests;
