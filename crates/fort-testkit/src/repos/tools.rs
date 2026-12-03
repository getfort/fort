//! `ToolServerRepo` and `ToolSecretRepo` (ciphertext only); the request records are in
//! `requests`, the providers in `providers`.

use async_trait::async_trait;
use fort_core::ledger::ToolsRecord;
use fort_core::toolhost::{
    SecretKind, SecretMeta, SecretName, ToolServerId, ToolServerState, ToolServerStatus,
};
use fort_core::{ActorRef, ProjectId};
use fort_store::StoreError;
use fort_store::repos::{ToolSecretRepo, ToolServerRepo};
use fort_store::types::{
    Desired, PageOf, RequestKey, ResealError, SealedBlob, SecretOwner, SpecRefresh, StoredSecret,
    TimestampMs, ToolServerQuery, ToolServerRecord,
};

use super::requests::request_since;
use super::{FakeStore, PROBE_PROJECT, SecretRow, State, paged};

impl State {
    fn project_name(&self, id: &ProjectId) -> &str {
        self.projects.get(id).map_or("", |p| p.name.as_str())
    }

    fn tool_server(&mut self, id: &ToolServerId) -> Result<&mut ToolServerRecord, StoreError> {
        self.tool_servers.get_mut(id).ok_or(StoreError::NotFound)
    }

    fn put_secret(
        &mut self,
        key: (ProjectId, SecretName),
        k: SecretKind,
        sealed: &SealedBlob,
        by: &ActorRef,
        at: TimestampMs,
    ) -> Result<u32, StoreError> {
        if !self.projects.contains_key(&key.0) {
            return Err(StoreError::Constraint("tool_secrets_project"));
        }
        let meta = match self.secrets.get(&key) {
            Some(row) => SecretMeta {
                kind: k,
                version: row.meta.version.saturating_add(1),
                updated_by: by.clone(),
                updated_at: at,
                ..row.meta.clone()
            },
            None => SecretMeta {
                project: key.0,
                name: key.1.clone(),
                kind: k,
                version: 1,
                created_by: by.clone(),
                updated_by: by.clone(),
                created_at: at,
                updated_at: at,
            },
        };
        let version = meta.version;
        let sealed = sealed.clone();
        self.secrets.insert(key, SecretRow { meta, sealed });
        Ok(version)
    }

    /// Re-seals every value through `f`; the caller's transaction rolls back on `Err`.
    fn reseal(
        &mut self,
        f: &impl Fn(StoredSecret) -> Result<SealedBlob, ResealError>,
    ) -> Result<u64, StoreError> {
        let mut n = 0u64;
        for row in self.secrets.values_mut() {
            let stored = StoredSecret {
                owner: SecretOwner::Secret(row.meta.clone()),
                sealed: row.sealed.clone(),
            };
            row.sealed = f(stored).map_err(|_| StoreError::Corrupt)?;
            n = n.saturating_add(1);
        }
        for t in self.tool_servers.values_mut() {
            let Some(sealed) = t.relay_token.clone() else {
                continue;
            };
            let stored = StoredSecret {
                owner: SecretOwner::RelayToken(t.id),
                sealed,
            };
            t.relay_token = Some(f(stored).map_err(|_| StoreError::Corrupt)?);
            n = n.saturating_add(1);
        }
        Ok(n)
    }
}

#[async_trait]
impl ToolServerRepo for FakeStore {
    async fn list(&self, q: ToolServerQuery) -> Result<PageOf<ToolServerRecord>, StoreError> {
        self.read(|s| {
            let mut rows: Vec<(String, ToolServerRecord)> = s
                .tool_servers
                .values()
                .filter(|t| {
                    t.org_id == q.org
                        && q.project.is_none_or(|p| t.project_id == p)
                        && (q.include_deleted || t.deleted_at.is_none())
                })
                .map(|t| {
                    let key = format!(
                        "{}/{}/{}",
                        s.project_name(&t.project_id),
                        t.name.as_str(),
                        t.id
                    );
                    (key, t.clone())
                })
                .collect();
            rows.sort_by(|a, b| a.0.cmp(&b.0));
            paged(rows, &q.page)
        })
    }

    async fn desired_all(&self) -> Result<Vec<ToolServerRecord>, StoreError> {
        self.read(|s| {
            Ok(s.tool_servers
                .values()
                .filter(|t| {
                    t.deleted_at.is_none() && s.project_name(&t.project_id) != PROBE_PROJECT
                })
                .cloned()
                .collect())
        })
    }

    async fn set_status(
        &self,
        id: &ToolServerId,
        st: &ToolServerStatus,
        now: TimestampMs,
    ) -> Result<(), StoreError> {
        self.write(|s| {
            let t = s.tool_server(id)?;
            t.state = st.state;
            t.container_id.clone_from(&st.container_id);
            t.restarts = st.restarts;
            t.last_error = st.last_error;
            t.updated_at = now;
            // The removal's completion write (design/15 S9), as in the SQLite store.
            if st.state == ToolServerState::Stopped && t.desired == Desired::Absent {
                t.deleted_at.get_or_insert(now);
            }
            Ok(())
        })
    }

    async fn set_rev(
        &self,
        id: &ToolServerId,
        rev: u32,
        container: &str,
        now: TimestampMs,
    ) -> Result<(), StoreError> {
        self.write(|s| {
            let t = s.tool_server(id)?;
            t.rev = rev;
            t.container_id = Some(container.to_owned());
            t.updated_at = now;
            Ok(())
        })
    }

    async fn set_relay_token(
        &self,
        id: &ToolServerId,
        tok: &SealedBlob,
        now: TimestampMs,
    ) -> Result<(), StoreError> {
        self.write(|s| {
            let t = s.tool_server(id)?;
            t.relay_token = Some(tok.clone());
            t.updated_at = now;
            Ok(())
        })
    }

    async fn refresh_spec_hashes(&self, rows: &[SpecRefresh]) -> Result<u32, StoreError> {
        if rows.is_empty() {
            return Ok(0);
        }
        self.write(|s| {
            let mut n = 0u32;
            for r in rows {
                // Unknown, absent and deleted rows are skipped, as in the SQLite store.
                let Some(t) = s.tool_servers.get_mut(&r.id) else {
                    continue;
                };
                let present = t.desired == Desired::Present && t.deleted_at.is_none();
                let same = t.spec_json == r.spec_json
                    && t.spec_version == r.spec_version
                    && t.spec_hash == r.spec_hash;
                if present && !same {
                    t.spec_json.clone_from(&r.spec_json);
                    t.spec_version = r.spec_version;
                    t.spec_hash = r.spec_hash;
                    n = n.saturating_add(1);
                }
            }
            Ok(n)
        })
    }
}

#[async_trait]
impl ToolSecretRepo for FakeStore {
    async fn put_sealed(
        &self,
        p: &ProjectId,
        n: &SecretName,
        k: SecretKind,
        sealed: &SealedBlob,
        version: u32,
        by: &ActorRef,
        rec: ToolsRecord,
        req: Option<&RequestKey>,
    ) -> Result<u32, StoreError> {
        self.write(|s| {
            // As the SQLite store: a value sealed for another version is refused before any
            // write, and `write` keeps nothing of a failed transaction (TLH-005).
            let stored = s.secrets.get(&(*p, n.clone())).map(|r| r.meta.version);
            if stored.map_or(Some(1), |v| v.checked_add(1)) != Some(version) {
                return Err(StoreError::Conflict);
            }
            let at = rec.ts();
            let version = s.put_secret((*p, n.clone()), k, sealed, by, at)?;
            if let Some(req) = req {
                // As the SQLite store: in the same write, an expired record of the id replaced.
                let meta = s.secrets.get(&(*p, n.clone())).map(|r| r.meta.clone());
                let meta = meta.ok_or(StoreError::Corrupt)?;
                let result_json = serde_json::to_string(&meta).map_err(|_| StoreError::Corrupt)?;
                s.insert_request(req, result_json, at, request_since(at))?;
            }
            s.outbox([rec]);
            Ok(version)
        })
    }

    async fn get_sealed(
        &self,
        p: &ProjectId,
        n: &SecretName,
    ) -> Result<Option<StoredSecret>, StoreError> {
        self.read(|s| {
            Ok(s.secrets.get(&(*p, n.clone())).map(|row| StoredSecret {
                owner: SecretOwner::Secret(row.meta.clone()),
                sealed: row.sealed.clone(),
            }))
        })
    }

    async fn list_meta(&self, p: &ProjectId) -> Result<Vec<SecretMeta>, StoreError> {
        self.read(|s| {
            let rows = s.secrets.iter().filter(|((proj, _), _)| proj == p);
            Ok(rows.map(|(_, row)| row.meta.clone()).collect())
        })
    }

    async fn delete(
        &self,
        p: &ProjectId,
        n: &SecretName,
        _by: &ActorRef,
        rec: ToolsRecord,
    ) -> Result<(), StoreError> {
        self.write(|s| {
            // As the SQLite store: a tool server still wanted in this project that names it; a
            // spec that does not parse refuses the delete (Corrupt), never counts as unused.
            let names = |t: &ToolServerRecord| -> Result<bool, StoreError> {
                let spec: serde_json::Value =
                    serde_json::from_str(&t.spec_json).map_err(|_| StoreError::Corrupt)?;
                let named =
                    |v: Option<&serde_json::Value>| v.and_then(|v| v.as_str()) == Some(n.as_str());
                let credentials = spec.get("credentials").and_then(|c| c.as_array());
                Ok(named(spec.get("registry_auth"))
                    || credentials.is_some_and(|c| c.iter().any(|c| named(c.get("secret")))))
            };
            let live = s.tool_servers.values().filter(|t| {
                t.project_id == *p && t.desired == Desired::Present && t.deleted_at.is_none()
            });
            let mut used = false;
            for t in live {
                used |= names(t)?;
            }
            if used {
                return Err(StoreError::Constraint("tool_secret_in_use"));
            }
            s.secrets
                .remove(&(*p, n.clone()))
                .ok_or(StoreError::NotFound)?;
            s.outbox([rec]);
            Ok(())
        })
    }

    async fn reseal_all(
        &self,
        f: &(dyn for<'a> Fn(&'a StoredSecret) -> Result<SealedBlob, ResealError> + Sync),
    ) -> Result<u64, StoreError> {
        let f = |v: StoredSecret| f(&v);
        self.write(|s| s.reseal(&f))
    }
}
