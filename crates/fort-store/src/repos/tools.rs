//! Tool servers, tool secrets (ciphertext only) and providers (design/10, design/08).

use async_trait::async_trait;
use fort_core::ledger::{SystemRecord, ToolsRecord};
use fort_core::provider::{ProviderId, ProviderName, ProviderRecord, ProviderStatus};
use fort_core::runtime::OpId;
use fort_core::toolhost::{SecretKind, SecretMeta, SecretName, ToolServerId, ToolServerStatus};
use fort_core::{ActorRef, ProjectId};

use crate::error::StoreError;
use crate::types::{
    BeginRotation, PageOf, ProviderMeta, ProviderQuery, ProviderRow, RequestKey, ResealError,
    SealedBlob, Settle, SpecRefresh, StoredSecret, TimestampMs, ToolServerQuery, ToolServerRecord,
};

/// `tool_servers` (design/10).
#[async_trait]
pub trait ToolServerRepo: Send + Sync {
    /// Tool servers of one org, by project and name.
    async fn list(&self, q: ToolServerQuery) -> Result<PageOf<ToolServerRecord>, StoreError>;
    /// Every live tool server the host converges, excluding project `fort-probe` (design/06
    /// §3.5.1, R79).
    async fn desired_all(&self) -> Result<Vec<ToolServerRecord>, StoreError>;
    /// Records the host's observation.
    async fn set_status(
        &self,
        id: &ToolServerId,
        s: &ToolServerStatus,
        now: TimestampMs,
    ) -> Result<(), StoreError>;
    /// Records a new serving revision and its container.
    async fn set_rev(
        &self,
        id: &ToolServerId,
        rev: u32,
        container: &str,
        now: TimestampMs,
    ) -> Result<(), StoreError>;
    /// Stores the relay token, sealed.
    async fn set_relay_token(
        &self,
        id: &ToolServerId,
        t: &SealedBlob,
        now: TimestampMs,
    ) -> Result<(), StoreError>;
    /// Writes `spec_json`, `spec_version` and `spec_hash` of present rows (`desired = present`,
    /// not deleted) only, all in one transaction (decision F1, M08h). Returns how many rows
    /// changed: a row already holding the same three values is not counted. An unknown, absent
    /// or deleted id is skipped, not an error; an empty slice is `Ok(0)` and opens no
    /// transaction. `updated_at` is left alone (the method has no clock), as
    /// `AgentRepo::refresh_intent_hashes` does.
    async fn refresh_spec_hashes(&self, rows: &[SpecRefresh]) -> Result<u32, StoreError>;
}

/// `tool_secrets` (design/10 §2.3): ciphertext only.
#[async_trait]
pub trait ToolSecretRepo: Send + Sync {
    /// ✉ Writes `s`, sealed for `version`, as the secret's next version and returns it. The
    /// next version (the stored one `+ 1`, or 1 for a new name) is compared with `version`
    /// inside the transaction: if they differ, `Conflict` and nothing is written (no row,
    /// ledger record or request), so a value sealed for one version is never stored as another
    /// (TLH-005). `rec` is `tool_secret_set {project_id, name, version, by}`. With `req`, the same transaction records
    /// the request in `api_requests` with the resulting `SecretMeta` as its result, so a retry
    /// after a restart is answered instead of written again (owner decision on #143); an
    /// unexpired record of that id already there is `Constraint("api_requests")`.
    #[allow(clippy::too_many_arguments, reason = "the design/15 §2.5.3 signature")]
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
    ) -> Result<u32, StoreError>;
    /// The sealed value and its metadata.
    async fn get_sealed(
        &self,
        p: &ProjectId,
        n: &SecretName,
    ) -> Result<Option<StoredSecret>, StoreError>;
    /// Metadata of every secret of a project, by name; never values.
    async fn list_meta(&self, p: &ProjectId) -> Result<Vec<SecretMeta>, StoreError>;
    /// ✉ Deletes a secret (`NotFound` when there is none).
    async fn delete(
        &self,
        p: &ProjectId,
        n: &SecretName,
        by: &ActorRef,
        rec: ToolsRecord,
    ) -> Result<(), StoreError>;
    /// Re-seals every tool secret and every relay token through `f` (KEK rotation), all or
    /// nothing: any `ResealError` rolls back and returns `Corrupt`. Returns the values re-sealed.
    /// The callback is spelled `for<'a>` so `#[async_trait]` keeps it higher-ranked; with an
    /// elided lifetime the macro pins the argument to the call and no implementation could
    /// pass it a value it reads (M12a1).
    async fn reseal_all(
        &self,
        f: &(dyn for<'a> Fn(&'a StoredSecret) -> Result<SealedBlob, ResealError> + Sync),
    ) -> Result<u64, StoreError>;
}

/// `providers` (design/08 §6.1). No column holds a secret (RTM-005).
#[async_trait]
pub trait ProviderRepo: Send + Sync {
    /// ✉ `provider_registered`; a taken name in the project is `Constraint("providers_name")`.
    async fn insert(&self, p: &ProviderRecord, rec: SystemRecord) -> Result<(), StoreError>;
    /// ✉ when `rec` is `Some`.
    async fn set_status(
        &self,
        id: &ProviderId,
        s: ProviderStatus,
        rec: Option<SystemRecord>,
    ) -> Result<(), StoreError>;
    /// ✉ Records a credential rotation.
    async fn mark_rotated(
        &self,
        id: &ProviderId,
        by: &ActorRef,
        rec: SystemRecord,
    ) -> Result<(), StoreError>;
    /// ✉ Hard delete (`NotFound` when there is none).
    async fn delete(&self, id: &ProviderId, rec: SystemRecord) -> Result<(), StoreError>;
    /// Providers matching the query, by project and name.
    async fn list(&self, q: ProviderQuery) -> Result<Vec<ProviderRecord>, StoreError>;
    /// The provider `name` of project `p`, with who made and rotated it (M10c).
    async fn get_by_name(
        &self,
        p: &ProjectId,
        name: &ProviderName,
    ) -> Result<Option<ProviderRow>, StoreError>;
    /// [`list`](Self::list) as whole rows.
    async fn rows(&self, q: ProviderQuery) -> Result<Vec<ProviderRow>, StoreError>;
    /// [`insert`](Self::insert) with its creator and first op, ✉ only when `rec` is `Some`;
    /// `insert` is this with fortd as the creator, the time of `rec` and an all-zero op.
    async fn register(
        &self,
        p: &ProviderRecord,
        m: &ProviderMeta,
        rec: Option<SystemRecord>,
    ) -> Result<(), StoreError>;
    /// Sets `openshell_request_id` to the op of the next gateway write (`NotFound` for none).
    async fn set_op(&self, id: &ProviderId, op: OpId, at: TimestampMs) -> Result<(), StoreError>;
    /// In one transaction: the new parameters, the op as `openshell_request_id`, and the op
    /// issued in `runtime_ops` (an id already issued is `Constraint`). Nothing else changes.
    async fn begin_rotation(&self, b: BeginRotation) -> Result<(), StoreError>;
    /// ✉ A provider write's last transaction: the row change, the op's end, the ledger row and
    /// the write's own request record, all or nothing. A missing row is `NotFound`; an op that is
    /// not `issued` is `Conflict`, an unknown one `NotFound`; another request's record of the id
    /// is `Constraint("api_requests")`.
    async fn settle(&self, s: Settle) -> Result<(), StoreError>;
}
