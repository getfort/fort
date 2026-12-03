//! Tool servers, sealed tool secrets and providers (design/15 `tool_servers`, `tool_secrets`,
//! `providers`). The store sees ciphertext only; all crypto stays in `fort-toolhost` (design/10 §2.3).

use std::fmt;

use fort_core::ProjectId;
use fort_core::policy_ir::ImageRef;
use fort_core::provider::ProviderStatus;
use fort_core::toolhost::{
    SecretMeta, SpecHash, ToolHostErrorKind, ToolServerId, ToolServerName, ToolServerState,
};

use super::{Desired, OrgId, Page, TimestampMs};

/// `ToolServerRepo::list`: tool servers of one org, optionally one project, by project and name.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ToolServerQuery {
    /// The org.
    pub org: OrgId,
    /// Only this project.
    pub project: Option<ProjectId>,
    /// Include soft-deleted rows (design/15 S9).
    pub include_deleted: bool,
    /// The page.
    pub page: Page,
}

/// One `tool_servers` row.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ToolServerRecord {
    /// Its id.
    pub id: ToolServerId,
    /// The org.
    pub org_id: OrgId,
    /// Its project.
    pub project_id: ProjectId,
    /// Unique among live tool servers of the project.
    pub name: ToolServerName,
    /// The pinned image.
    pub image: ImageRef,
    /// `ToolServerSpec` without secret values, JSON.
    pub spec_json: String,
    /// Its format version.
    pub spec_version: u32,
    /// Includes the referenced secret versions (design/10).
    pub spec_hash: SpecHash,
    /// What the active bundle wants.
    pub desired: Desired,
    /// Current serving revision.
    pub rev: u32,
    /// The serving container.
    pub container_id: Option<String>,
    /// Lifecycle.
    pub state: ToolServerState,
    /// The last error, as a kind (never Docker text).
    pub last_error: Option<ToolHostErrorKind>,
    /// Restarts so far.
    pub restarts: u32,
    /// The relay token, sealed under the KEK.
    pub relay_token: Option<SealedBlob>,
    /// Created.
    pub created_at: TimestampMs,
    /// Last change.
    pub updated_at: TimestampMs,
    /// Set once removed (S9).
    pub deleted_at: Option<TimestampMs>,
}

/// `ToolServerRepo::refresh_spec_hashes`: the real spec of one tool server, written right after
/// the apply that created its row (decision F1, M08h).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SpecRefresh {
    /// The row to update.
    pub id: ToolServerId,
    /// `ToolServerSpec` without secret values, JSON.
    pub spec_json: String,
    /// Its format version (`0` is the placeholder; a refresh writes a real one).
    pub spec_version: u32,
    /// Includes the referenced secret versions (design/10).
    pub spec_hash: SpecHash,
}

/// An AES-256-GCM sealed value as stored (`nonce`, `ciphertext ‖ tag`, `kek_id`). The store
/// never sees plaintext. `Debug` shows only lengths and the KEK id.
#[derive(Clone, PartialEq, Eq)]
pub struct SealedBlob {
    /// 12 bytes for AES-256-GCM.
    pub nonce: Vec<u8>,
    /// Ciphertext followed by the 16-byte tag.
    pub ciphertext: Vec<u8>,
    /// First 8 bytes of `sha256(KEK)`, hex.
    pub kek_id: String,
}

impl fmt::Debug for SealedBlob {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SealedBlob")
            .field("nonce_len", &self.nonce.len())
            .field("ciphertext_len", &self.ciphertext.len())
            .field("kek_id", &self.kek_id)
            .finish()
    }
}

/// What a sealed value belongs to; its AAD is derived from this (design/10 §2.3).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SecretOwner {
    /// A `tool_secrets` row.
    Secret(SecretMeta),
    /// A tool server's relay token.
    RelayToken(ToolServerId),
}

/// One sealed value read back (`ToolSecretRepo::get_sealed`, and each value `reseal_all` passes
/// to its callback).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoredSecret {
    /// What it belongs to.
    pub owner: SecretOwner,
    /// The sealed value.
    pub sealed: SealedBlob,
}

/// The `reseal_all` callback could not re-seal one value; the whole re-seal rolls back and the
/// store returns `StoreError::Corrupt`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error("cannot re-seal a stored value")]
pub struct ResealError;

/// `ProviderRepo::list`: providers of one org, optionally one project or status.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProviderQuery {
    /// The org.
    pub org: OrgId,
    /// Only this project.
    pub project: Option<ProjectId>,
    /// Only this status.
    pub status: Option<ProviderStatus>,
}
