//! The tool secret store (design/10 §2.3). Values are sealed with AES-256-GCM under a key
//! encryption key (KEK) before they reach `ToolSecretRepo`; the store sees ciphertext only.

use std::fmt;

use async_trait::async_trait;
use fort_core::toolhost::{SecretKind, SecretMeta, SecretName, ToolServerName};
use fort_core::{ActorRef, ProjectId};
use fort_store::types::RequestKey;
use zeroize::Zeroizing;

mod aad;
mod kek;
mod reseal;
mod store;

pub use kek::{FileKek, KekRotation};
pub use reseal::{ResealError, reseal_stored};
pub use store::{SealedSecrets, SecretRecords};

/// A secret's plaintext: zeroised on drop, `Debug` prints `[redacted]`, and it has no
/// `Display`, `Serialize` or `Clone` (SEC-002).
pub struct SecretValue(Zeroizing<Vec<u8>>);

impl SecretValue {
    /// Wraps plaintext bytes.
    pub fn new(bytes: Vec<u8>) -> Self {
        Self(Zeroizing::new(bytes))
    }

    /// The plaintext; only the container builder needs it (TLH-014).
    pub fn expose(&self) -> &[u8] {
        &self.0
    }

    /// Its length in bytes.
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Whether it is empty.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl fmt::Debug for SecretValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[redacted]")
    }
}

/// A key [`ToolSecrets::reveal`] takes (owner decision on PR #66). Only `fort-toolhost` can
/// create one: it has no public constructor, `Default` or `Clone`. So code elsewhere cannot make
/// a key, though it could use one that `fort-toolhost` handed it. TLH-014 itself is enforced by
/// the `check-deps` rule that only `container/builder` calls `reveal`; the key is a second line
/// of defence, and the doctests below pin that a key cannot be made outside the crate.
/// [`Kek::open`] takes the key too, and the rotation helper `reseal_stored` takes only a
/// [`KekRotation`] loaded from the key files, so neither opens a value for code without one.
///
/// Code outside the crate that is handed a key compiles:
///
/// ```no_run
/// use fort_core::ProjectId;
/// use fort_toolhost::{RevealKey, SecretName, ToolSecrets};
/// async fn reveal(s: &dyn ToolSecrets, p: &ProjectId, n: &SecretName, key: &RevealKey) {
///     let _ = s.reveal(p, n, key).await;
/// }
/// ```
///
/// but the same code cannot make one, so it cannot reveal (stable rustdoc does not check the
/// error code; this pair is what pins the failure to the key):
///
/// ```compile_fail,E0624
/// // contract: TLH-014 (`tlh_014_reveal_compile_fail`)
/// use fort_core::ProjectId;
/// use fort_toolhost::{RevealKey, SecretName, ToolSecrets};
/// async fn reveal(s: &dyn ToolSecrets, p: &ProjectId, n: &SecretName) {
///     let _ = s.reveal(p, n, &RevealKey::new()).await;
/// }
/// ```
pub struct RevealKey(());

impl RevealKey {
    /// The key; crate-private, so only `fort-toolhost` makes one. Where it may call `reveal`
    /// (the container builder) is the TLH-014 `check-deps` rule.
    pub(crate) const fn new() -> Self {
        Self(())
    }
}

impl fmt::Debug for RevealKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("RevealKey")
    }
}

/// The store of per-project tool secrets.
#[async_trait]
pub trait ToolSecrets: Send + Sync {
    /// Stores a new version and returns its metadata; the value is never echoed.
    async fn put(
        &self,
        project: &ProjectId,
        name: &SecretName,
        kind: SecretKind,
        value: SecretValue,
        by: &ActorRef,
    ) -> Result<SecretMeta, SecretError>;
    /// [`put`](Self::put) that records `request` in the same transaction (`api_requests`), so a
    /// retry after a restart is answered from the record instead of written again (API-007,
    /// owner decision on #143). A store without it refuses.
    #[allow(clippy::too_many_arguments, reason = "put's arguments and the request")]
    async fn put_recorded(
        &self,
        _project: &ProjectId,
        _name: &SecretName,
        _kind: SecretKind,
        _value: SecretValue,
        _by: &ActorRef,
        _request: &RequestKey,
    ) -> Result<SecretMeta, SecretError> {
        Err(SecretError::NotImplemented {
            what: "ToolSecrets::put_recorded",
        })
    }
    /// The KEK-keyed fingerprint of a put's payload and caller, for its request record, and the
    /// id of the KEK it was made with: after a KEK rotation a recorded fingerprint can no longer
    /// be checked.
    fn fingerprint(
        &self,
        _by: &ActorRef,
        _project: &ProjectId,
        _name: &SecretName,
        _kind: SecretKind,
        _value: &SecretValue,
    ) -> Result<([u8; 32], KekId), SecretError> {
        Err(SecretError::NotImplemented {
            what: "ToolSecrets::fingerprint",
        })
    }
    /// Metadata of every secret of `project`; never values.
    async fn list(&self, project: &ProjectId) -> Result<Vec<SecretMeta>, SecretError>;
    /// Deletes a secret.
    async fn delete(
        &self,
        project: &ProjectId,
        name: &SecretName,
        by: &ActorRef,
    ) -> Result<(), SecretError>;
    /// The value and its version. Only caller: the container builder in this crate
    /// (`container/builder.rs`, TLH-014), which alone can make the [`RevealKey`]; not exposed
    /// through any API.
    async fn reveal(
        &self,
        project: &ProjectId,
        name: &SecretName,
        key: &RevealKey,
    ) -> Result<(SecretValue, u32), SecretError>;
}

/// A KEK's id: the first 8 bytes of `sha256(kek)` as lowercase hex.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct KekId(pub String);

/// One sealed value: what `ToolSecretRepo` stores (as `fort_store::types::SealedBlob`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Sealed {
    /// The random 96-bit AES-GCM nonce.
    pub nonce: [u8; 12],
    /// Ciphertext followed by the tag.
    pub ciphertext: Vec<u8>,
    /// The KEK that sealed it.
    pub kek_id: KekId,
}

/// A key encryption key. v0: a file under `/var/lib/fort/keys`; v1: KMS or HSM.
///
/// Opening takes a [`RevealKey`], so code outside `fort-toolhost`, which cannot make one, cannot
/// open a sealed value even with the KEK in hand (TLH-014):
///
/// ```compile_fail,E0061
/// // contract: TLH-014 (`tlh_014_open_compile_fail`)
/// use fort_toolhost::{FileKek, Kek as _, Sealed};
/// fn leak(kek: &FileKek, aad: &[u8], sealed: &Sealed) {
///     let _ = kek.open(aad, sealed);
/// }
/// ```
///
/// while the same code handed a key compiles, so the key is the only barrier
/// (`tlh_014_open_with_a_key`):
///
/// ```no_run
/// use fort_toolhost::{FileKek, Kek as _, RevealKey, Sealed};
/// fn leak(kek: &FileKek, key: &RevealKey, aad: &[u8], sealed: &Sealed) {
///     let _ = kek.open(key, aad, sealed);
/// }
/// ```
pub trait Kek: Send + Sync {
    /// This key's id.
    fn id(&self) -> KekId;
    /// AES-256-GCM with a random 96-bit nonce, bound to `aad`.
    fn seal(&self, aad: &[u8], plaintext: &[u8]) -> Result<Sealed, SecretError>;
    /// Opens a sealed value; any mismatch (key, AAD, tag) is [`SecretError::Decrypt`]. Takes a
    /// [`RevealKey`], so only `fort-toolhost` can open one (TLH-014).
    fn open(
        &self,
        key: &RevealKey,
        aad: &[u8],
        sealed: &Sealed,
    ) -> Result<Zeroizing<Vec<u8>>, SecretError>;
    /// A keyed MAC of `data` under a key derived from this KEK, never the sealing key, so a
    /// payload can be matched across restarts without storing it or a plain hash of it
    /// (owner decision on #143). A KEK without one refuses.
    fn fingerprint(&self, _data: &[u8]) -> Result<[u8; 32], SecretError> {
        Err(SecretError::KekUnavailable)
    }
}

/// A secret-store operation failed. Messages never contain a value.
#[derive(thiserror::Error, Debug)]
pub enum SecretError {
    /// No such secret.
    #[error("not found")]
    NotFound,
    /// The secret is referenced by a tool server of the active bundle.
    #[error("in use by tool server {0}")]
    InUse(ToolServerName),
    /// Above 64 KiB, or a new name in a project that already has 256 secrets (both map to
    /// `RESOURCE_EXHAUSTED`).
    #[error("value too large")]
    TooLarge,
    /// A `registry` value that is not `{"server","username","password"}`.
    #[error("invalid registry secret")]
    InvalidRegistry,
    /// The KEK cannot be read.
    #[error("kek unavailable")]
    KekUnavailable,
    /// Opening failed (wrong key, AAD or tag).
    #[error("decryption failed")]
    Decrypt,
    /// The state store failed.
    #[error("store")]
    Store,
    /// The operation has no implementation yet; never treated as success.
    #[error("not implemented: {what}")]
    NotImplemented {
        /// The operation, e.g. `ToolSecrets::put`.
        what: &'static str,
    },
}
