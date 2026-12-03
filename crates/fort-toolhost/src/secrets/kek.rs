//! [`FileKek`]: the v0 key encryption key, 32 random bytes in `toolsecrets.kek` (design/11
//! §3.5), sealing with AES-256-GCM and a random 96-bit nonce (design/10 §2.3).

use std::fmt::{self, Write as _};
use std::path::{Path, PathBuf};

use aes_gcm::aead::{AeadInOut, Generate, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce};
use fort_config::keys::TOOLSECRETS_KEK_NEXT;
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use super::{Kek, KekId, RevealKey, Sealed, SecretError};

/// A KEK read from a file. `Debug` prints its id only.
///
/// Code outside `fort-toolhost` cannot make one from bytes it chooses (TLH-014), so it cannot
/// make a key whose ciphertexts it could open itself:
///
/// ```compile_fail,E0624
/// // contract: TLH-014 (`tlh_014_from_bytes_compile_fail`)
/// let _ = fort_toolhost::FileKek::from_bytes(&[0; 32]);
/// ```
pub struct FileKek {
    cipher: Aes256Gcm,
    id: KekId,
    /// `HMAC-SHA256(key, FINGERPRINT_LABEL)`: the fingerprint key, separate from the sealing key.
    /// `None` only if it could not be derived; fingerprints are then refused, never made with a
    /// stand-in key.
    mac_key: Option<Zeroizing<[u8; 32]>>,
}

/// What derives the request-fingerprint key from the KEK.
const FINGERPRINT_LABEL: &[u8] = b"fort/toolsecret/request-fingerprint/v1";

impl FileKek {
    /// Reads the key file: exactly 32 bytes, else [`SecretError::KekUnavailable`]. Also refuses
    /// while a staged `toolsecrets.kek.next` sits beside it: a KEK rotation is under way, and
    /// the stored secrets may already be sealed with the staged key (owner decision D3).
    pub fn load(path: &Path) -> Result<Self, SecretError> {
        let staged = staged_beside(path)?;
        // Only an absent entry clears the barrier. A symlink there (dangling or not) is a
        // staged rotation too, as it is for `rotate`, and any error checking refuses (fail
        // closed): `try_exists` would follow a link and call a dangling one absent.
        match std::fs::symlink_metadata(&staged) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            _ => return Err(SecretError::KekUnavailable),
        }
        let bytes = Zeroizing::new(std::fs::read(path).map_err(|_| SecretError::KekUnavailable)?);
        let key: &[u8; 32] = bytes
            .as_slice()
            .try_into()
            .map_err(|_| SecretError::KekUnavailable)?;
        Ok(Self::from_bytes(key))
    }

    /// A KEK over `key`. Crate-private: no other crate makes a key from bytes it chooses
    /// (TLH-014); outside this crate a key comes from its file ([`Self::load`],
    /// [`KekRotation::load`]).
    pub(crate) fn from_bytes(key: &[u8; 32]) -> Self {
        let digest = Sha256::digest(key);
        let mut id = String::with_capacity(16);
        for b in digest.iter().take(8) {
            let _ = write!(id, "{b:02x}");
        }
        let mac_key = <Hmac<Sha256> as hmac::KeyInit>::new_from_slice(key)
            .ok()
            .map(|mut m| {
                m.update(FINGERPRINT_LABEL);
                Zeroizing::new(m.finalize().into_bytes().into())
            });
        Self {
            cipher: Aes256Gcm::new(key.into()),
            id: KekId(id),
            mac_key,
        }
    }

    /// [`Self::from_bytes`] for other crates' tests only: the `test-support` feature, enabled
    /// through `[dev-dependencies]` and never in a production build.
    #[cfg(feature = "test-support")]
    pub fn from_test_bytes(key: &[u8; 32]) -> Self {
        Self::from_bytes(key)
    }
}

impl fmt::Debug for FileKek {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FileKek")
            .field("id", &self.id.0)
            .finish_non_exhaustive()
    }
}

/// The two keys of a KEK rotation (design/11 §3.5): the current `toolsecrets.kek` and the staged
/// `toolsecrets.kek.next` beside it, each read from its own file. [`Self::load`] is the only way
/// to build one, so no caller can point a rotation at a key whose bytes it chose (TLH-014).
pub struct KekRotation {
    pub(super) old: FileKek,
    pub(super) new: FileKek,
}

impl KekRotation {
    /// `current` and the staged key beside it: each a regular file (not a symlink) of exactly
    /// 32 bytes, else [`SecretError::KekUnavailable`]. No barrier check: this is the rotation.
    pub fn load(current: &Path) -> Result<Self, SecretError> {
        let staged = staged_beside(current)?;
        Ok(Self {
            old: key_file(current)?,
            new: key_file(&staged)?,
        })
    }

    /// The current key's id.
    pub fn old_id(&self) -> KekId {
        self.old.id()
    }

    /// The staged key's id.
    pub fn new_id(&self) -> KekId {
        self.new.id()
    }
}

/// Where the staged `toolsecrets.kek.next` of the key file `path` sits: beside it.
fn staged_beside(path: &Path) -> Result<PathBuf, SecretError> {
    Path::new(TOOLSECRETS_KEK_NEXT)
        .file_name()
        .map(|name| path.with_file_name(name))
        .ok_or(SecretError::KekUnavailable)
}

/// A key file: a regular file, not a symlink, of exactly 32 bytes.
fn key_file(path: &Path) -> Result<FileKek, SecretError> {
    let meta = std::fs::symlink_metadata(path).map_err(|_| SecretError::KekUnavailable)?;
    if !meta.file_type().is_file() {
        return Err(SecretError::KekUnavailable);
    }
    let bytes = Zeroizing::new(std::fs::read(path).map_err(|_| SecretError::KekUnavailable)?);
    let key: &[u8; 32] = bytes
        .as_slice()
        .try_into()
        .map_err(|_| SecretError::KekUnavailable)?;
    Ok(FileKek::from_bytes(key))
}

impl Kek for FileKek {
    fn id(&self) -> KekId {
        self.id.clone()
    }

    fn seal(&self, aad: &[u8], plaintext: &[u8]) -> Result<Sealed, SecretError> {
        let nonce = Nonce::try_generate().map_err(|_| SecretError::KekUnavailable)?;
        // Room for the tag, so the buffer never reallocates; zeroised if encryption fails.
        let mut buffer = Zeroizing::new(Vec::with_capacity(plaintext.len() + 16));
        buffer.extend_from_slice(plaintext);
        self.cipher
            .encrypt_in_place(&nonce, aad, &mut *buffer)
            .map_err(|_| SecretError::KekUnavailable)?;
        Ok(Sealed {
            nonce: nonce.into(),
            ciphertext: std::mem::take(&mut *buffer),
            kek_id: self.id.clone(),
        })
    }

    fn fingerprint(&self, data: &[u8]) -> Result<[u8; 32], SecretError> {
        let key = self.mac_key.as_ref().ok_or(SecretError::KekUnavailable)?;
        let mut m = <Hmac<Sha256> as hmac::KeyInit>::new_from_slice(&**key)
            .map_err(|_| SecretError::KekUnavailable)?;
        m.update(data);
        Ok(m.finalize().into_bytes().into())
    }

    fn open(
        &self,
        _key: &RevealKey,
        aad: &[u8],
        sealed: &Sealed,
    ) -> Result<Zeroizing<Vec<u8>>, SecretError> {
        if sealed.kek_id != self.id {
            return Err(SecretError::Decrypt);
        }
        let mut buffer = Zeroizing::new(sealed.ciphertext.clone());
        self.cipher
            .decrypt_in_place(&sealed.nonce.into(), aad, &mut *buffer)
            .map_err(|_| SecretError::Decrypt)?;
        Ok(buffer)
    }
}
