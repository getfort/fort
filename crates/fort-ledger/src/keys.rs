//! The ledger signing key (design/04 §3.4, design/11 §3.5): loading the 32-byte Ed25519 seed,
//! its `key_id`, the public key file form, and checkpoint signatures. `fort up` creates the key
//! (design/11 S09); this module only reads it, and refuses a file anyone else could read
//! (SEC-001). The seed never appears in `Debug` or an error (SEC-002).

use std::fmt::{self, Write as _};
use std::fs::{self, File, Metadata};
use std::io::{ErrorKind, Read};
use std::path::Path;

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use fort_core::ledger::payload::Ed25519Signature;
use fort_core::ledger::{CheckpointBody, KeyId, LedgerError, SignedCheckpoint};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::hash;

/// Why a key could not be loaded or parsed. Every case refuses the key (fail closed).
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum KeyError {
    /// The file could not be opened or read.
    #[error("ledger key file cannot be read ({0})")]
    Io(std::io::ErrorKind),
    /// The path is not a regular file.
    #[error("ledger key path is not a regular file")]
    NotAFile,
    /// The file's mode is not 0600 or 0400.
    #[error("ledger key file must be mode 0600 or 0400 (found {0:o})")]
    Permissions(u32),
    /// Ownership and mode cannot be checked on this platform (Fort runs on Linux).
    #[error("ledger key files can only be checked on Unix")]
    Unsupported,
    /// The key directory lets group or others in.
    #[error("ledger key directory must be mode 0700 (found {0:o})")]
    DirectoryPermissions(u32),
    /// The file is not owned by the owner of its directory.
    #[error("ledger key file must be owned by the key directory's owner")]
    Owner,
    /// The file does not hold exactly a 32-byte seed.
    #[error("ledger key file must hold exactly 32 bytes")]
    Length,
    /// A public key is not 64 lowercase hex characters (optionally followed by LF).
    #[error("ledger public key must be 64 lowercase hex characters")]
    PublicKeyFormat,
    /// The public key is not a valid Ed25519 point, or is a weak (small-order) one.
    #[error("ledger public key is not a valid Ed25519 key")]
    PublicKeyInvalid,
}

/// The ledger signing key. `SigningKey` zeroises its copy of the seed on drop, and the loader
/// keeps its own copy in a [`Zeroizing`] buffer.
pub struct LedgerKey {
    signing: SigningKey,
    key_id: KeyId,
}

impl LedgerKey {
    /// Reads the raw 32-byte seed at `path` (design/11 §3.5: `keys/ledger.ed25519`, owner `fort`,
    /// mode 0600, in a 0700 directory). Refuses, without opening it, anything but a regular file
    /// (a symlink, FIFO or device included); refuses a file group or others can access, one not
    /// owned by its directory's owner, or one in a directory group or others can access; and
    /// refuses anything but exactly 32 bytes (SEC-001).
    pub fn load(path: &Path) -> Result<Self, KeyError> {
        let checked = fs::symlink_metadata(path).map_err(io)?;
        if !checked.file_type().is_file() {
            return Err(KeyError::NotAFile);
        }
        let dir = match path.parent() {
            Some(d) if !d.as_os_str().is_empty() => d,
            _ => Path::new("."),
        };
        check_private(&checked, &fs::metadata(dir).map_err(io)?)?;
        let mut file = File::open(path).map_err(io)?;
        if !same_file(&checked, &file.metadata().map_err(io)?) {
            return Err(KeyError::NotAFile);
        }
        let mut seed = Zeroizing::new([0u8; 32]);
        file.read_exact(seed.as_mut()).map_err(|e| match e.kind() {
            ErrorKind::UnexpectedEof => KeyError::Length,
            kind => KeyError::Io(kind),
        })?;
        match file.read(&mut [0u8; 1]) {
            Ok(0) => Self::from_seed(&seed),
            Ok(_) => Err(KeyError::Length),
            Err(e) => Err(KeyError::Io(e.kind())),
        }
    }

    /// The key for a seed.
    pub fn from_seed(seed: &[u8; 32]) -> Result<Self, KeyError> {
        let signing = SigningKey::from_bytes(seed);
        let key_id = key_id_of(&signing.verifying_key())?;
        Ok(Self { signing, key_id })
    }

    /// `ed25519:` and the first 16 bytes of `sha256(public key)` as hex.
    pub fn key_id(&self) -> &KeyId {
        &self.key_id
    }

    /// The public key.
    pub fn verifying_key(&self) -> VerifyingKey {
        self.signing.verifying_key()
    }

    /// The contents of `ledger.pub`: 64 lowercase hex characters and LF (design/04 §3.4).
    pub fn public_key_file_text(&self) -> String {
        format!("{}\n", hex(&self.verifying_key().to_bytes()))
    }

    /// Signs `TAG_CHECKPOINT ‖ NUL ‖ JCS(body)`. Fails only if `body` names another key.
    pub fn sign_checkpoint(&self, body: CheckpointBody) -> Result<SignedCheckpoint, LedgerError> {
        if body.key_id != self.key_id {
            return Err(LedgerError::Invalid("checkpoint names another key"));
        }
        let signature = self.signing.sign(&hash::checkpoint_message(&body)?);
        let signature = Ed25519Signature::new(hex(&signature.to_bytes()))
            .map_err(|_| LedgerError::Invalid("signature encoding"))?;
        Ok(SignedCheckpoint { body, signature })
    }

    /// Signs `tag ‖ NUL ‖ msg`: an export manifest (`TAG_MANIFEST`) or a purge payload
    /// (`TAG_PURGE`), design/04 §2.10 and §3.8.
    #[cfg(feature = "store")]
    pub(crate) fn sign_tagged(
        &self,
        tag: &[u8],
        msg: &[u8],
    ) -> Result<Ed25519Signature, LedgerError> {
        let signature = self.signing.sign(&[tag, &[0], msg].concat());
        Ed25519Signature::new(hex(&signature.to_bytes()))
            .map_err(|_| LedgerError::Invalid("signature encoding"))
    }
}

/// Never prints the seed.
impl fmt::Debug for LedgerKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "LedgerKey({})", self.key_id)
    }
}

/// The `key_id` of a public key: `ed25519:` and the first 16 bytes of its SHA-256 as hex.
pub fn key_id_of(key: &VerifyingKey) -> Result<KeyId, KeyError> {
    let digest = Sha256::digest(key.as_bytes());
    let prefix = digest.get(..16).ok_or(KeyError::PublicKeyInvalid)?;
    KeyId::new(format!("ed25519:{}", hex(prefix))).map_err(|_| KeyError::PublicKeyInvalid)
}

/// Parses `ledger.pub` (64 lowercase hex characters, with or without the trailing LF).
pub fn parse_public_key(text: &str) -> Result<VerifyingKey, KeyError> {
    let hex_text = text.strip_suffix('\n').unwrap_or(text);
    let bytes = unhex::<32>(hex_text).ok_or(KeyError::PublicKeyFormat)?;
    VerifyingKey::from_bytes(&bytes)
        .ok()
        .filter(|key| !key.is_weak())
        .ok_or(KeyError::PublicKeyInvalid)
}

/// True only if `cp` is signed by `key` and names `key`'s id. Uses strict verification.
pub fn verify_checkpoint(key: &VerifyingKey, cp: &SignedCheckpoint) -> bool {
    let Some(sig) = unhex::<64>(cp.signature.as_str()) else {
        return false;
    };
    let Ok(msg) = hash::checkpoint_message(&cp.body) else {
        return false;
    };
    key_id_of(key).is_ok_and(|id| id == cp.body.key_id)
        && key
            .verify_strict(&msg, &Signature::from_bytes(&sig))
            .is_ok()
}

fn hex(bytes: &[u8]) -> String {
    bytes
        .iter()
        .fold(String::with_capacity(2 * bytes.len()), |mut out, b| {
            // Writing to a `String` cannot fail.
            let _ = write!(out, "{b:02x}");
            out
        })
}

fn unhex<const N: usize>(s: &str) -> Option<[u8; N]> {
    let lower = |c: &u8| c.is_ascii_digit() || (b'a'..=b'f').contains(c);
    if s.len() != 2 * N || !s.as_bytes().iter().all(lower) {
        return None;
    }
    let mut out = [0u8; N];
    for (byte, pair) in out.iter_mut().zip(s.as_bytes().chunks_exact(2)) {
        *byte = u8::from_str_radix(std::str::from_utf8(pair).ok()?, 16).ok()?;
    }
    Some(out)
}

#[expect(clippy::needless_pass_by_value, reason = "used as `map_err(io)`")]
fn io(e: std::io::Error) -> KeyError {
    KeyError::Io(e.kind())
}

#[cfg(unix)]
fn check_private(file: &Metadata, dir: &Metadata) -> Result<(), KeyError> {
    use std::os::unix::fs::MetadataExt;
    const GROUP_OR_OTHER: u32 = 0o077;
    let mode = file.mode() & 0o7777;
    if mode != 0o600 && mode != 0o400 {
        return Err(KeyError::Permissions(mode));
    }
    let dir_mode = dir.mode() & 0o7777;
    if dir_mode & GROUP_OR_OTHER != 0 {
        return Err(KeyError::DirectoryPermissions(dir_mode));
    }
    if file.uid() == dir.uid() {
        Ok(())
    } else {
        Err(KeyError::Owner)
    }
}

#[cfg(unix)]
fn same_file(a: &Metadata, b: &Metadata) -> bool {
    use std::os::unix::fs::MetadataExt;
    b.is_file() && (a.dev(), a.ino()) == (b.dev(), b.ino())
}

/// Fort runs on Linux; elsewhere ownership and mode cannot be checked, so the key is refused.
#[cfg(not(unix))]
fn check_private(_: &Metadata, _: &Metadata) -> Result<(), KeyError> {
    Err(KeyError::Unsupported)
}

#[cfg(not(unix))]
fn same_file(_: &Metadata, _: &Metadata) -> bool {
    false
}

#[cfg(test)]
#[path = "keys_tests.rs"]
mod tests;
