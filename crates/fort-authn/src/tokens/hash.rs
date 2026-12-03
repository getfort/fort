//! The pepper (`token.pepper`, 32 bytes, 0600) and the token hash (design/05 §2.4, §3.3):
//! argon2id v0x13, m = 19456 KiB, t = 2, p = 1, 32-byte output, 16-byte random salt, the pepper
//! as argon2's secret, stored as a PHC string. `pepper_id` names the pepper a token was hashed
//! under, so a replaced pepper invalidates every older token (T-08).

use std::fmt::Write as _;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::Path;

use argon2::password_hash::try_generate_salt;
use argon2::{Algorithm, Argon2, Params, PasswordHasher, PasswordVerifier, Version};
use fort_store::repos::IdentityRepo;
use fort_store::types::{OrgId, Page, PhcHash};
use hmac::{Hmac, KeyInit, Mac};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use super::TokenError;
use crate::client::current_uid;

const KEY_LEN: usize = 32;
const M_COST: u32 = 19_456;
const T_COST: u32 = 2;
const P_COST: u32 = 1;
const OUT_LEN: usize = 32;
/// Every hash this module writes starts so; any other stored hash is refused, so a tampered row
/// cannot make verification run with other (costlier) parameters.
const PHC_HEAD: &str = "$argon2id$v=19$m=19456,t=2,p=1$";

/// The token pepper. `Debug` shows only its id.
#[derive(Clone)]
pub struct Pepper {
    key: Zeroizing<[u8; KEY_LEN]>,
    id: String,
}

impl std::fmt::Debug for Pepper {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Pepper")
            .field("id", &self.id)
            .field("key", &"[redacted]")
            .finish()
    }
}

/// Whether token authentication can run (design/05 §3.3).
#[derive(Debug)]
pub enum PepperState {
    /// The pepper loaded.
    Ready(Pepper),
    /// Missing or unusable while tokens exist: tokens are refused with `Unavailable`; OIDC and
    /// break-glass keep working.
    Disabled,
}

/// What [`read`] found at a pepper path; shared with the local-password pepper
/// (`local::pepper`), which never creates its file.
pub(crate) enum Loaded {
    Ok(Pepper),
    Missing,
    Bad(&'static str),
}

impl Pepper {
    /// A pepper from its key; `id` is the first 8 bytes of SHA-256(key), in hex.
    pub(crate) fn from_key(key: Zeroizing<[u8; KEY_LEN]>) -> Self {
        let digest = Sha256::digest(key.as_slice());
        let mut id = String::with_capacity(16);
        for b in digest.iter().take(8) {
            let _ = write!(id, "{b:02x}");
        }
        Self { key, id }
    }

    /// Which pepper this is (`tokens.pepper_id`).
    pub fn id(&self) -> &str {
        &self.id
    }

    /// Loads `path`: 32 bytes, a regular file owned by this process's user with no group or
    /// world bits. A missing file is created (0600) when no token exists yet; with tokens, or
    /// when the file is unusable, token authentication is disabled and an `error` is logged.
    /// A store or I/O error is `Err`: the caller does not start token authentication.
    pub async fn load_or_create(
        path: &Path,
        repo: &dyn IdentityRepo,
        org: &OrgId,
    ) -> Result<PepperState, TokenError> {
        match read(path)? {
            Loaded::Ok(p) => Ok(PepperState::Ready(p)),
            Loaded::Bad(why) => Ok(disabled(path, why)),
            Loaded::Missing => {
                let any = repo
                    .list_tokens(org, None, Page::first(1))
                    .await
                    .map_err(TokenError::Store)?;
                if any.items.is_empty() {
                    create(path)
                } else {
                    Ok(disabled(path, "missing while tokens exist"))
                }
            }
        }
    }
}

fn disabled(path: &Path, why: &'static str) -> PepperState {
    tracing::error!(path = %path.display(), why, "token pepper unusable; local tokens disabled");
    PepperState::Disabled
}

fn io(path: &Path) -> impl FnOnce(std::io::Error) -> TokenError + '_ {
    move |source| TokenError::Io {
        path: path.to_owned(),
        source,
    }
}

pub(crate) fn read(path: &Path) -> Result<Loaded, TokenError> {
    let before = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Loaded::Missing),
        Err(e) => return Err(io(path)(e)),
    };
    if !before.file_type().is_file() {
        return Ok(Loaded::Bad("not a regular file"));
    }
    let file = File::open(path).map_err(io(path))?;
    let m = file.metadata().map_err(io(path))?;
    let uid = current_uid().map_err(|_| io(path)(std::io::ErrorKind::Other.into()))?;
    if (m.dev(), m.ino()) != (before.dev(), before.ino()) {
        return Ok(Loaded::Bad("changed while being opened"));
    }
    if m.uid() != uid {
        return Ok(Loaded::Bad("not owned by the daemon user"));
    }
    if m.mode() & 0o077 != 0 {
        return Ok(Loaded::Bad("accessible to other users"));
    }
    let mut buf = Zeroizing::new(Vec::with_capacity(KEY_LEN + 1));
    file.take(KEY_LEN as u64 + 1)
        .read_to_end(&mut buf)
        .map_err(io(path))?;
    let mut key = Zeroizing::new([0u8; KEY_LEN]);
    if buf.len() != KEY_LEN {
        return Ok(Loaded::Bad("not 32 bytes"));
    }
    key.copy_from_slice(&buf);
    Ok(Loaded::Ok(Pepper::from_key(key)))
}

/// The two steps of [`create_with`] a test replaces to inject a fault: writing the key to the
/// temp file, and the moment before it is linked into place.
pub(crate) struct Steps {
    pub(crate) write: fn(&mut File, &[u8]) -> std::io::Result<()>,
    pub(crate) before_link: fn(&Path),
}

fn write_all(f: &mut File, b: &[u8]) -> std::io::Result<()> {
    f.write_all(b)
}

fn no_step(_: &Path) {}

impl Steps {
    /// What the daemon runs.
    pub(crate) const REAL: Self = Self {
        write: write_all,
        before_link: no_step,
    };
}

/// Creates a new 0600 pepper; a file another process created first is loaded instead.
fn create(path: &Path) -> Result<PepperState, TokenError> {
    create_with(path, &Steps::REAL)
}

/// Creates the pepper atomically (SPA-344): the key goes to a 0600 temp file beside `path`,
/// flushed and checked to be exactly 32 bytes, then hard-linked to `path`, which never
/// overwrites. A crash leaves at most the temp file, never a short `token.pepper`. The parent
/// directory is flushed once the pepper is in place.
pub(crate) fn create_with(path: &Path, steps: &Steps) -> Result<PepperState, TokenError> {
    let key = super::format::random32()?;
    let tag = super::format::random32()?;
    let dir = path.parent().unwrap_or_else(|| Path::new("."));
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy())
        .unwrap_or_default();
    let mut suffix = String::new();
    for b in tag.iter().take(4) {
        let _ = write!(suffix, "{b:02x}");
    }
    let tmp = dir.join(format!("{name}.new-{suffix}"));
    let mut f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&tmp)
        .map_err(io(&tmp))?;
    let written = (steps.write)(&mut f, key.as_slice())
        .and_then(|()| f.sync_all())
        .and_then(|()| f.metadata())
        .map(|m| m.len());
    drop(f);
    let out = match written {
        Ok(len) if len == KEY_LEN as u64 => link(path, &tmp, steps, key),
        Ok(_) => Err(io(&tmp)(std::io::Error::other("short write"))),
        Err(e) => Err(io(&tmp)(e)),
    };
    let _ = fs::remove_file(&tmp);
    if matches!(out, Ok(PepperState::Ready(_))) {
        File::open(dir)
            .and_then(|d| d.sync_all())
            .map_err(io(dir))?;
    }
    out
}

/// Links the written temp file to `path`; a pepper someone else created first is loaded.
fn link(
    path: &Path,
    tmp: &Path,
    steps: &Steps,
    key: Zeroizing<[u8; KEY_LEN]>,
) -> Result<PepperState, TokenError> {
    (steps.before_link)(path);
    match fs::hard_link(tmp, path) {
        Ok(()) => {
            tracing::info!(path = %path.display(), "token pepper created");
            Ok(PepperState::Ready(Pepper::from_key(key)))
        }
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => match read(path)? {
            Loaded::Ok(p) => Ok(PepperState::Ready(p)),
            Loaded::Missing => Ok(disabled(path, "removed while being created")),
            Loaded::Bad(why) => Ok(disabled(path, why)),
        },
        Err(e) => Err(io(path)(e)),
    }
}

fn argon2(pepper: &Pepper) -> Result<Argon2<'_>, TokenError> {
    let params =
        Params::new(M_COST, T_COST, P_COST, Some(OUT_LEN)).map_err(|_| TokenError::Hash)?;
    Argon2::new_with_secret(
        pepper.key.as_slice(),
        Algorithm::Argon2id,
        Version::V0x13,
        params,
    )
    .map_err(|_| TokenError::Hash)
}

/// The PHC hash of `secret` under `pepper`, with a fresh 16-byte salt.
pub(crate) fn hash(pepper: &Pepper, secret: &str) -> Result<PhcHash, TokenError> {
    let salt = try_generate_salt().map_err(|_| TokenError::Rng)?;
    let h = argon2(pepper)?
        .hash_password_with_salt(secret.as_bytes(), &salt)
        .map_err(|_| TokenError::Hash)?;
    Ok(PhcHash(h.to_string()))
}

/// True only if `secret` matches `phc` under `pepper`; the compare inside argon2 is constant
/// time. Any error, or a hash with other parameters, is false.
pub(crate) fn verify(pepper: &Pepper, secret: &str, phc: &PhcHash) -> bool {
    if !phc.0.starts_with(PHC_HEAD) {
        return false;
    }
    argon2(pepper).is_ok_and(|a| a.verify_password(secret.as_bytes(), phc.0.as_str()).is_ok())
}

/// The verified-token cache key: HMAC-SHA256(pepper, token). `None` never happens in practice
/// (HMAC takes any key length); the caller then skips the cache.
pub(crate) fn cache_key(pepper: &Pepper, token: &str) -> Option<[u8; 32]> {
    let mut m = <Hmac<Sha256> as KeyInit>::new_from_slice(pepper.key.as_slice()).ok()?;
    m.update(token.as_bytes());
    Some(m.finalize().into_bytes().into())
}

#[cfg(test)]
#[path = "hash_tests.rs"]
mod tests;
