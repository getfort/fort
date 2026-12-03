//! [`CredentialStore`]: `config.toml` and `credentials/<context>.json` under the CLI config
//! directory (design/05 §2.3, R40). Both directories are 0700 and every credential file 0600,
//! owned by the user; anything broader, owned by someone else or a symlink is refused (AUTH-008).
//! The checks run on the opened file, which must be the one the path's `lstat` saw.

use std::fs::{self, File, Metadata, OpenOptions};
use std::io::{Read, Write};
use std::os::fd::OwnedFd;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

use fort_config::cli::{CliConfig, CliContext};
use zeroize::Zeroizing;

pub(crate) use super::credfile::{encode_bound, parse, parse_bound};
use super::refresh::{LOCK_RETRY, LOCK_WAIT, lock_file_blocking};
use super::{ClientError, Credential, Fingerprint};

/// Largest credential, token or config file read.
const MAX_FILE: u64 = 64 * 1024;

/// The CLI config directory: `$XDG_CONFIG_HOME/fort` when that is absolute, else
/// `$HOME/.config/fort` (Linux and macOS alike).
pub fn config_dir() -> Result<PathBuf, ClientError> {
    let var = |k| {
        std::env::var_os(k)
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
    };
    if let Some(x) = var("XDG_CONFIG_HOME").filter(|p| p.is_absolute()) {
        return Ok(x.join("fort"));
    }
    var("HOME")
        .map(|h| h.join(".config").join("fort"))
        .ok_or(ClientError::NoConfigDir)
}

/// The credential files and `config.toml` under one CLI config directory.
#[derive(Clone, PartialEq, Eq)]
pub struct CredentialStore {
    dir: PathBuf,
    env_token: Option<Zeroizing<String>>,
}

impl std::fmt::Debug for CredentialStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CredentialStore")
            .field("dir", &self.dir)
            .field("env_token", &self.env_token.as_ref().map(|_| "[redacted]"))
            .finish()
    }
}

impl CredentialStore {
    /// The store under `dir` (`$XDG_CONFIG_HOME/fort`), from disk only: `FORT_TOKEN` is ignored.
    /// The operator MCP server uses this (design/09 §2.2: no token values from the environment).
    pub fn new(dir: impl Into<PathBuf>) -> Self {
        Self {
            dir: dir.into(),
            env_token: None,
        }
    }

    /// The CLI's store: `FORT_TOKEN`, when set, takes precedence over the file and is never
    /// written (design/05 §2.3).
    pub fn for_cli(dir: impl Into<PathBuf>) -> Self {
        let token = std::env::var("FORT_TOKEN").ok().filter(|t| !t.is_empty());
        Self::with_env_token(dir, token)
    }

    /// [`Self::for_cli`] with the `FORT_TOKEN` value given explicitly.
    pub fn with_env_token(dir: impl Into<PathBuf>, token: Option<String>) -> Self {
        Self {
            dir: dir.into(),
            env_token: token.map(Zeroizing::new),
        }
    }

    /// The CLI config directory.
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    pub(crate) fn cred_path(&self, context: &str) -> Result<PathBuf, ClientError> {
        CliContext::credentials_path(&self.dir, context)
            .ok_or_else(|| ClientError::InvalidContext(context.to_owned()))
    }

    /// The credential for `context`: the `FORT_TOKEN` value for the CLI's store, else the file.
    pub fn load(&self, context: &str) -> Result<Credential, ClientError> {
        let path = self.cred_path(context)?;
        if let Some(t) = &self.env_token {
            return Ok(Credential::Token {
                token: Zeroizing::new(t.as_str().to_owned()),
            });
        }
        let not_logged_in = || ClientError::NotLoggedIn {
            context: context.to_owned(),
        };
        let uid = current_uid()?;
        if !self.dirs_ok(uid)? {
            return Err(not_logged_in());
        }
        let file = open_private(&path, uid)?.ok_or_else(not_logged_in)?;
        parse(&path, &read_capped(&path, file)?)
    }

    /// [`Self::load`] together with the CA the credential was saved for ([`Self::save_bound`]),
    /// read from the same file, so the two always belong to one login. `None` for `FORT_TOKEN`
    /// and for a file written without one.
    pub fn load_bound(
        &self,
        context: &str,
    ) -> Result<(Credential, Option<Fingerprint>), ClientError> {
        if self.env_token.is_some() {
            return Ok((self.load(context)?, None));
        }
        let path = self.cred_path(context)?;
        let not_logged_in = || ClientError::NotLoggedIn {
            context: context.to_owned(),
        };
        let uid = current_uid()?;
        if !self.dirs_ok(uid)? {
            return Err(not_logged_in());
        }
        let file = open_private(&path, uid)?.ok_or_else(not_logged_in)?;
        parse_bound(&path, &read_capped(&path, file)?)
    }

    /// `Ok(false)` when either directory is missing; an error when either is too broad (AUTH-008).
    pub(crate) fn dirs_ok(&self, uid: u32) -> Result<bool, ClientError> {
        Ok(check_dir(&self.dir, uid)? && check_dir(&self.creds_dir(), uid)?)
    }

    /// Writes `cred` for `context` atomically, mode 0600, creating the 0700 directories. Waits
    /// for an in-flight refresh of the same file (its lock), so neither undoes the other.
    pub fn save(&self, context: &str, cred: &Credential) -> Result<(), ClientError> {
        self.write(context, cred, None)
    }

    /// [`Self::save`], recording in the same file the CA of the server this credential is for,
    /// so a reader can check that a credential and its connection belong together without any
    /// lock (AUTH-003). A refresh keeps the binding.
    pub fn save_bound(
        &self,
        context: &str,
        cred: &Credential,
        ca: Fingerprint,
    ) -> Result<(), ClientError> {
        self.write(context, cred, Some(ca))
    }

    fn write(
        &self,
        context: &str,
        cred: &Credential,
        ca: Option<Fingerprint>,
    ) -> Result<(), ClientError> {
        let path = self.cred_path(context)?;
        if let (Some(env), Credential::Token { token }) = (&self.env_token, cred)
            && env.as_str() == token.as_str()
        {
            return Err(ClientError::Permissions {
                path,
                fix: "would hold the FORT_TOKEN value, which is never written to disk",
            });
        }
        let uid = current_uid()?;
        ensure_dir(&self.dir, uid)?;
        ensure_dir(&self.creds_dir(), uid)?;
        let _lock = lock_file_blocking(&path, uid)?;
        write_atomic(&path, encode_bound(cred, ca)?.as_bytes())
    }

    /// Deletes the credential file of `context` (`fort logout`); a missing file is fine. Waits
    /// for an in-flight refresh; a file too broad to use is still deleted.
    pub fn delete(&self, context: &str) -> Result<(), ClientError> {
        let path = self.cred_path(context)?;
        let _lock = match lock_file_blocking(&path, current_uid()?) {
            Err(ClientError::Permissions { .. }) => None,
            other => other?,
        };
        match fs::remove_file(&path) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
                Err(ClientError::Io { path, source: e })
            }
            _ => Ok(()),
        }
    }

    /// `config.toml`; the default (no contexts) when it or the directory does not exist yet.
    /// Refused when group- or world-writable or owned by someone else: it holds the CA pin.
    pub fn load_config(&self) -> Result<CliConfig, ClientError> {
        let path = self.config_path();
        let uid = current_uid()?;
        if !check_dir(&self.dir, uid)? {
            return Ok(CliConfig::default());
        }
        let Some(file) = open_checked(
            &path,
            uid,
            0o022,
            "is writable by other users; run `chmod 600` on it",
        )?
        else {
            return Ok(CliConfig::default());
        };
        let text = String::from_utf8(read_capped(&path, file)?.to_vec())
            .map_err(|_| ClientError::Malformed { path: path.clone() })?;
        let cfg: CliConfig =
            toml::from_str(&text).map_err(|_| ClientError::Malformed { path: path.clone() })?;
        cfg.validate()
            .map_err(|_| ClientError::Malformed { path })?;
        Ok(cfg)
    }

    /// Writes `config.toml` atomically, mode 0600.
    pub fn save_config(&self, cfg: &CliConfig) -> Result<(), ClientError> {
        self.update_config(|c| {
            *c = cfg.clone();
            Ok(())
        })
    }

    /// Reads, changes and writes `config.toml` under an exclusive lock on the config directory,
    /// so concurrent writers (two first logins pinning a CA) cannot lose each other's change.
    pub fn update_config(
        &self,
        change: impl FnOnce(&mut CliConfig) -> Result<(), ClientError>,
    ) -> Result<(), ClientError> {
        let path = self.config_path();
        let uid = current_uid()?;
        ensure_dir(&self.dir, uid)?;
        let _lock = lock_dir(&self.dir)?;
        let mut cfg = self.load_config()?;
        change(&mut cfg)?;
        cfg.validate()
            .map_err(|_| ClientError::Malformed { path: path.clone() })?;
        let text =
            toml::to_string(&cfg).map_err(|_| ClientError::Malformed { path: path.clone() })?;
        write_atomic(&path, text.as_bytes())
    }

    fn creds_dir(&self) -> PathBuf {
        self.dir.join("credentials")
    }

    fn config_path(&self) -> PathBuf {
        self.dir.join("config.toml")
    }
}

/// A `FORT_TOKEN_FILE` (design/09 §2.2): mode 0600 or narrower, owned by the user, not a
/// symlink; the token without surrounding whitespace.
pub fn load_token_file(path: &Path) -> Result<Zeroizing<String>, ClientError> {
    let file = open_private(path, current_uid()?)?.ok_or_else(|| ClientError::Io {
        path: path.to_owned(),
        source: std::io::ErrorKind::NotFound.into(),
    })?;
    let raw = read_capped(path, file)?;
    let token = std::str::from_utf8(&raw)
        .map(str::trim)
        .ok()
        .filter(|t| !t.is_empty())
        .ok_or_else(|| ClientError::Malformed {
            path: path.to_owned(),
        })?;
    Ok(Zeroizing::new(token.to_owned()))
}

/// This process's effective uid: the owner of a pipe it creates (Linux and macOS give a new pipe
/// the caller's uid). `std` exposes no `getuid`, and `nix` is reserved to other crates (ARC-017).
pub(crate) fn current_uid() -> Result<u32, ClientError> {
    let io = |source| ClientError::Io {
        path: PathBuf::from("<pipe>"),
        source,
    };
    let (read, _write) = std::io::pipe().map_err(io)?;
    let meta = File::from(OwnedFd::from(read)).metadata().map_err(io)?;
    Ok(meta.uid())
}

fn perm(path: &Path, fix: &'static str) -> ClientError {
    ClientError::Permissions {
        path: path.to_owned(),
        fix,
    }
}

/// `Ok(false)` when `path` does not exist; an error unless it is a real directory owned by `uid`
/// with no group or world bits.
pub(crate) fn check_dir(path: &Path, uid: u32) -> Result<bool, ClientError> {
    let m = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(source) => {
            return Err(ClientError::Io {
                path: path.to_owned(),
                source,
            });
        }
    };
    if !m.file_type().is_dir() {
        return Err(perm(
            path,
            "is not a directory (or is a symlink); replace it with a directory",
        ));
    }
    if m.uid() != uid {
        return Err(perm(path, "is owned by another user"));
    }
    if m.mode() & 0o077 != 0 {
        return Err(perm(
            path,
            "is accessible to other users; run `chmod 700` on it",
        ));
    }
    Ok(true)
}

/// An exclusive `flock` on the (already checked) directory `dir`, waiting up to 30 s.
fn lock_dir(dir: &Path) -> Result<File, ClientError> {
    let io = |source| ClientError::Io {
        path: dir.to_owned(),
        source,
    };
    let f = File::open(dir).map_err(io)?;
    let start = std::time::Instant::now();
    loop {
        match f.try_lock() {
            Ok(()) => return Ok(f),
            Err(std::fs::TryLockError::WouldBlock) if start.elapsed() < LOCK_WAIT => {
                std::thread::sleep(LOCK_RETRY);
            }
            Err(std::fs::TryLockError::WouldBlock) => {
                return Err(ClientError::LockTimeout {
                    path: dir.to_owned(),
                });
            }
            Err(std::fs::TryLockError::Error(e)) => return Err(io(e)),
        }
    }
}

/// Creates `path` with mode 0700 when missing (its parents with the default mode), then checks it.
fn ensure_dir(path: &Path, uid: u32) -> Result<(), ClientError> {
    if !check_dir(path, uid)? {
        let io = |source| ClientError::Io {
            path: path.to_owned(),
            source,
        };
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).map_err(io)?;
        }
        match fs::DirBuilder::new().mode(0o700).create(path) {
            Err(e) if e.kind() != std::io::ErrorKind::AlreadyExists => return Err(io(e)),
            _ => {}
        }
        check_dir(path, uid)?;
    }
    Ok(())
}

/// Opens a credential or token file: `None` when missing; refused unless a regular file (not a
/// symlink), owned by `uid`, with no group or world bits (AUTH-008).
pub(crate) fn open_private(path: &Path, uid: u32) -> Result<Option<File>, ClientError> {
    open_checked(
        path,
        uid,
        0o077,
        "is accessible to other users; run `chmod 600` on it",
    )
}

fn open_checked(
    path: &Path,
    uid: u32,
    forbidden: u32,
    fix: &'static str,
) -> Result<Option<File>, ClientError> {
    let io = |source| ClientError::Io {
        path: path.to_owned(),
        source,
    };
    let before = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(io(e)),
    };
    // Checked before opening: opening a FIFO would block.
    if !before.file_type().is_file() {
        return Err(perm(
            path,
            "is not a regular file (or is a symlink); replace it",
        ));
    }
    let file = match File::open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(io(e)),
    };
    let m = file.metadata().map_err(io)?;
    if !same_file(&before, &m) {
        return Err(perm(path, "changed while being opened; try again"));
    }
    if m.uid() != uid {
        return Err(perm(path, "is owned by another user"));
    }
    if m.mode() & forbidden != 0 {
        return Err(perm(path, fix));
    }
    Ok(Some(file))
}

pub(crate) fn same_file(a: &Metadata, b: &Metadata) -> bool {
    a.dev() == b.dev() && a.ino() == b.ino()
}

pub(crate) fn read_capped(path: &Path, file: File) -> Result<Zeroizing<Vec<u8>>, ClientError> {
    let mut buf = Zeroizing::new(Vec::new());
    file.take(MAX_FILE + 1)
        .read_to_end(&mut buf)
        .map_err(|source| ClientError::Io {
            path: path.to_owned(),
            source,
        })?;
    if buf.len() as u64 > MAX_FILE {
        return Err(ClientError::Malformed {
            path: path.to_owned(),
        });
    }
    Ok(buf)
}

/// Writes `bytes` to `path` through a 0600 temp file in the same directory, `fsync`, `rename`,
/// then `fsync` of the directory.
pub(crate) fn write_atomic(path: &Path, bytes: &[u8]) -> Result<(), ClientError> {
    let io = |source| ClientError::Io {
        path: path.to_owned(),
        source,
    };
    let dir = path
        .parent()
        .ok_or_else(|| io(std::io::ErrorKind::InvalidInput.into()))?;
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    let tmp = dir.join(format!(".{name}.{}.tmp", ulid::Ulid::generate()));
    let result = (|| {
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp)?;
        f.write_all(bytes)?;
        f.sync_all()?;
        fs::rename(&tmp, path)?;
        File::open(dir)?.sync_all()
    })();
    if result.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    result.map_err(io)
}
