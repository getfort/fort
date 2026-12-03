//! Generated keys for `fort up` (design/11 S09, §3.3–§3.5): the 32-byte secrets, the OTLP token
//! and the ledger key pair, and the file primitives every key write goes through.
//!
//! A key is never overwritten. An existing file is checked for its length or format and only
//! its owner and mode are fixed. A new file is written to a temp file (mode set before any
//! byte), `fsync`ed, then hard-linked to its name, which fails if the name exists. Rotation
//! backs the old file up (design/11 §3.4) and renames the new one over it. No key byte appears in
//! an error, a log line or a `Debug` output (SEC-002).

use std::fmt::Write as _;
use std::fs::{self, DirBuilder, File, OpenOptions, Permissions};
use std::io::{ErrorKind, Write as _};
use std::os::unix::fs::{DirBuilderExt as _, OpenOptionsExt as _, PermissionsExt};
use std::path::{Path, PathBuf};

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use fort_config::keys::{self, KEY_DIRS, KeyFile, KeyKind, Owner, REGISTRY};
use fort_core::time::TimestampMs;
use fort_ledger::keys::{LedgerKey, key_id_of, parse_public_key};
use zeroize::Zeroizing;

pub(crate) use super::keyfile::{fix_meta, meta_differs, read_existing};

/// Where `fort up` backs files up before replacing them (design/11 §3.3, root 0700).
const BACKUP_DIR: &str = "/var/backups/fort";

/// Maps the registry's absolute paths under a root: `/` in production, a temp directory in tests.
#[derive(Clone, Debug)]
pub struct Layout {
    /// The root every absolute path is taken under.
    pub root: PathBuf,
}

impl Layout {
    /// A layout under `root`.
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self { root: root.into() }
    }

    /// `abs` (an absolute path such as [`keys::CA_KEY`]) under the root.
    pub fn path(&self, abs: &str) -> PathBuf {
        self.root.join(abs.trim_start_matches('/'))
    }
}

/// A numeric user and group.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ids {
    /// User id.
    pub uid: u32,
    /// Group id.
    pub gid: u32,
}

/// The ids behind each [`Owner`]. `fort up` resolves the names (M15b); tests pass the current
/// user for all three.
#[derive(Clone, Copy, Debug)]
pub struct Owners {
    /// The `fort` user and group.
    pub fort: Ids,
    /// The `openshell` user and group.
    pub openshell: Ids,
    /// `root`.
    pub root: Ids,
}

impl Owners {
    /// The ids for `owner`.
    pub fn of(&self, owner: Owner) -> Ids {
        match owner {
            Owner::Fort => self.fort,
            Owner::Openshell => self.openshell,
            Owner::Root => self.root,
        }
    }
}

/// What an `ensure_*` call did, by path only.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct KeysReport {
    /// Files and directories written.
    pub created: Vec<PathBuf>,
    /// Existing ones whose owner or mode was fixed (their bytes are kept).
    pub fixed: Vec<PathBuf>,
    /// Existing ones already right.
    pub unchanged: Vec<PathBuf>,
    /// Certificates re-issued over their existing key before they expire (the old one is
    /// backed up first).
    pub renewed: Vec<PathBuf>,
    /// Leftover temp files removed (or, in a dry run, that would be).
    pub removed: Vec<PathBuf>,
}

impl KeysReport {
    /// Appends `other`.
    pub fn merge(&mut self, other: KeysReport) {
        self.created.extend(other.created);
        self.fixed.extend(other.fixed);
        self.unchanged.extend(other.unchanged);
        self.renewed.extend(other.renewed);
        self.removed.extend(other.removed);
    }

    pub(crate) fn keep(&mut self, path: PathBuf, fixed: bool) {
        if fixed {
            self.fixed.push(path);
        } else {
            self.unchanged.push(path);
        }
    }

    /// Creates registry file `path` with `bytes`, never replacing one.
    pub(crate) fn create(
        &mut self,
        layout: &Layout,
        owners: &Owners,
        path: &'static str,
        bytes: &[u8],
    ) -> Result<(), OpsError> {
        let (file, full) = (spec(path)?, layout.path(path));
        write_new(&full, bytes, owners.of(file.owner), file.mode)?;
        self.created.push(full);
        Ok(())
    }

    /// Fixes the owner and mode of existing registry file `path`, keeping its bytes.
    pub(crate) fn keep_file(
        &mut self,
        layout: &Layout,
        owners: &Owners,
        path: &'static str,
    ) -> Result<(), OpsError> {
        let (file, full) = (spec(path)?, layout.path(path));
        let fixed = fix_meta(&full, owners.of(file.owner), file.mode)?;
        self.keep(full, fixed);
        Ok(())
    }
}

/// Why a key operation refused. Every case stops `fort up`; none carries key bytes (SEC-002).
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum OpsError {
    /// A file operation failed.
    #[error("{}: {kind}", .path.display())]
    Io {
        /// The file.
        path: PathBuf,
        /// What failed.
        kind: ErrorKind,
    },
    /// An existing key file is not what its registry entry says; it is never replaced.
    #[error("existing key file {} refused: {why}", .path.display())]
    Existing {
        /// The file.
        path: PathBuf,
        /// What is wrong with it.
        why: &'static str,
    },
    /// Only part of a key set exists; only `fort up --rotate` may replace it.
    #[error("{}", super::keyguard::recovery_text(.set, "incomplete"))]
    PartialPki {
        /// The set.
        set: &'static str,
    },
    /// A key set's files do not belong together (a key that does not match its certificate,
    /// a certificate its CA did not sign, a JWT public key or `kid` from another key).
    #[error("{}", super::keyguard::recovery_text(.set, "incoherent"))]
    IncoherentPki {
        /// The set.
        set: &'static str,
    },
    /// `ledger.pub` does not match `ledger.ed25519`, and the old public key is not archived.
    #[error("ledger.pub does not match ledger.ed25519")]
    IncoherentLedgerKey,
    /// The operating system's random source failed.
    #[error("the random source failed")]
    Random,
    /// Certificate or key generation failed.
    #[error("certificate generation failed: {0}")]
    Cert(&'static str),
    /// The staged KEK is not the one the rotation state was computed from.
    #[error("toolsecrets.kek.next changed since the rotation state was read")]
    KekChanged,
    /// Something accepts connections on `fortd`'s admin socket.
    #[error("fortd is running; stop it before rotating the tool-secret KEK")]
    FortdRunning,
}

pub(crate) fn io_err(path: &Path) -> impl FnOnce(std::io::Error) -> OpsError + '_ {
    move |e| OpsError::Io {
        path: path.to_path_buf(),
        kind: e.kind(),
    }
}

pub(crate) fn existing(path: &Path, why: &'static str) -> OpsError {
    OpsError::Existing {
        path: path.to_path_buf(),
        why,
    }
}

/// Lowercase hex.
pub(crate) fn hex(bytes: &[u8]) -> String {
    bytes
        .iter()
        .fold(String::with_capacity(2 * bytes.len()), |mut out, b| {
            // Writing to a `String` cannot fail.
            let _ = write!(out, "{b:02x}");
            out
        })
}

/// 32 bytes from the operating system's random source.
pub(crate) fn random32() -> Result<Zeroizing<[u8; 32]>, OpsError> {
    let mut bytes = Zeroizing::new([0u8; 32]);
    getrandom::fill(bytes.as_mut()).map_err(|_| OpsError::Random)?;
    Ok(bytes)
}

/// The registry entry for `path`.
pub(crate) fn spec(path: &'static str) -> Result<&'static KeyFile, OpsError> {
    REGISTRY
        .iter()
        .find(|f| f.path == path)
        .ok_or_else(|| existing(Path::new(path), "not in the key registry"))
}

/// Checks `bytes` hold what `kind` says, without revealing them.
pub(crate) fn check_kind(path: &Path, kind: KeyKind, bytes: &[u8]) -> Result<(), OpsError> {
    let is_hex = |s: &[u8], n: usize| {
        let s = s.strip_suffix(b"\n").unwrap_or(s);
        s.len() == n
            && s.iter()
                .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(c))
    };
    let ok = match kind {
        KeyKind::Secret32 | KeyKind::Ed25519Seed => bytes.len() == 32,
        KeyKind::Token43 => {
            bytes.len() == 43
                && bytes
                    .iter()
                    .all(|c| c.is_ascii_alphanumeric() || *c == b'-' || *c == b'_')
        }
        KeyKind::PublicHex => std::str::from_utf8(bytes).is_ok_and(|s| parse_public_key(s).is_ok()),
        KeyKind::Kid => is_hex(bytes, 16),
        KeyKind::PrivatePem | KeyKind::PublicPem | KeyKind::CertPem => {
            crate::ops::pki::pem_is(kind, bytes)
        }
    };
    if ok {
        Ok(())
    } else {
        Err(existing(path, "wrong length or format"))
    }
}

/// The leftover temp files a crashed `fort up` leaves beside registry files (and beside the
/// staged `toolsecrets.kek.next`): regular files named exactly `.<file>.tmp-<16 lowercase hex>`.
/// Reads only. A symlink, a directory, a malformed suffix or another file's name never matches,
/// and `toolsecrets.kek.next` itself (the rotation barrier) has no such suffix.
pub fn sweep_candidates(layout: &Layout) -> Result<Vec<PathBuf>, OpsError> {
    let mut by_dir: std::collections::BTreeMap<PathBuf, Vec<String>> =
        std::collections::BTreeMap::new();
    let abs = REGISTRY
        .iter()
        .map(|f| f.path)
        .chain([keys::TOOLSECRETS_KEK_NEXT]);
    for path in abs {
        let full = layout.path(path);
        if let (Some(dir), Some(name)) = (full.parent(), full.file_name()) {
            by_dir
                .entry(dir.to_path_buf())
                .or_default()
                .push(name.to_string_lossy().into_owned());
        }
    }
    let is_temp = |name: &str, names: &[String]| {
        names.iter().any(|n| {
            name.strip_prefix('.')
                .and_then(|r| r.strip_prefix(n.as_str()))
                .and_then(|r| r.strip_prefix(".tmp-"))
                .is_some_and(|hex| {
                    hex.len() == 16
                        && hex
                            .bytes()
                            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
                })
        })
    };
    let mut found = Vec::new();
    for (dir, names) in &by_dir {
        let entries = match fs::read_dir(dir) {
            Ok(e) => e,
            Err(e) if e.kind() == ErrorKind::NotFound => continue,
            Err(e) => return Err(io_err(dir)(e)),
        };
        for entry in entries {
            let entry = entry.map_err(io_err(dir))?;
            let name = entry.file_name().to_string_lossy().into_owned();
            // `DirEntry::file_type` does not follow a symlink, so only a regular file passes.
            let regular = entry.file_type().is_ok_and(|t| t.is_file());
            if regular && is_temp(&name, names) {
                found.push(entry.path());
            }
        }
    }
    found.sort();
    Ok(found)
}

/// Removes what [`sweep_candidates`] lists and returns it.
pub fn sweep_temps(layout: &Layout) -> Result<Vec<PathBuf>, OpsError> {
    let found = sweep_candidates(layout)?;
    for path in &found {
        fs::remove_file(path).map_err(io_err(path))?;
    }
    Ok(found)
}

fn parent(path: &Path) -> Result<&Path, OpsError> {
    path.parent()
        .ok_or_else(|| existing(path, "has no parent directory"))
}

/// `fsync`s a directory, so a link or rename in it survives a crash.
pub(crate) fn sync_dir(dir: &Path) -> Result<(), OpsError> {
    File::open(dir)
        .and_then(|d| d.sync_all())
        .map_err(io_err(dir))
}

/// Writes `bytes` to a fresh temp file beside `path`, owner and mode set before any byte, and
/// `fsync`s it. The caller links or renames it, and removes it on failure.
pub(crate) fn write_temp(
    path: &Path,
    bytes: &[u8],
    ids: Ids,
    mode: u32,
) -> Result<PathBuf, OpsError> {
    let name = path
        .file_name()
        .ok_or_else(|| existing(path, "has no file name"))?
        .to_string_lossy();
    let suffix = getrandom::u64().map_err(|_| OpsError::Random)?;
    let tmp = path.with_file_name(format!(".{name}.tmp-{suffix:016x}"));
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .open(&tmp)
        .map_err(io_err(&tmp))?;
    let written = std::os::unix::fs::fchown(&file, Some(ids.uid), Some(ids.gid))
        .and_then(|()| file.set_permissions(Permissions::from_mode(mode)))
        .and_then(|()| file.write_all(bytes))
        .and_then(|()| file.sync_all());
    if let Err(e) = written {
        let _ = fs::remove_file(&tmp);
        return Err(io_err(&tmp)(e));
    }
    Ok(tmp)
}

/// Creates `path` with `bytes`; fails if `path` exists, so no file is ever replaced.
pub(crate) fn write_new(path: &Path, bytes: &[u8], ids: Ids, mode: u32) -> Result<(), OpsError> {
    let tmp = write_temp(path, bytes, ids, mode)?;
    let linked = fs::hard_link(&tmp, path);
    let removed = fs::remove_file(&tmp);
    linked.map_err(io_err(path))?;
    removed.map_err(io_err(&tmp))?;
    sync_dir(parent(path)?)
}

/// Renames a fresh copy of `bytes` over `path` (public data, or after [`Backup::save`]).
pub(crate) fn rename_into(path: &Path, bytes: &[u8], ids: Ids, mode: u32) -> Result<(), OpsError> {
    let tmp = write_temp(path, bytes, ids, mode)?;
    commit(&tmp, path)
}

/// Renames a temp file from [`write_temp`] over `path` and `fsync`s the directory.
pub(crate) fn commit(tmp: &Path, path: &Path) -> Result<(), OpsError> {
    if let Err(e) = fs::rename(tmp, path) {
        let _ = fs::remove_file(tmp);
        return Err(io_err(path)(e));
    }
    sync_dir(parent(path)?)
}

/// The backups of one `fort up` run: `/var/backups/fort/<run-ts>/<path>` (design/11 §3.4).
#[derive(Clone, Copy, Debug)]
pub(crate) struct Backup<'a> {
    pub(crate) layout: &'a Layout,
    pub(crate) owner: Ids,
    pub(crate) run: TimestampMs,
}

/// Where a file a daemon refused is kept, next to it: `<path>.rejected` (SPA-488).
pub(crate) fn rejected_path(path: &Path) -> PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push(".rejected");
    PathBuf::from(name)
}

impl Backup<'_> {
    /// This run's backup copy of `path`: `/var/backups/fort/<run-ts>/<path>`.
    fn dest(&self, path: &Path) -> Result<PathBuf, OpsError> {
        let rel = path
            .strip_prefix(&self.layout.root)
            .map_err(|_| existing(path, "outside the layout root"))?;
        Ok(self
            .layout
            .path(BACKUP_DIR)
            .join(self.run.as_millis().to_string())
            .join(rel))
    }

    /// The bytes this run backed up for `path` before replacing it; `None` if it did not.
    pub(crate) fn saved(&self, path: &Path) -> Result<Option<Zeroizing<Vec<u8>>>, OpsError> {
        read_existing(&self.dest(path)?)
    }

    /// Copies the refused `path` to [`rejected_path`] (owner `ids`, 0600), first saving a
    /// `.rejected` left by an earlier run in this run's backup directory (OPS-001). Returns
    /// where it went.
    pub(crate) fn keep_rejected(&self, path: &Path, ids: Ids) -> Result<PathBuf, OpsError> {
        let rejected = rejected_path(path);
        self.save(&rejected)?;
        let bytes = read_existing(path)?.ok_or_else(|| existing(path, "is gone"))?;
        rename_into(&rejected, &bytes, ids, 0o600)?;
        Ok(rejected)
    }

    /// Copies `path` into this run's backup directory (0700) before it is replaced; nothing if
    /// absent. A backup already there from this run must hold the same bytes.
    pub(crate) fn save(&self, path: &Path) -> Result<(), OpsError> {
        let Some(bytes) = read_existing(path)? else {
            return Ok(());
        };
        let dest = self.dest(path)?;
        let dir = parent(&dest)?;
        DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(dir)
            .map_err(io_err(dir))?;
        match read_existing(&dest)? {
            Some(old) if old == bytes => Ok(()),
            Some(_) => Err(existing(&dest, "a different backup exists")),
            None => write_new(&dest, &bytes, self.owner, 0o600),
        }
    }

    /// Backs `path` up, then renames `bytes` over it.
    pub(crate) fn replace(
        &self,
        path: &Path,
        bytes: &[u8],
        ids: Ids,
        mode: u32,
    ) -> Result<(), OpsError> {
        let tmp = write_temp(path, bytes, ids, mode)?;
        if let Err(e) = self.save(path) {
            let _ = fs::remove_file(&tmp);
            return Err(e);
        }
        commit(&tmp, path)
    }
}

/// Creates the key directories (design/11 §3.3) or fixes their owner and mode.
pub(crate) fn ensure_dirs(layout: &Layout, owners: &Owners) -> Result<KeysReport, OpsError> {
    let mut report = KeysReport::default();
    for dir in KEY_DIRS {
        let path = layout.path(dir.path);
        let ids = owners.of(dir.owner);
        match fs::symlink_metadata(&path) {
            Err(e) if e.kind() == ErrorKind::NotFound => {
                DirBuilder::new()
                    .mode(dir.mode)
                    .create(&path)
                    .map_err(io_err(&path))?;
                fix_meta(&path, ids, dir.mode)?;
                report.created.push(path);
            }
            Err(e) => return Err(io_err(&path)(e)),
            Ok(meta) if !meta.file_type().is_dir() => {
                return Err(existing(&path, "not a directory"));
            }
            Ok(_) => {
                let fixed = fix_meta(&path, ids, dir.mode)?;
                report.keep(path, fixed);
            }
        }
    }
    Ok(report)
}

/// Keeps an existing registry file (checked, owner and mode fixed) or creates it from `make`.
/// Returns the file's bytes.
pub(crate) fn ensure_file(
    layout: &Layout,
    owners: &Owners,
    file: &KeyFile,
    make: impl FnOnce() -> Result<Zeroizing<Vec<u8>>, OpsError>,
    report: &mut KeysReport,
) -> Result<Zeroizing<Vec<u8>>, OpsError> {
    let path = layout.path(file.path);
    if let Some(bytes) = read_existing(&path)? {
        check_kind(&path, file.kind, &bytes)?;
        report.keep_file(layout, owners, file.path)?;
        return Ok(bytes);
    }
    let bytes = make()?;
    report.create(layout, owners, file.path, &bytes)?;
    Ok(bytes)
}

/// Fresh bytes for a 32-byte secret, or for the OTLP token (base64url, 43 characters).
pub(crate) fn new_secret(kind: KeyKind) -> Result<Zeroizing<Vec<u8>>, OpsError> {
    let raw = random32()?;
    Ok(match kind {
        KeyKind::Token43 => Zeroizing::new(URL_SAFE_NO_PAD.encode(&raw[..]).into_bytes()),
        _ => Zeroizing::new(raw.to_vec()),
    })
}

/// S09: the key directories, every 32-byte secret, the OTLP token and the ledger key pair.
pub fn ensure_keys(layout: &Layout, owners: &Owners) -> Result<KeysReport, OpsError> {
    let mut report = ensure_dirs(layout, owners)?;
    let simple = REGISTRY
        .iter()
        .filter(|f| f.created && matches!(f.kind, KeyKind::Secret32 | KeyKind::Token43));
    for file in simple {
        ensure_file(layout, owners, file, || new_secret(file.kind), &mut report)?;
    }
    ensure_ledger(layout, owners, &mut report)?;
    Ok(report)
}

/// The text of `ledger.pub` for `seed`.
pub(crate) fn ledger_pub_text(seed: &[u8]) -> Result<String, OpsError> {
    let seed: &[u8; 32] = seed.try_into().map_err(|_| OpsError::IncoherentLedgerKey)?;
    LedgerKey::from_seed(seed)
        .map(|key| key.public_key_file_text())
        .map_err(|_| OpsError::IncoherentLedgerKey)
}

/// Where a retired `ledger.pub` is kept: `ledger.pub.d/<kid>.pub`, `<kid>` being the 32 hex
/// characters of its `key_id` after `ed25519:`.
pub fn ledger_archive_path(layout: &Layout, pub_text: &[u8]) -> Result<PathBuf, OpsError> {
    let text = std::str::from_utf8(pub_text).map_err(|_| OpsError::IncoherentLedgerKey)?;
    let key = parse_public_key(text).map_err(|_| OpsError::IncoherentLedgerKey)?;
    let kid = key_id_of(&key).map_err(|_| OpsError::IncoherentLedgerKey)?;
    let hex = kid.as_str().trim_start_matches("ed25519:");
    Ok(layout.path(keys::LEDGER_PUB_DIR).join(format!("{hex}.pub")))
}

/// Whether `pub_text` is archived with exactly these bytes.
pub(crate) fn ledger_archived(layout: &Layout, pub_text: &[u8]) -> Result<bool, OpsError> {
    let path = ledger_archive_path(layout, pub_text)?;
    Ok(read_existing(&path)?.is_some_and(|old| old.as_slice() == pub_text))
}

/// The ledger seed and `ledger.pub`, which must derive from it. A mismatch whose old public key
/// is archived is an interrupted rotation, completed by rewriting `ledger.pub` (public data);
/// any other mismatch refuses.
pub(crate) fn ensure_ledger(
    layout: &Layout,
    owners: &Owners,
    report: &mut KeysReport,
) -> Result<(), OpsError> {
    let pub_spec = spec(keys::LEDGER_PUB)?;
    let pub_path = layout.path(pub_spec.path);
    let seed_absent = read_existing(&layout.path(keys::LEDGER_KEY))?.is_none();
    if seed_absent && read_existing(&pub_path)?.is_some() {
        return Err(OpsError::IncoherentLedgerKey);
    }
    let make_seed = || Ok(Zeroizing::new(random32()?.to_vec()));
    let seed = ensure_file(layout, owners, spec(keys::LEDGER_KEY)?, make_seed, report)?;
    let expected = ledger_pub_text(&seed)?;
    match read_existing(&pub_path)? {
        None => report.create(layout, owners, pub_spec.path, expected.as_bytes())?,
        Some(old) if old.as_slice() == expected.as_bytes() => {
            report.keep_file(layout, owners, pub_spec.path)?;
        }
        Some(old) => {
            if !ledger_archived(layout, &old)? {
                return Err(OpsError::IncoherentLedgerKey);
            }
            let ids = owners.of(pub_spec.owner);
            rename_into(&pub_path, expected.as_bytes(), ids, pub_spec.mode)?;
            report.fixed.push(pub_path);
        }
    }
    Ok(())
}
