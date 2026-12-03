//! `MANIFEST.json` (design/11 §3.15.4): what a backup archive holds, file by file, with each
//! file's SHA-256, mode and owner. Owners are account names from the path table (§3.3), never
//! numeric ids: `useradd` allocates those per host, so restore resolves each name again.

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use fort_config::install_record::INSTALL_RECORD;
use fort_config::keys::{KEYS_DIR, REGISTRY, TLS_DIR};
use fort_core::time::TimestampMs;
use serde::{Deserialize, Serialize};

use super::super::fsops::{Group, RENDERED, UNITS, User, all_dirs, from_owner};
use super::io::sha256_file;

/// The manifest format this build writes and reads.
pub const FORMAT: u32 = 1;
/// The manifest's name at the top of the archive.
pub const MANIFEST: &str = "MANIFEST.json";
/// The most a manifest may be.
const MANIFEST_LIMIT: u64 = 16 << 20;

/// `state.db`.
pub const STATE_DB: &str = "/var/lib/fort/state.db";
/// `ledger.db`.
pub const LEDGER_DB: &str = "/var/lib/fort/ledger.db";
/// The gateway's `openshell.db`.
pub const OPENSHELL_DB: &str = "/var/lib/openshell/gateway/openshell.db";
/// The directory of the gateway's key-encryption key.
pub const KEK_DIR: &str = "/var/lib/openshell/gateway/credentials";
/// The gateway's key-encryption key (without it `openshell.db`'s credentials are unreadable).
pub const GATEWAY_KEK: &str = "/var/lib/openshell/gateway/credentials/key-encryption-key.bin";
/// The databases, in snapshot order: `state.db` before `ledger.db` (threat row 29).
pub const DATABASES: [&str; 3] = [STATE_DB, LEDGER_DB, OPENSHELL_DB];
/// The single files copied as they are.
pub const FILES: [&str; 2] = [INSTALL_RECORD, GATEWAY_KEK];
/// The directory trees copied whole.
pub const TREES: [&str; 4] = ["/etc/fort", "/etc/openshell", KEYS_DIR, TLS_DIR];

/// The schema versions of the two Fort databases (`None` for a file Fort never migrated).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Schema {
    /// `state.db`.
    pub state: Option<i64>,
    /// `ledger.db`.
    pub ledger: Option<i64>,
}

/// One directory, created by restore when missing.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DirEntry {
    /// Absolute path.
    pub path: String,
    /// Permission bits.
    pub mode: u32,
    /// Owner name.
    pub owner: String,
    /// Group name.
    pub group: String,
}

/// One file.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FileEntry {
    /// Absolute path.
    pub path: String,
    /// Lowercase hex SHA-256 of the archived bytes.
    pub sha256: String,
    /// Permission bits.
    pub mode: u32,
    /// Owner name.
    pub owner: String,
    /// Group name.
    pub group: String,
}

/// `MANIFEST.json`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BackupManifest {
    /// [`FORMAT`].
    pub format: u32,
    /// When the archive was made.
    #[serde(with = "fort_core::ledger::ts")]
    pub created_at: TimestampMs,
    /// The host it was made on.
    pub host: String,
    /// The Fort version installed there.
    pub fort_version: String,
    /// The OpenShell version installed there.
    pub openshell_version: String,
    /// The database schema versions.
    pub schema: Schema,
    /// Every directory, parents first.
    pub dirs: Vec<DirEntry>,
    /// Every file.
    pub files: Vec<FileEntry>,
}

/// Why a manifest or an extracted tree is refused. Paths are archive data, quoted with `{:?}`.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum ManifestError {
    /// The manifest is not valid JSON of this format.
    #[error("MANIFEST.json cannot be read: {0}")]
    Parse(String),
    /// A path is not absolute, not normal, or outside what a backup holds.
    #[error("MANIFEST.json names a path a backup may not hold: {0:?}")]
    Path(String),
    /// A path is listed twice.
    #[error("MANIFEST.json lists {0:?} twice")]
    Duplicate(String),
    /// A field is malformed.
    #[error("MANIFEST.json entry {0:?} is malformed or disagrees with the path table")]
    Field(String),
    /// A listed file is absent from the archive.
    #[error("{0:?} is listed but not in the archive")]
    Missing(String),
    /// A file's bytes do not hash to the manifest's value.
    #[error("{0:?} does not match its SHA-256 in MANIFEST.json")]
    Mismatch(String),
    /// The archive holds a file the manifest does not list.
    #[error("the archive holds {0:?}, which MANIFEST.json does not list")]
    Unlisted(String),
    /// The archive holds a symlink, device, FIFO or socket.
    #[error("{0:?} is not a regular file or directory")]
    NotRegular(String),
    /// A file could not be read.
    #[error("{0:?}: {1:?}")]
    Io(String, std::io::ErrorKind),
}

/// Whether `path` is absolute and normal: no `.`, `..` or empty component, no trailing `/`.
pub fn normal_abs(path: &str) -> bool {
    let Some(rest) = path.strip_prefix('/') else {
        return false;
    };
    !rest.is_empty()
        && !rest.contains(['\\', '\0'])
        && rest
            .split('/')
            .all(|c| !c.is_empty() && c != "." && c != "..")
}

/// Whether `path` is `root` or below it; a `..` component anywhere never is.
pub(crate) fn under(path: &str, root: &str) -> bool {
    !path.split('/').any(|c| c == "..")
        && (path == root || path.strip_prefix(root).is_some_and(|r| r.starts_with('/')))
}

/// Whether a backup may hold the file `path` (§3.15.4's list).
pub fn allowed_file(path: &str) -> bool {
    normal_abs(path)
        && (DATABASES.contains(&path)
            || FILES.contains(&path)
            || TREES.iter().any(|t| path != *t && under(path, t)))
}

/// Whether `path` is a file a backup may hold whose owner and mode it knows: a listed key,
/// rendered file, unit or database, or a secret under `/etc/fort/secrets`. A setting must name
/// one, so the archive never records a guessed owner (the parent directory's) for a key the
/// daemon cannot then read.
pub(crate) fn listed_file(path: &str) -> bool {
    allowed_file(path)
        && (table_mode(path).is_some()
            || DATABASES.contains(&path)
            || FILES.contains(&path)
            || under(path, "/etc/fort/secrets"))
}

/// Whether a backup may hold the directory `path`.
pub fn allowed_dir(path: &str) -> bool {
    normal_abs(path) && (path == KEK_DIR || TREES.iter().any(|t| under(path, t)))
}

/// The path table's owner of `path`: its own entry (key registry, rendered files, units,
/// directories), else that of its nearest listed ancestor directory, else root.
pub fn owner_of(path: &str) -> (User, Group) {
    if let Some(k) = REGISTRY.iter().find(|k| k.path == path) {
        return from_owner(k.owner);
    }
    let dirs = all_dirs();
    let own = RENDERED.iter().chain(UNITS).chain(dirs.iter());
    if let Some(spec) = own.into_iter().find(|s| s.path == path) {
        return (spec.user, spec.group);
    }
    dirs.iter()
        .filter(|d| path != d.path && under(path, d.path))
        .max_by_key(|d| d.path.len())
        .map_or((User::Root, Group::Root), |d| (d.user, d.group))
}

/// The path table's mode of `path`, when it lists `path` itself.
pub fn table_mode(path: &str) -> Option<u32> {
    let spec = RENDERED.iter().chain(UNITS).find(|s| s.path == path);
    REGISTRY
        .iter()
        .find(|k| k.path == path)
        .map(|k| k.mode)
        .or_else(|| spec.map(|s| s.mode))
        .or_else(|| all_dirs().iter().find(|s| s.path == path).map(|s| s.mode))
}

/// Whether `path` holds key material, which must have no group or other bits.
pub fn secret(path: &str) -> bool {
    let ext = Path::new(path).extension().and_then(|e| e.to_str());
    // No group or other bits in the table's mode: its six low bits are clear.
    table_mode(path).is_some_and(|m| m.trailing_zeros() >= 6)
        || under(path, "/etc/fort/secrets")
        || path == GATEWAY_KEK
        || ext == Some("key")
        || (under(path, KEYS_DIR) && !matches!(ext, Some("pub" | "pem")))
}

/// The mode a backup records for `path`: the path table's, else the live bits without setuid,
/// setgid or sticky, and without group and other bits on a secret.
pub fn mode_for(path: &str, live: u32) -> u32 {
    let mode = live & 0o777;
    table_mode(path).unwrap_or(if secret(path) { mode & 0o700 } else { mode })
}

fn account(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 32
        && name
            .bytes()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-' || c == b'_')
}

/// Owners and modes must agree with the path table, never raise a secret's bits, and carry no
/// setuid, setgid or sticky bit.
fn check_meta(path: &str, mode: u32, owner: &str, group: &str) -> Result<(), ManifestError> {
    let (user, grp) = owner_of(path);
    let table = (user.name(), grp.name()) == (owner, group)
        && table_mode(path).is_none_or(|m| m == mode)
        && !(secret(path) && mode & 0o077 != 0);
    if mode > 0o777 || !account(owner) || !account(group) || !table {
        return Err(ManifestError::Field(path.to_owned()));
    }
    Ok(())
}

impl BackupManifest {
    /// Parses and validates `bytes`: the format, every path, field and duplicate.
    pub fn parse(bytes: &[u8]) -> Result<Self, ManifestError> {
        let m: Self =
            serde_json::from_slice(bytes).map_err(|e| ManifestError::Parse(describe(&e)))?;
        m.validate()?;
        Ok(m)
    }

    /// Reads `path` (a regular file of at most 16 MiB) and parses it.
    pub fn read(path: &Path) -> Result<Self, ManifestError> {
        let io = |e: std::io::Error| ManifestError::Io(MANIFEST.into(), e.kind());
        let meta = fs::symlink_metadata(path).map_err(io)?;
        if !meta.is_file() {
            return Err(ManifestError::NotRegular(MANIFEST.into()));
        }
        if meta.len() > MANIFEST_LIMIT {
            return Err(ManifestError::Parse("larger than 16 MiB".into()));
        }
        Self::parse(&fs::read(path).map_err(io)?)
    }

    /// The JSON text.
    pub fn to_json(&self) -> Result<Vec<u8>, ManifestError> {
        serde_json::to_vec_pretty(self).map_err(|e| ManifestError::Parse(e.to_string()))
    }

    fn validate(&self) -> Result<(), ManifestError> {
        if self.format != FORMAT {
            return Err(ManifestError::Parse(format!("format {}", self.format)));
        }
        let mut seen = std::collections::BTreeSet::new();
        for d in &self.dirs {
            if !allowed_dir(&d.path) {
                return Err(ManifestError::Path(d.path.clone()));
            }
            check_meta(&d.path, d.mode, &d.owner, &d.group)?;
            if !seen.insert(d.path.as_str()) {
                return Err(ManifestError::Duplicate(d.path.clone()));
            }
        }
        for f in &self.files {
            if !allowed_file(&f.path) {
                return Err(ManifestError::Path(f.path.clone()));
            }
            check_meta(&f.path, f.mode, &f.owner, &f.group)?;
            let hex = f.sha256.len() == 64
                && f.sha256
                    .bytes()
                    .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c));
            if !hex {
                return Err(ManifestError::Field(f.path.clone()));
            }
            if !seen.insert(f.path.as_str()) {
                return Err(ManifestError::Duplicate(f.path.clone()));
            }
        }
        Ok(())
    }

    /// The entry for file `path`.
    pub fn file(&self, path: &str) -> Option<&FileEntry> {
        self.files.iter().find(|f| f.path == path)
    }
}

/// Every regular file under `dir`, by absolute path (`/` + its path below `dir`), with its
/// SHA-256. A symlink, device, FIFO or socket anywhere refuses.
pub fn hash_tree(dir: &Path) -> Result<BTreeMap<String, String>, ManifestError> {
    let name = |p: &Path| format!("/{}", p.strip_prefix(dir).unwrap_or(p).to_string_lossy());
    let io = |p: &Path, e: std::io::Error| ManifestError::Io(name(p), e.kind());
    let mut out = BTreeMap::new();
    let mut stack = vec![dir.to_path_buf()];
    while let Some(d) = stack.pop() {
        for entry in fs::read_dir(&d).map_err(|e| io(&d, e))? {
            let path = entry.map_err(|e| io(&d, e))?.path();
            let meta = fs::symlink_metadata(&path).map_err(|e| io(&path, e))?;
            if meta.is_dir() {
                stack.push(path);
            } else if meta.is_file() {
                let sha = sha256_file(&path).map_err(|e| io(&path, e))?;
                out.insert(name(&path), sha);
            } else {
                return Err(ManifestError::NotRegular(name(&path)));
            }
        }
    }
    Ok(out)
}

/// Checks the tree extracted at `dir` against `m`: every listed file present with its hash, and
/// no other file but the manifest itself.
pub fn check_tree(dir: &Path, m: &BackupManifest) -> Result<(), ManifestError> {
    let mut tree = hash_tree(dir)?;
    tree.remove(&format!("/{MANIFEST}"));
    for f in &m.files {
        match tree.remove(&f.path) {
            None => return Err(ManifestError::Missing(f.path.clone())),
            Some(sha) if sha != f.sha256 => return Err(ManifestError::Mismatch(f.path.clone())),
            Some(_) => {}
        }
    }
    match tree.into_keys().next() {
        Some(extra) => Err(ManifestError::Unlisted(extra)),
        None => Ok(()),
    }
}

/// A JSON error as its category and position, never serde's text, which quotes the offending
/// value (an archive's contents are data, not something to print).
fn describe(e: &serde_json::Error) -> String {
    use serde_json::error::Category;
    let what = match e.classify() {
        Category::Io => "unreadable",
        Category::Syntax => "not valid JSON",
        Category::Data => "a field has the wrong type or an unknown name",
        Category::Eof => "ends early",
    };
    format!("{what} at line {}, column {}", e.line(), e.column())
}

#[cfg(test)]
#[path = "manifest_tests.rs"]
mod tests;
