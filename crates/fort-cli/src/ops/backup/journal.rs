//! Restore's journal, `/var/backups/fort/pre-restore-<ts>/MOVED.json` (M15e impl-plan
//! `restore.rs` step 5): every move of a live file aside, every directory created and every
//! file placed is recorded and `fsync`ed **before** it happens, so a revert (immediate, or a
//! later `restore --revert-unfinished`) can always put the originals back. A finished journal is
//! renamed, so only an unfinished one is still called `MOVED.json`.

use std::fs;
use std::io::{ErrorKind, Read as _};
use std::path::{Path, PathBuf};

use fort_core::time::TimestampMs;
use serde::{Deserialize, Serialize};
use ulid::Ulid;

use super::super::keys::{Ids, Layout, fix_meta, io_err, rename_into, sync_dir};
use super::disk::{Disk, How};
use super::io::{compact_ts, open_nofollow, trusted};
use super::manifest::{DATABASES, allowed_file, normal_abs};
use super::{BACKUP_DIR, BackupError};

/// An unfinished journal.
pub const JOURNAL: &str = "MOVED.json";
/// A journal whose restore completed.
pub const DONE: &str = "MOVED.done.json";
/// A journal whose revert completed.
pub const REVERTED: &str = "MOVED.reverted.json";
const FORMAT: u32 = 1;
const LIMIT: u64 = 16 << 20;

/// One live file moved aside.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Move {
    /// Its live path.
    pub live: String,
    /// Where it was moved (inside the pre-restore directory).
    pub saved: String,
    /// How.
    pub how: How,
}

/// How far a revert got, so a retry never mistakes an original it already put back for a file
/// the restore placed.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RevertProgress {
    /// Every placed file (and sidecar) has been set aside; never set aside again.
    pub aside_done: bool,
    /// Live paths being, or already, set aside, each recorded before its move.
    pub aside: Vec<String>,
    /// Live paths whose original is back, each recorded once it is.
    pub back: Vec<String>,
}

/// `MOVED.json`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Journal {
    /// Always 1.
    pub format: u32,
    /// The pre-restore directory (absolute, logical).
    pub dir: String,
    /// The archive being restored.
    pub archive_sha256: String,
    /// The `restored_from_backup` entry, once it is about to be written.
    pub entry: Option<Ulid>,
    /// The moves, in order.
    pub moves: Vec<Move>,
    /// Directories restore created, parents first.
    pub created_dirs: Vec<String>,
    /// Files about to be placed, in order.
    pub placed: Vec<String>,
    /// The revert's progress (empty until a revert starts).
    #[serde(default)]
    pub revert: RevertProgress,
    /// Whether the guard drop-ins that keep fortd and the gateway from starting are in place.
    #[serde(default)]
    pub blocked: bool,
}

/// Whether `path` is a database's `-wal` or `-shm`.
pub fn is_sidecar(path: &str) -> bool {
    DATABASES
        .iter()
        .any(|db| [format!("{db}-wal"), format!("{db}-shm")].contains(&path.to_owned()))
}

/// A journal on disk.
#[derive(Debug)]
pub struct Journalled {
    /// The journal file.
    pub path: PathBuf,
    /// The pre-restore directory.
    pub dir: PathBuf,
    /// Its contents.
    pub j: Journal,
    root: Ids,
}

impl Journalled {
    /// Creates `pre-restore-<ts>/` (root 0700) and an empty journal in it.
    pub fn create(
        layout: &Layout,
        disk: &dyn Disk,
        now: TimestampMs,
        archive_sha256: &str,
        root: Ids,
    ) -> Result<Self, BackupError> {
        let logical = format!("{BACKUP_DIR}/pre-restore-{}", compact_ts(now)?);
        let dir = layout.path(&logical);
        fs::create_dir(&dir).map_err(io_err(&dir))?;
        fix_meta(&dir, root, 0o700)?;
        disk.sync_dir(dir.parent().unwrap_or(&dir))?;
        let made = Self {
            path: dir.join(JOURNAL),
            dir,
            j: Journal {
                format: FORMAT,
                dir: logical,
                archive_sha256: archive_sha256.to_owned(),
                entry: None,
                moves: vec![],
                created_dirs: vec![],
                placed: vec![],
                revert: RevertProgress::default(),
                blocked: false,
            },
            root,
        };
        made.save()?;
        Ok(made)
    }

    /// Reads and checks an unfinished journal.
    pub fn load(layout: &Layout, path: &Path, root: Ids) -> Result<Self, BackupError> {
        let mut f = open_nofollow(path)?;
        // Only root may have written the journal or its directory.
        trusted(&f.metadata().map_err(io_err(path))?, root.uid, JOURNAL)?;
        let parent = path.parent().unwrap_or(path);
        trusted(
            &fs::symlink_metadata(parent).map_err(io_err(parent))?,
            root.uid,
            JOURNAL,
        )?;
        let mut bytes = Vec::new();
        f.by_ref()
            .take(LIMIT)
            .read_to_end(&mut bytes)
            .map_err(io_err(path))?;
        let bad = || BackupError::Refused(format!("{} is not a restore journal", path.display()));
        let j: Journal = serde_json::from_slice(&bytes).map_err(|_| bad())?;
        let dir = layout.path(&j.dir);
        let inside = |p: &str| normal_abs(p) && p.starts_with(&format!("{}/", j.dir));
        let ok = j.format == FORMAT
            && normal_abs(&j.dir)
            && j.dir.starts_with(&format!("{BACKUP_DIR}/pre-restore-"))
            && path.parent() == Some(dir.as_path())
            && j.moves
                .iter()
                .all(|m| (allowed_file(&m.live) || is_sidecar(&m.live)) && inside(&m.saved))
            && j.placed.iter().all(|p| allowed_file(p))
            && j.revert
                .aside
                .iter()
                .chain(&j.revert.back)
                .all(|p| allowed_file(p) || is_sidecar(p))
            && j.created_dirs.iter().all(|d| normal_abs(d));
        if !ok {
            return Err(bad());
        }
        Ok(Self {
            path: path.to_path_buf(),
            dir,
            j,
            root,
        })
    }

    /// Writes the journal (temp file, `fsync`, rename, `fsync` of the directory).
    pub fn save(&self) -> Result<(), BackupError> {
        let json = serde_json::to_vec_pretty(&self.j)
            .map_err(|_| BackupError::Failed("the restore journal cannot be written".into()))?;
        Ok(rename_into(&self.path, &json, self.root, 0o600)?)
    }

    /// Marks the journal finished by renaming it to `name` ([`DONE`] or [`REVERTED`]).
    pub fn finish(&self, name: &str) -> Result<(), BackupError> {
        let to = self.dir.join(name);
        fs::rename(&self.path, &to).map_err(io_err(&self.path))?;
        Ok(sync_dir(&self.dir)?)
    }
}

/// Every unfinished journal under `/var/backups/fort`.
pub fn unfinished(layout: &Layout) -> Result<Vec<PathBuf>, BackupError> {
    let dir = layout.path(BACKUP_DIR);
    let entries = match fs::read_dir(&dir) {
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(vec![]),
        other => other.map_err(io_err(&dir))?,
    };
    let mut out = vec![];
    for e in entries {
        let e = e.map_err(io_err(&dir))?;
        let name = e.file_name().to_string_lossy().into_owned();
        let journal = e.path().join(JOURNAL);
        if name.starts_with("pre-restore-") && fs::symlink_metadata(&journal).is_ok() {
            out.push(journal);
        }
    }
    out.sort();
    Ok(out)
}
