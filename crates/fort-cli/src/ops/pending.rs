//! The CLI half of the pending system-entries file (M15e D1, design/11 §3.13, §3.15).
//!
//! The CLI cannot write `ledger.db`, so `upgrade`, `--rollback` and `restore` leave their
//! `upgraded`, `rolled_back` and `restored_from_backup` entries in `pending-system.json`, and
//! fortd (`bins/fortd/src/wiring/pending.rs`) records them on the `system` stream.
//!
//! **Claim and acknowledge.** Every write here holds an exclusive `flock` on
//! `pending-system.lock`. fortd claims under the same lock by renaming `pending-system.json` to
//! `pending-claimed-<ulid>.json`, so a later append starts a fresh file and no writer loses
//! another's entry. fortd deletes a claimed file only after every entry in it is durable, so an
//! id found in neither file has been recorded. The format (`format: 1`) is fixed for v0; fortd
//! defines the same structures.

use std::fs::{self, File, OpenOptions};
use std::io::{ErrorKind, Read as _};
use std::os::unix::fs::OpenOptionsExt as _;
use std::path::{Path, PathBuf};
use std::time::Duration;

use fort_core::ledger_payload::{EntryBody, EntryKind};
use serde::{Deserialize, Serialize};
use ulid::Ulid;

use crate::ops::keys::{Ids, Layout, OpsError, rename_into};
use crate::ops::up::Wait;

/// The directory of the pending files in production.
pub const PENDING_DIR: &str = "/var/lib/fort";
/// The file the CLI appends to.
pub const PENDING_FILE: &str = "pending-system.json";
/// The lock every writer and fortd's claim hold.
pub const LOCK_FILE: &str = "pending-system.lock";
/// The name prefix of a claimed file: `pending-claimed-<ulid>.json`.
pub const CLAIMED_PREFIX: &str = "pending-claimed-";
/// The name suffix of a claimed file.
pub const CLAIMED_SUFFIX: &str = ".json";
/// The only format v0 reads or writes.
pub const FORMAT: u32 = 1;
/// The mode of every pending file.
pub const MODE: u32 = 0o600;
/// How often [`wait_recorded`] looks.
const POLL: Duration = Duration::from_millis(250);

/// One entry for fortd to record on the `system` stream.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PendingEntry {
    /// Chosen by the writer; a repeated append of the same id is skipped.
    pub id: Ulid,
    /// The time of the fact (milliseconds since the epoch), recorded as the entry's time.
    pub at_ms: i64,
    /// `upgraded`, `rolled_back` or `restored_from_backup` only.
    pub body: EntryBody,
}

/// `pending-system.json` and every claimed file.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PendingFile {
    format: u32,
    entries: Vec<PendingEntry>,
}

/// Why a pending-file operation failed. No variant carries an entry's contents.
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum PendingError {
    /// A file operation failed.
    #[error("{}: {kind}", .path.display())]
    Io {
        /// The file.
        path: PathBuf,
        /// What failed.
        kind: ErrorKind,
    },
    /// Writing the file failed.
    #[error(transparent)]
    Write(#[from] OpsError),
    /// The lock could not be taken.
    #[error("{}: lock failed: {kind}", .path.display())]
    Lock {
        /// The lock file.
        path: PathBuf,
        /// Why.
        kind: ErrorKind,
    },
    /// A path that must be a regular file is something else.
    #[error("{}: not a regular file", .path.display())]
    NotRegular {
        /// The path.
        path: PathBuf,
    },
    /// The file is not valid pending JSON (category and position only, never the bytes).
    #[error("{}: unreadable ({why} at line {line}, column {column})", .path.display())]
    Parse {
        /// The file.
        path: PathBuf,
        /// The error's category.
        why: &'static str,
        /// Where.
        line: usize,
        /// Where.
        column: usize,
    },
    /// The file has another format than [`FORMAT`].
    #[error("{}: format {found} is not {FORMAT}", .path.display())]
    Format {
        /// The file.
        path: PathBuf,
        /// What it says.
        found: u32,
    },
    /// An entry of a kind the pending file does not carry.
    #[error("entry kind {kind} is not allowed in the pending file")]
    Kind {
        /// The kind.
        kind: EntryKind,
    },
    /// The file could not be encoded.
    #[error("the pending file could not be encoded")]
    Encode,
    /// The entry was still pending when the wait ended.
    #[error("system entry {id} was not recorded by fortd within {}s", .timeout.as_secs())]
    NotRecorded {
        /// The entry.
        id: Ulid,
        /// How long it waited.
        timeout: Duration,
    },
}

/// The pending directory of `layout` (`/var/lib/fort` under its root).
pub fn dir(layout: &Layout) -> PathBuf {
    layout.path(PENDING_DIR)
}

/// Adds `entry` to `pending-system.json` (owned by `owner`, 0600), unless its id is already
/// pending or claimed. Returns whether it was added.
pub fn append(dir: &Path, owner: Ids, entry: &PendingEntry) -> Result<bool, PendingError> {
    allowed(&entry.body)?;
    let _lock = lock(dir, owner)?;
    let path = dir.join(PENDING_FILE);
    let mut file = read(&path)?.unwrap_or_else(empty);
    if file.entries.iter().any(|e| e.id == entry.id) || in_claimed(dir, entry.id)? {
        return Ok(false);
    }
    file.entries.push(entry.clone());
    write(&path, &file, owner)?;
    Ok(true)
}

/// Removes `id` from `pending-system.json` and from every claimed file, each rewritten
/// atomically. Returns whether any file held it.
pub fn remove(dir: &Path, owner: Ids, id: Ulid) -> Result<bool, PendingError> {
    let _lock = lock(dir, owner)?;
    let mut removed = false;
    let mut paths = vec![dir.join(PENDING_FILE)];
    paths.extend(claimed(dir)?);
    for path in paths {
        let Some(mut file) = read(&path)? else {
            continue;
        };
        let before = file.entries.len();
        file.entries.retain(|e| e.id != id);
        if file.entries.len() != before {
            write(&path, &file, owner)?;
            removed = true;
        }
    }
    Ok(removed)
}

/// Whether `id` is in `pending-system.json` or any claimed file, so not yet recorded. The
/// pending file is read before the claimed ones, so an entry fortd claims meanwhile is still
/// seen; a claimed file deleted meanwhile was recorded.
pub fn present(dir: &Path, id: Ulid) -> Result<bool, PendingError> {
    if let Some(file) = read(&dir.join(PENDING_FILE))?
        && file.entries.iter().any(|e| e.id == id)
    {
        return Ok(true);
    }
    in_claimed(dir, id)
}

/// Whether nothing is pending or claimed (restore waits for this before it stops fortd, so no
/// entry meant for the current ledger lands in the restored one).
pub fn is_empty(dir: &Path) -> Result<bool, PendingError> {
    if read(&dir.join(PENDING_FILE))?.is_some_and(|f| !f.entries.is_empty()) {
        return Ok(false);
    }
    for path in claimed(dir)? {
        if read(&path)?.is_some_and(|f| !f.entries.is_empty()) {
            return Ok(false);
        }
    }
    Ok(true)
}

/// The pending file as restore's [`EntrySink`](super::backup::restore::EntrySink), owned by the
/// `fort` user, with the host clock for each entry's time.
pub struct PendingSink<'a> {
    /// `/var/lib/fort` under the layout.
    pub dir: PathBuf,
    /// The `fort` user and group.
    pub owner: Ids,
    /// The clock.
    pub sys: &'a dyn super::sys::Sys,
}

impl super::backup::restore::EntrySink for PendingSink<'_> {
    fn append(&self, entry_body: EntryBody, id: Ulid) -> Result<(), String> {
        let entry = PendingEntry {
            id,
            at_ms: self.sys.now().as_millis(),
            body: entry_body,
        };
        append(&self.dir, self.owner, &entry)
            .map(|_| ())
            .map_err(|e| e.to_string())
    }

    fn remove(&self, id: Ulid) -> Result<(), String> {
        remove(&self.dir, self.owner, id)
            .map(|_| ())
            .map_err(|e| e.to_string())
    }

    fn pending_empty(&self) -> Result<bool, String> {
        is_empty(&self.dir).map_err(|e| e.to_string())
    }
}

/// Waits until fortd has recorded `id` durably ([`present`] is false), polling every 250 ms.
pub fn wait_recorded(
    dir: &Path,
    id: Ulid,
    timeout: Duration,
    wait: &dyn Wait,
) -> Result<(), PendingError> {
    let start = wait.elapsed();
    loop {
        if !present(dir, id)? {
            return Ok(());
        }
        if wait.elapsed().saturating_sub(start) >= timeout {
            return Err(PendingError::NotRecorded { id, timeout });
        }
        wait.sleep(POLL);
    }
}

/// Only the three kinds the CLI writes.
fn allowed(body: &EntryBody) -> Result<(), PendingError> {
    match body {
        EntryBody::Upgraded(_) | EntryBody::RolledBack(_) | EntryBody::RestoredFromBackup(_) => {
            Ok(())
        }
        other => Err(PendingError::Kind { kind: other.kind() }),
    }
}

const fn empty() -> PendingFile {
    PendingFile {
        format: FORMAT,
        entries: Vec::new(),
    }
}

/// Takes the exclusive lock, creating the lock file (owner `owner`, 0600) without following a
/// symlink. Released on drop.
fn lock(dir: &Path, owner: Ids) -> Result<File, PendingError> {
    let path = dir.join(LOCK_FILE);
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(MODE)
        .custom_flags(super::oflag::O_NOFOLLOW)
        .open(&path)
        .map_err(io_err(&path))?;
    if !file.metadata().map_err(io_err(&path))?.is_file() {
        return Err(PendingError::NotRegular { path });
    }
    std::os::unix::fs::fchown(&file, Some(owner.uid), Some(owner.gid)).map_err(io_err(&path))?;
    file.lock().map_err(|e| PendingError::Lock {
        path,
        kind: e.kind(),
    })?;
    Ok(file)
}

/// The claimed files in `dir`, oldest name first.
fn claimed(dir: &Path) -> Result<Vec<PathBuf>, PendingError> {
    let mut out = Vec::new();
    for item in fs::read_dir(dir).map_err(io_err(dir))? {
        let item = item.map_err(io_err(dir))?;
        let name = item.file_name();
        let name = name.to_string_lossy();
        if name.starts_with(CLAIMED_PREFIX) && name.ends_with(CLAIMED_SUFFIX) {
            out.push(item.path());
        }
    }
    out.sort();
    Ok(out)
}

fn in_claimed(dir: &Path, id: Ulid) -> Result<bool, PendingError> {
    for path in claimed(dir)? {
        if let Some(file) = read(&path)?
            && file.entries.iter().any(|e| e.id == id)
        {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Reads and checks a pending file without following a symlink or blocking on a FIFO; `None` when absent (a claimed
/// file deleted after it was listed was recorded).
fn read(path: &Path) -> Result<Option<PendingFile>, PendingError> {
    let mut file = match OpenOptions::new()
        .read(true)
        .custom_flags(super::oflag::O_NOFOLLOW | super::oflag::O_NONBLOCK)
        .open(path)
    {
        Ok(f) => f,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(io_err(path)(e)),
    };
    if !file.metadata().map_err(io_err(path))?.is_file() {
        return Err(PendingError::NotRegular { path: path.into() });
    }
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes).map_err(io_err(path))?;
    parse(path, &bytes).map(Some)
}

fn parse(path: &Path, bytes: &[u8]) -> Result<PendingFile, PendingError> {
    let file: PendingFile = serde_json::from_slice(bytes).map_err(|e| PendingError::Parse {
        path: path.into(),
        why: category(&e),
        line: e.line(),
        column: e.column(),
    })?;
    if file.format != FORMAT {
        return Err(PendingError::Format {
            path: path.into(),
            found: file.format,
        });
    }
    for entry in &file.entries {
        allowed(&entry.body)?;
    }
    Ok(file)
}

fn category(e: &serde_json::Error) -> &'static str {
    match e.classify() {
        serde_json::error::Category::Io => "read error",
        serde_json::error::Category::Syntax => "syntax error",
        serde_json::error::Category::Data => "unexpected content",
        serde_json::error::Category::Eof => "truncated",
    }
}

/// Writes atomically: a temp file beside it (owner, 0600, `fsync`), `rename`, `fsync` of the
/// directory.
fn write(path: &Path, file: &PendingFile, owner: Ids) -> Result<(), PendingError> {
    let bytes = serde_json::to_vec(file).map_err(|_| PendingError::Encode)?;
    rename_into(path, &bytes, owner, MODE)?;
    Ok(())
}

fn io_err(path: &Path) -> impl FnOnce(std::io::Error) -> PendingError + '_ {
    move |e| PendingError::Io {
        path: path.into(),
        kind: e.kind(),
    }
}

#[cfg(test)]
#[path = "pending_tests.rs"]
mod tests;
