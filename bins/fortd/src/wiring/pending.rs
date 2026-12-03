//! The fortd half of the pending system-entries file (M15e D1, design/11 §3.13, §3.15).
//!
//! The CLI (`fort-cli`'s `ops::pending`, the same `format: 1`) leaves `upgraded`, `rolled_back`
//! and `restored_from_backup` in `<dir>/pending-system.json`. fortd records crash-left
//! `pending-claimed-<ulid>.json` files first, oldest first, then claims `pending-system.json`
//! by renaming it under the CLI writers' `flock`, so a later append starts a fresh file. After
//! each durable record the entry's id goes to an `fsync`ed `<claimed>.done`; the files go only
//! when every entry is durable. A crash can repeat an entry, never lose one. A file fortd cannot
//! trust (not regular, not its own, group or other access) or parse is an error (fail closed).

use std::collections::HashSet;
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{ErrorKind, Read as _, Write as _};
use std::os::unix::fs::{MetadataExt as _, OpenOptionsExt as _};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use fort_core::ledger::{Actor, DurableSink, LedgerError, LedgerRecord, StreamRef};
use fort_core::ledger_payload::{EntryBody, EntryKind};
use fort_core::time::TimestampMs;
use serde::Deserialize;
use tokio::time::MissedTickBehavior;
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;
use ulid::Ulid;

// The files (the same names as the CLI's): `<claimed>` is `pending-claimed-<ulid>.json`, and
// its `.done` holds one recorded id per line.
const PENDING_FILE: &str = "pending-system.json";
const LOCK_FILE: &str = "pending-system.lock";
const CLAIMED_PREFIX: &str = "pending-claimed-";
const CLAIMED_SUFFIX: &str = ".json";
const DONE_SUFFIX: &str = ".done";

// The `open(2)` flags and errno this needs, from `libc`: `O_NOFOLLOW` differs by architecture
// (aarch64 Linux swaps the generic values), so none is written out by hand.
const O_NOFOLLOW: i32 = libc::O_NOFOLLOW;
const O_NONBLOCK: i32 = libc::O_NONBLOCK;
const ELOOP: i32 = libc::ELOOP;

/// The only format v0 reads.
const FORMAT: u32 = 1;
/// The mode of the lock and `.done` files fortd creates.
const MODE: u32 = 0o600;
/// How often [`spawn`]'s task looks.
const PERIOD: Duration = Duration::from_secs(2);

/// `pending-system.json` and every claimed file (the CLI defines the same structure).
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct PendingFile {
    format: u32,
    entries: Vec<PendingEntry>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct PendingEntry {
    id: Ulid,
    at_ms: i64,
    body: EntryBody,
}

/// Why the entries were not recorded: start-up fails (exit 78); the periodic task logs
/// [`PendingError::kind`] and retries. No variant carries an entry's contents.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum PendingError {
    /// A file operation failed.
    Io { path: PathBuf, kind: ErrorKind },
    /// The lock could not be taken.
    Lock { path: PathBuf, kind: ErrorKind },
    /// Not a regular file owned by fortd with no group or other access (`why` says which).
    Untrusted { path: PathBuf, why: &'static str },
    /// Not a valid pending or `.done` file: the line only, never the bytes.
    Parse { path: PathBuf, line: usize },
    /// Another format than [`FORMAT`].
    Format { path: PathBuf, found: u32 },
    /// An entry of a kind the pending file does not carry.
    Kind { kind: EntryKind },
    /// The record was refused or not durable in time.
    Record(LedgerError),
}

impl PendingError {
    /// The error's kind, the only part the periodic task logs.
    pub(crate) const fn kind(&self) -> &'static str {
        match self {
            Self::Io { .. } => "io",
            Self::Lock { .. } => "lock",
            Self::Untrusted { .. } => "untrusted",
            Self::Parse { .. } => "parse",
            Self::Format { .. } => "format",
            Self::Kind { .. } => "kind",
            Self::Record(_) => "record",
        }
    }
}

impl fmt::Display for PendingError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io { path, kind } => write!(f, "{}: {kind}", path.display()),
            Self::Lock { path, kind } => write!(f, "{}: lock failed: {kind}", path.display()),
            Self::Untrusted { path, why } => write!(f, "{}: refused: {why}", path.display()),
            Self::Parse { path, line } => write!(f, "{}: invalid at line {line}", path.display()),
            Self::Format { path, found } => {
                write!(f, "{}: format {found} is not 1", path.display())
            }
            Self::Kind { kind } => write!(f, "entry kind {kind} is not allowed here"),
            Self::Record(e) => write!(f, "recording a pending system entry failed: {e}"),
        }
    }
}

impl std::error::Error for PendingError {}

/// Records every pending entry in `dir` (`/var/lib/fort`) durably on `system`; returns how many
/// (0 when none). `my_uid` is fortd's user, which must own every file read.
#[allow(dead_code, reason = "called by startup.rs, M08i (D1)")]
pub(crate) async fn record_pending(
    dir: &Path,
    sink: &dyn DurableSink,
    timeout: Duration,
    my_uid: u32,
) -> Result<usize, PendingError> {
    let mut recorded = 0;
    for path in claimed(dir)? {
        recorded += process(dir, &path, sink, timeout, my_uid).await?;
    }
    if let Some(path) = claim(dir)? {
        recorded += process(dir, &path, sink, timeout, my_uid).await?;
    }
    Ok(recorded)
}

/// Runs [`record_pending`] every 2 s until `shutdown`, for the `upgraded` entry the CLI writes
/// while fortd runs. A failure is logged by its kind only and retried on the next pass.
#[allow(dead_code, reason = "called by startup.rs, M08i (D1)")]
pub(crate) fn spawn(
    tasks: &TaskTracker,
    dir: PathBuf,
    sink: Arc<dyn DurableSink>,
    timeout: Duration,
    my_uid: u32,
    shutdown: CancellationToken,
) {
    tasks.spawn(async move {
        let mut tick = tokio::time::interval(PERIOD);
        tick.set_missed_tick_behavior(MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                () = shutdown.cancelled() => return,
                _ = tick.tick() => {}
            }
            if let Err(e) = record_pending(&dir, sink.as_ref(), timeout, my_uid).await {
                tracing::warn!(reason = e.kind(), "pending system entries not recorded");
            }
        }
    });
}

/// The claimed files, oldest (smallest ULID) first; removes a `.done` left without its file.
fn claimed(dir: &Path) -> Result<Vec<PathBuf>, PendingError> {
    let mut out = Vec::new();
    for item in fs::read_dir(dir).map_err(io_err(dir))? {
        let item = item.map_err(io_err(dir))?;
        let name = item.file_name();
        let name = name.to_string_lossy();
        if !name.starts_with(CLAIMED_PREFIX) {
            continue;
        }
        let path = item.path();
        if name.ends_with(CLAIMED_SUFFIX) {
            out.push(path);
        } else if let Some(stem) = name.strip_suffix(DONE_SUFFIX)
            && stem.ends_with(CLAIMED_SUFFIX)
            && !dir.join(stem).exists()
        {
            // Left by a crash after its claimed file (recorded) was deleted.
            fs::remove_file(&path).map_err(io_err(&path))?;
        }
    }
    out.sort();
    Ok(out)
}

/// Under the lock, renames `pending-system.json` to a new claimed file; `None` when absent.
fn claim(dir: &Path) -> Result<Option<PathBuf>, PendingError> {
    let from = dir.join(PENDING_FILE);
    let _lock = lock(dir)?;
    if absent(fs::symlink_metadata(&from), &from)?.is_none() {
        return Ok(None);
    }
    let to = dir.join(format!(
        "{CLAIMED_PREFIX}{}{CLAIMED_SUFFIX}",
        Ulid::generate()
    ));
    fs::rename(&from, &to).map_err(io_err(&from))?;
    sync_dir(dir)?;
    Ok(Some(to))
}

/// The exclusive lock (released on drop); the lock file is made 0600, never through a symlink.
fn lock(dir: &Path) -> Result<File, PendingError> {
    let path = dir.join(LOCK_FILE);
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(MODE)
        .custom_flags(O_NOFOLLOW)
        .open(&path)
        .map_err(io_err(&path))?;
    if !file.metadata().map_err(io_err(&path))?.is_file() {
        return Err(untrusted(&path, "not a regular file"));
    }
    file.lock().map_err(|e| PendingError::Lock {
        path,
        kind: e.kind(),
    })?;
    Ok(file)
}

/// Records one claimed file's entries not yet in its `.done`, then deletes both.
async fn process(
    dir: &Path,
    path: &Path,
    sink: &dyn DurableSink,
    timeout: Duration,
    my_uid: u32,
) -> Result<usize, PendingError> {
    let file = parse(path, &read_private(path, my_uid)?.unwrap_or_default())?;
    let done_path = done_path(path);
    let mut done = Done::read(&done_path, my_uid)?;
    let mut recorded = 0;
    for entry in file.entries {
        if done.ids.contains(&entry.id) {
            continue;
        }
        let rec = LedgerRecord::new(
            StreamRef::System,
            TimestampMs::from_millis(entry.at_ms),
            Actor::System {},
            None,
            entry.body,
            None,
        )
        .map_err(PendingError::Record)?;
        sink.record_durable(rec, timeout)
            .await
            .map_err(PendingError::Record)?;
        done.append(&done_path, entry.id)?;
        recorded += 1;
    }
    fs::remove_file(path).map_err(io_err(path))?;
    absent(fs::remove_file(&done_path), &done_path)?;
    sync_dir(dir)?;
    Ok(recorded)
}

fn done_path(claimed: &Path) -> PathBuf {
    let mut name = claimed.as_os_str().to_owned();
    name.push(DONE_SUFFIX);
    PathBuf::from(name)
}

/// The ids already recorded from one claimed file.
struct Done {
    ids: HashSet<Ulid>,
    /// The length up to the last newline, when a partial line (a crash mid-append) follows it:
    /// the next append cuts that tail off first.
    cut: Option<u64>,
}

impl Done {
    /// Every complete line must be an id; a partial last line was never acknowledged, so its
    /// entry is recorded again (a repeat, never a loss).
    fn read(path: &Path, my_uid: u32) -> Result<Self, PendingError> {
        let bytes = read_private(path, my_uid)?.unwrap_or_default();
        let bad = |line| PendingError::Parse {
            path: path.into(),
            line,
        };
        let text = std::str::from_utf8(&bytes).map_err(|_| bad(0))?;
        let (complete, tail) = text
            .rsplit_once('\n')
            .map_or((None, text), |(c, t)| (Some(c), t));
        let mut ids = HashSet::new();
        for (n, line) in complete.into_iter().flat_map(|c| c.split('\n')).enumerate() {
            ids.insert(line.parse::<Ulid>().map_err(|_| bad(n + 1))?);
        }
        let kept = complete.map_or(0, |c| c.len() + 1);
        Ok(Self {
            ids,
            cut: (!tail.is_empty()).then(|| u64::try_from(kept).unwrap_or(0)),
        })
    }

    /// Appends `id` (after cutting off any partial tail) and `fsync`s, so it is skipped after a
    /// crash.
    fn append(&mut self, path: &Path, id: Ulid) -> Result<(), PendingError> {
        let mut file = OpenOptions::new()
            .append(true)
            .create(true)
            .mode(MODE)
            .custom_flags(O_NOFOLLOW)
            .open(path)
            .map_err(io_err(path))?;
        if let Some(len) = self.cut {
            file.set_len(len).map_err(io_err(path))?;
        }
        file.write_all(format!("{id}\n").as_bytes())
            .and_then(|()| file.sync_all())
            .map_err(io_err(path))?;
        self.cut = None;
        self.ids.insert(id);
        Ok(())
    }
}

/// Reads a regular file owned by `my_uid` with no group or other access, checked on the open
/// descriptor (never through a symlink or blocking on a FIFO); `None` when absent.
fn read_private(path: &Path, my_uid: u32) -> Result<Option<Vec<u8>>, PendingError> {
    let opened = OpenOptions::new()
        .read(true)
        .custom_flags(O_NOFOLLOW | O_NONBLOCK)
        .open(path);
    if let Err(e) = &opened
        && e.raw_os_error() == Some(ELOOP)
    {
        return Err(untrusted(path, "not a regular file"));
    }
    let Some(mut file) = absent(opened, path)? else {
        return Ok(None);
    };
    let meta = file.metadata().map_err(io_err(path))?;
    if !meta.file_type().is_file() {
        return Err(untrusted(path, "not a regular file"));
    }
    if meta.uid() != my_uid {
        return Err(untrusted(path, "not owned by fortd's user"));
    }
    if meta.mode() & 0o077 != 0 {
        return Err(untrusted(path, "group or other access"));
    }
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes).map_err(io_err(path))?;
    Ok(Some(bytes))
}

fn parse(path: &Path, bytes: &[u8]) -> Result<PendingFile, PendingError> {
    let file: PendingFile = serde_json::from_slice(bytes).map_err(|e| PendingError::Parse {
        path: path.into(),
        line: e.line(),
    })?;
    if file.format != FORMAT {
        return Err(PendingError::Format {
            path: path.into(),
            found: file.format,
        });
    }
    for entry in &file.entries {
        match entry.body {
            EntryBody::Upgraded(_)
            | EntryBody::RolledBack(_)
            | EntryBody::RestoredFromBackup(_) => {}
            ref other => return Err(PendingError::Kind { kind: other.kind() }),
        }
    }
    Ok(file)
}

fn sync_dir(dir: &Path) -> Result<(), PendingError> {
    File::open(dir)
        .and_then(|d| d.sync_all())
        .map_err(io_err(dir))
}

/// `None` for `NotFound`.
fn absent<T>(r: std::io::Result<T>, path: &Path) -> Result<Option<T>, PendingError> {
    match r {
        Ok(v) => Ok(Some(v)),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
        Err(e) => Err(io_err(path)(e)),
    }
}

fn untrusted(path: &Path, why: &'static str) -> PendingError {
    PendingError::Untrusted {
        path: path.into(),
        why,
    }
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
