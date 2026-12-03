//! The relay's clock marks, kept across restarts (design/10 §3.7, TLH-006).
//!
//! One small file holds two numbers: `wall_ms`, the highest wall time the relay has read, and
//! `horizon`, a whole-second upper bound of every attestation `ts` it has accepted. A restarted
//! relay refuses anything not past them, so a used decision id is never accepted twice. The
//! file is `v1 <wall_ms> <horizon>\n`, written to `<file>.tmp` with mode 0600, `fsync`ed,
//! renamed over the file, and the directory `fsync`ed. A write only ever raises each number: the
//! writer holds its own mutex for read, compare, write and `fsync`, so a late or cancelled writer
//! cannot lower what a newer one wrote.

use std::fs::{self, File, OpenOptions};
use std::io::{ErrorKind, Read, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};

/// The largest valid file; anything bigger is corrupt.
const MAX_BYTES: u64 = 64;

/// The two marks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Marks {
    /// The highest wall time read, ms.
    pub wall_ms: i64,
    /// An upper bound, in seconds, of every `ts` accepted.
    pub horizon: i64,
}

impl Marks {
    /// A first start: no file.
    pub const EMPTY: Self = Self {
        wall_ms: 0,
        horizon: 0,
    };

    /// Each field the larger of the two.
    pub fn max(self, o: Self) -> Self {
        Self {
            wall_ms: self.wall_ms.max(o.wall_ms),
            horizon: self.horizon.max(o.horizon),
        }
    }

    fn render(self) -> String {
        format!("v1 {} {}\n", self.wall_ms, self.horizon)
    }

    /// Exactly `v1 <i64> <i64>\n`, each number in its canonical form.
    fn parse(bytes: &[u8]) -> Option<Self> {
        let text = std::str::from_utf8(bytes).ok()?.strip_suffix('\n')?;
        let mut parts = text.split(' ');
        let (version, wall, horizon) = (parts.next()?, parts.next()?, parts.next()?);
        let canonical = |s: &str| s.parse::<i64>().ok().filter(|n| n.to_string() == s);
        if version != "v1" || parts.next().is_some() {
            return None;
        }
        Some(Self {
            wall_ms: canonical(wall)?,
            horizon: canonical(horizon)?,
        })
    }
}

/// Why the marks could not be read or written. Carries no file contents (ENF-013).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Fault {
    /// The file exists and cannot be read.
    Unreadable,
    /// The file is not a regular file, is too long, or does not parse.
    Corrupt,
    /// A write did not reach the disk.
    Write,
}

impl Fault {
    /// The cause, for the log and the `relay_unavailable` record.
    pub fn cause(self) -> &'static str {
        match self {
            Self::Unreadable => "relay clock marks unreadable",
            Self::Corrupt => "relay clock marks corrupt",
            Self::Write => "relay clock marks not writable",
        }
    }
}

/// Logs a start fault once, naming the file and the fix (no contents).
pub(crate) fn log_start_fault(f: Fault, path: &Path) {
    tracing::error!(
        file = %path.display(),
        "{}: the relay will not serve; make the directory writable, or delete the file only if \
         no other fortd is running, then restart",
        f.cause()
    );
}

/// The file and its writer.
pub(crate) struct MarkStore {
    path: PathBuf,
    /// Held for the whole of read, compare, write, `fsync` and rename.
    io: Mutex<()>,
    /// Test only: the next write stops here before it takes `io`.
    #[cfg(test)]
    pause: Mutex<Option<Hook>>,
}

/// The writer's side of a test pause: it says when it has stopped, waits to be released and
/// says when it has finished.
#[cfg(test)]
struct Hook {
    reached: tokio::sync::oneshot::Sender<()>,
    go: tokio::sync::oneshot::Receiver<()>,
    done: tokio::sync::oneshot::Sender<()>,
}

#[cfg(test)]
struct HookDone {
    done: tokio::sync::oneshot::Sender<()>,
}

/// The test's side: await `reached`, send `go`, await `done`.
#[cfg(test)]
pub(crate) struct Pause {
    pub reached: tokio::sync::oneshot::Receiver<()>,
    pub go: tokio::sync::oneshot::Sender<()>,
    pub done: tokio::sync::oneshot::Receiver<()>,
}

impl MarkStore {
    pub fn new(path: PathBuf) -> Self {
        Self {
            path,
            io: Mutex::new(()),
            #[cfg(test)]
            pause: Mutex::new(None),
        }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// The marks on disk: `None` for a missing file (a first start).
    pub fn load(&self) -> Result<Option<Marks>, Fault> {
        read_marks(&self.path)
    }

    /// Raises the file to `max(on_disk, new)` and returns what is durable. Blocking.
    pub fn write_blocking(&self, new: Marks) -> Result<Marks, Fault> {
        #[cfg(test)]
        let hook = self.stop_if_paused();
        let written = self.write_locked(new);
        #[cfg(test)]
        if let Some(hook) = hook {
            let _ = hook.done.send(());
        }
        written
    }

    fn write_locked(&self, new: Marks) -> Result<Marks, Fault> {
        let _io = self.io.lock().unwrap_or_else(PoisonError::into_inner);
        let merged = new.max(read_marks(&self.path)?.unwrap_or(Marks::EMPTY));
        let mut tmp = self.path.as_os_str().to_owned();
        tmp.push(".tmp");
        let tmp = PathBuf::from(tmp);
        let written = put(&tmp, &self.path, merged);
        if written.is_err() {
            let _ = fs::remove_file(&tmp);
        }
        written.map(|()| merged).map_err(|_| Fault::Write)
    }

    /// [`write_blocking`](Self::write_blocking) on the blocking pool. The task runs to its end
    /// even if the awaiting future is dropped.
    pub async fn write(self: &Arc<Self>, new: Marks) -> Result<Marks, Fault> {
        let store = Arc::clone(self);
        tokio::task::spawn_blocking(move || store.write_blocking(new))
            .await
            .unwrap_or(Err(Fault::Write))
    }

    /// The next write stops before it takes the writer's mutex, until released.
    #[cfg(test)]
    pub fn pause_next_write(&self) -> Pause {
        let (reached_tx, reached) = tokio::sync::oneshot::channel();
        let (go, go_rx) = tokio::sync::oneshot::channel();
        let (done_tx, done) = tokio::sync::oneshot::channel();
        let hook = Hook {
            reached: reached_tx,
            go: go_rx,
            done: done_tx,
        };
        *self.pause.lock().unwrap_or_else(PoisonError::into_inner) = Some(hook);
        Pause { reached, go, done }
    }

    /// If a pause is armed, takes it, says it has stopped, and waits for `go`.
    #[cfg(test)]
    fn stop_if_paused(&self) -> Option<HookDone> {
        let hook = self
            .pause
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take()?;
        let _ = hook.reached.send(());
        let _ = hook.go.blocking_recv();
        Some(HookDone { done: hook.done })
    }
}

fn read_marks(path: &Path) -> Result<Option<Marks>, Fault> {
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err(Fault::Unreadable),
    };
    if !meta.is_file() || meta.len() > MAX_BYTES {
        return Err(Fault::Corrupt);
    }
    let mut bytes = Vec::new();
    File::open(path)
        .and_then(|f| f.take(MAX_BYTES + 1).read_to_end(&mut bytes))
        .map_err(|_| Fault::Unreadable)?;
    Marks::parse(&bytes).map(Some).ok_or(Fault::Corrupt)
}

/// Writes `m` to `tmp` (0600), `fsync`s it, renames it over `path`, `fsync`s the directory.
fn put(tmp: &Path, path: &Path, m: Marks) -> std::io::Result<()> {
    let _ = fs::remove_file(tmp);
    let mut f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(tmp)?;
    f.write_all(m.render().as_bytes())?;
    f.sync_all()?;
    drop(f);
    fs::rename(tmp, path)?;
    match path.parent() {
        Some(dir) => File::open(dir)?.sync_all(),
        None => Ok(()),
    }
}

/// A unique directory under the system temp dir, removed on drop (no extra dependency).
#[cfg(test)]
pub(crate) struct TempDir(pub PathBuf);

#[cfg(test)]
impl TempDir {
    #[allow(clippy::unwrap_used, reason = "test helper")]
    pub fn new() -> Self {
        static N: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
        let n = N.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let dir = std::env::temp_dir().join(format!("fort-marks-{}-{n}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }

    pub fn file(&self) -> PathBuf {
        self.0.join("relay-high-water")
    }
}

#[cfg(test)]
impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[cfg(test)]
#[path = "marks_tests.rs"]
mod tests;
