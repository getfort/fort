//! The free-disk gauge (design/11 D14, OPS-017's metric half): fortd polls the free bytes of
//! the state volume and the ledger volume and renders one `fort_disk_free_bytes` series for
//! each, labelled by `volume` and `path`. A failed read keeps that series' last good value
//! (never 0, which would look like a full disk); before its first good read it prints nothing.

use std::ffi::CString;
use std::os::unix::ffi::OsStrExt as _;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use fort_api::MetricsSource;
use tokio::time::MissedTickBehavior;
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;

/// The poll period: the ledger writer's own measurement cadence.
pub(crate) const DISK_EVERY: Duration = Duration::from_secs(5);

/// Why a read failed: a kind and the errno, never the path or a byte count (SEC-002).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ReadError {
    pub(crate) kind: &'static str,
    pub(crate) errno: Option<i32>,
}

/// Reads the free bytes of the volume holding a directory.
pub(crate) type Reader = Arc<dyn Fn(&Path) -> Result<u64, ReadError> + Send + Sync>;

/// The real reader: `f_bavail × f_frsize` from `statvfs`, the bytes an unprivileged writer may
/// still use, so root's reserve is never counted (as `fort-store` reads its backup volume).
pub(crate) fn statvfs_reader() -> Reader {
    Arc::new(|dir: &Path| {
        // A C string: `rustix`'s `Path` conversion needs its `std` feature, which is off.
        let path = CString::new(dir.as_os_str().as_bytes()).map_err(|_| ReadError {
            kind: "path",
            errno: None,
        })?;
        let s = rustix::fs::statvfs(path.as_c_str()).map_err(|e| ReadError {
            kind: "statvfs",
            errno: Some(e.raw_os_error()),
        })?;
        Ok(s.f_bavail.saturating_mul(s.f_frsize))
    })
}

/// What the last reads of one volume found.
#[derive(Default)]
struct Reading {
    last: Option<u64>,
    failing: bool,
}

struct Volume {
    name: &'static str,
    dir: PathBuf,
    label: String,
    state: Mutex<Reading>,
}

impl Volume {
    fn new(name: &'static str, dir: &Path) -> Self {
        Self {
            name,
            dir: dir.to_owned(),
            label: escape(&dir.to_string_lossy()),
            state: Mutex::new(Reading::default()),
        }
    }

    fn reading(&self) -> MutexGuard<'_, Reading> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// The gauge: the state volume and the ledger volume, each with its last good byte count.
pub(crate) struct DiskMetric {
    volumes: [Volume; 2],
    read: Reader,
}

impl DiskMetric {
    /// The gauge for the directories of `store.state_db` and `store.ledger_db`.
    pub(crate) fn new(state_dir: &Path, ledger_dir: &Path, read: Reader) -> Arc<Self> {
        Arc::new(Self {
            volumes: [
                Volume::new("state", state_dir),
                Volume::new("ledger", ledger_dir),
            ],
            read,
        })
    }

    /// One reading of each volume. A good one replaces the value and ends a failure episode; a
    /// failed one keeps the last value and warns once per episode, with the volume and the
    /// error's kind only.
    pub(crate) fn poll(&self) {
        for v in &self.volumes {
            let read = (self.read)(&v.dir);
            let mut s = v.reading();
            match read {
                Ok(n) => {
                    s.last = Some(n);
                    s.failing = false;
                }
                Err(e) => {
                    if !s.failing {
                        tracing::warn!(
                            volume = v.name,
                            kind = e.kind,
                            errno = ?e.errno,
                            "free-disk reading failed; the last value stays"
                        );
                    }
                    s.failing = true;
                }
            }
        }
    }

    /// Polls at once, then every `every`, until `cancel`; none starts after shutdown. A read
    /// is one quick `statvfs` call.
    pub(crate) fn spawn(
        self: &Arc<Self>,
        every: Duration,
        tasks: &TaskTracker,
        cancel: CancellationToken,
    ) {
        let me = Arc::clone(self);
        tasks.spawn(async move {
            let mut tick = tokio::time::interval(every);
            tick.set_missed_tick_behavior(MissedTickBehavior::Delay);
            while cancel.run_until_cancelled(tick.tick()).await.is_some() {
                me.poll();
            }
        });
    }
}

/// A Prometheus label value: backslash, quote and newline escaped.
fn escape(v: &str) -> String {
    let mut out = String::with_capacity(v.len());
    for c in v.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            c => out.push(c),
        }
    }
    out
}

impl MetricsSource for DiskMetric {
    fn render(&self) -> String {
        let lines: String = self
            .volumes
            .iter()
            .filter_map(|v| {
                let n = v.reading().last?;
                Some(format!(
                    "fort_disk_free_bytes{{volume=\"{}\",path=\"{}\"}} {n}\n",
                    v.name, v.label
                ))
            })
            .collect();
        if lines.is_empty() {
            return lines;
        }
        format!("# TYPE fort_disk_free_bytes gauge\n{lines}")
    }
}

#[cfg(test)]
#[path = "disk_tests.rs"]
mod tests;
