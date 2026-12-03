//! The rendered-config drift watcher (OPS-007, design/11 §4): hashes the files `fort up`
//! renders against the install record at start and every 60 s, appends `system`
//! `config_drift` once per change and reports degraded health. Interface frozen here (M01l);
//! body M15d, spawned by fortd's `wiring::reconciler` (M08i).

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use fort_config::install_record::InstallRecord;
use fort_core::Clock;
use fort_core::ledger::payload::{ConfigDrift, EntryBody};
use fort_core::ledger::{Actor, DurableSink, Hash32, LedgerRecord, StreamRef};
use sha2::{Digest, Sha256};
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;

use crate::error::ReconcileError;

/// Rendered files user `fort` cannot read (design/11 §3.3: root:openshell 0640 and root:root
/// 0600). fortd never reads them; `fort doctor` D07 and `fort up` check them as root (OPS-007).
pub(crate) const ROOT_ONLY: &[&str] = &[
    "/etc/openshell/gateway.toml",
    "/etc/fort/openshell-gateway.env",
];

/// How long one `config_drift` append may wait for its commit.
const LEDGER_TIMEOUT: Duration = Duration::from_secs(5);

/// What the watcher reads and writes.
#[derive(Clone)]
pub struct ConfigDriftDeps {
    /// `install.json`, which records each rendered file's expected hash.
    pub install_record: PathBuf,
    /// Where `config_drift` entries go.
    pub ledger: Arc<dyn DurableSink>,
    /// Time.
    pub clock: Arc<dyn Clock>,
    /// Check cadence (60 s).
    pub interval: Duration,
}

/// The running watcher; health reads [`ConfigDriftWatcher::drifted`].
#[derive(Clone, Debug)]
pub struct ConfigDriftWatcher {
    drifted: Arc<AtomicBool>,
}

impl ConfigDriftWatcher {
    /// Checks once, then spawns the periodic check on `tasks` until `cancel`. Called inside
    /// fortd's Tokio runtime, like every other `spawn` here.
    ///
    /// The first check's hashes are taken on the caller's thread before this returns (once,
    /// at start), so `drifted` is right at once; the spawned task appends their entries. It does not fail today; the `Result`
    /// is the frozen interface's.
    pub fn spawn(
        deps: ConfigDriftDeps,
        tasks: &TaskTracker,
        cancel: CancellationToken,
    ) -> Result<Self, ReconcileError> {
        let first = observe(&deps.install_record);
        let drifted = Arc::new(AtomicBool::new(!first.is_empty()));
        let mut watch = Watch {
            deps,
            drifted: Arc::clone(&drifted),
            seen: BTreeMap::new(),
        };
        tasks.spawn(async move {
            watch.settle(first).await;
            loop {
                tokio::select! {
                    () = cancel.cancelled() => break,
                    () = tokio::time::sleep(watch.deps.interval) => {}
                }
                watch.check().await;
            }
        });
        Ok(Self { drifted })
    }

    /// Whether any rendered file differs from the install record (health `degraded`).
    pub fn drifted(&self) -> bool {
        self.drifted.load(Ordering::Acquire)
    }
}

/// One file that differs from the record: its path, the recorded hash and the hash of what
/// is there now ([`Hash32::ZERO`] when the file is missing or unreadable).
#[derive(Clone, Debug, PartialEq, Eq)]
struct Drift {
    path: String,
    expected: Hash32,
    actual: Hash32,
}

struct Watch {
    deps: ConfigDriftDeps,
    drifted: Arc<AtomicBool>,
    /// The last differing hash recorded for each drifted path. An unchanged drift is not
    /// recorded again; a match removes the path, so the next change is recorded.
    seen: BTreeMap<String, Hash32>,
}

impl Watch {
    /// One periodic check: hashes off the runtime, then settles.
    async fn check(&mut self) {
        let path = self.deps.install_record.clone();
        // A failed hashing task is drift on the record itself (fail closed).
        let found = tokio::task::spawn_blocking(move || observe(&path))
            .await
            .unwrap_or_else(|_| vec![record_drift(&self.deps.install_record, None)]);
        self.settle(found).await;
    }

    /// Publishes `found` as the current drift and appends an entry for each new hash.
    async fn settle(&mut self, found: Vec<Drift>) {
        self.drifted.store(!found.is_empty(), Ordering::Release);
        self.seen
            .retain(|path, _| found.iter().any(|d| &d.path == path));
        for d in found {
            if self.seen.get(&d.path) == Some(&d.actual) {
                continue;
            }
            tracing::warn!(path = %d.path, expected = %d.expected, actual = %d.actual, "rendered config drifted");
            if self.append(&d).await {
                self.seen.insert(d.path, d.actual);
            }
        }
    }

    /// Appends `config_drift`; false when the ledger refused, so the next tick retries.
    async fn append(&self, d: &Drift) -> bool {
        let body = EntryBody::ConfigDrift(ConfigDrift {
            path: d.path.clone(),
            expected: d.expected,
            actual: d.actual,
        });
        let now = self.deps.clock.now();
        let rec = LedgerRecord::new(StreamRef::System, now, Actor::System {}, None, body, None);
        let ok = match rec {
            Ok(rec) => self
                .deps
                .ledger
                .record_durable(rec, LEDGER_TIMEOUT)
                .await
                .is_ok(),
            Err(_) => false,
        };
        if !ok {
            tracing::warn!(path = %d.path, "config_drift not recorded; retrying next check");
        }
        ok
    }
}

/// Every watched file that differs from the record. An unreadable or invalid record, or one
/// listing no rendered file, is itself drift (fail closed).
fn observe(record_path: &Path) -> Vec<Drift> {
    let Ok(bytes) = std::fs::read(record_path) else {
        return vec![record_drift(record_path, None)];
    };
    let Some(record) = std::str::from_utf8(&bytes)
        .ok()
        .and_then(|s| InstallRecord::parse(s).ok())
        // A record with nothing to compare is no baseline (`fort up` always records some).
        .filter(|r| !r.rendered.is_empty())
    else {
        return vec![record_drift(record_path, Some(&bytes))];
    };
    record
        .rendered
        .iter()
        .filter(|(path, _)| !ROOT_ONLY.contains(&path.as_str()))
        .filter_map(|(path, want)| {
            let expected = want
                .strip_prefix("sha256:")
                .and_then(|hex| hex.parse::<Hash32>().ok());
            let actual = hash_file(Path::new(path)).unwrap_or(Hash32::ZERO);
            match expected {
                Some(expected) if expected == actual => None,
                expected => Some(Drift {
                    path: path.clone(),
                    expected: expected.unwrap_or(Hash32::ZERO),
                    actual,
                }),
            }
        })
        .collect()
}

/// The record itself could not be read or parsed: no expected hash is known.
fn record_drift(record_path: &Path, bytes: Option<&[u8]>) -> Drift {
    Drift {
        path: record_path.display().to_string(),
        expected: Hash32::ZERO,
        actual: bytes.map_or(Hash32::ZERO, sha256),
    }
}

/// SHA-256 of the file at `path`, read through a 64 KiB buffer: `rendered` also lists the
/// installed binaries, which are tens of MB.
fn hash_file(path: &Path) -> std::io::Result<Hash32> {
    use std::io::Read as _;
    let mut file = std::fs::File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0_u8; 64 * 1024];
    loop {
        match file.read(&mut buf)? {
            0 => break,
            n => hasher.update(buf.get(..n).unwrap_or_default()),
        }
    }
    Ok(Hash32::from_bytes(hasher.finalize().into()))
}

fn sha256(bytes: &[u8]) -> Hash32 {
    Hash32::from_bytes(Sha256::digest(bytes).into())
}

#[cfg(test)]
#[path = "config_drift_tests.rs"]
mod tests;
