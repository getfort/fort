//! Process-local startup evidence; no persisted reason or raw-output storage.
use crate::container::LogLine;
use fort_core::{
    TimestampMs,
    toolhost::{SpecHash, ToolServerStatus},
};
use std::{fmt, sync::Arc};
use tokio::sync::OwnedSemaphorePermit;
pub(crate) mod cache;
pub(crate) mod capture;
pub(crate) mod render;

/// Safe metadata for one retained failed attempt.
#[derive(Clone, Debug)]
pub struct StartupMeta {
    /// Container revision.
    pub revision: u32,
    /// Spec which failed.
    pub spec_hash: SpecHash,
    /// Descriptive wall time, never used to implement a since query.
    pub captured_at: TimestampMs,
    /// Actual observed process exit code, if available.
    pub exit_code: Option<i64>,
    /// Retention or line limits dropped redacted text.
    pub truncated: bool,
    /// Retained records including the metadata header.
    pub record_count: u32,
    /// Retained rendered bytes including prefixes.
    pub byte_count: u32,
}
/// Fixed reasons a retained diagnostic cannot be read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StartupLogsRefusal {
    /// No complete verified diagnostic remains.
    Unavailable,
    /// Injected credential values changed.
    CredentialsChanged,
    /// Creation-time credential fingerprints are unknown.
    CredentialsUnknown,
    /// Cached records have no published record timestamps.
    SinceUnsupported,
    /// A finite diagnostic cannot follow a process.
    FollowUnsupported,
    /// All bounded reader slots are occupied.
    Busy,
}
/// Selected logs, with no unchecked way to construct a successful lease.
#[derive(Debug)]
pub enum FailedStartupLogs {
    /// Genuine verified, redacted cache lease.
    Snapshot(StartupSnapshot),
    /// Safe refusal, not fabricated empty output.
    Refused(StartupLogsRefusal),
}
/// Atomic live state with matching initial-exit evidence; never persisted.
#[derive(Debug)]
pub struct ToolView {
    /// Original authoritative status.
    pub status: ToolServerStatus,
    /// A matching retained initial failure has actual exit evidence.
    pub initial_startup_exit: bool,
}
/// Opaque retained-output lease. Only the host can obtain one from its cache.
pub struct StartupSnapshot {
    pub(crate) entry: Arc<cache::Entry>,
    pub(crate) next: usize,
    pub(crate) start: usize,
    pub(crate) _reader: OwnedSemaphorePermit,
}
impl StartupSnapshot {
    /// Next redacted record; invalidation is checked before the metadata too.
    #[allow(
        clippy::unused_async,
        reason = "the accepted streaming seam also serves asynchronous live sources"
    )]
    pub async fn next(&mut self) -> Option<Result<LogLine, StartupLogsRefusal>> {
        if self.entry.invalid() {
            return Some(Err(StartupLogsRefusal::Unavailable));
        }
        let output = self.entry.output.as_ref()?;
        let index = if self.next == 0 {
            0
        } else {
            self.start.saturating_add(self.next - 1)
        };
        let line = output.lines.get(index)?;
        self.next += 1;
        Some(Ok(LogLine {
            stderr: line.stderr,
            line: line.text.to_string(),
        }))
    }
}
impl fmt::Debug for StartupSnapshot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StartupSnapshot")
            .field("meta", &self.entry.meta)
            .finish_non_exhaustive()
    }
}
