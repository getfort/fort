//! A tool server's container logs (design/10 §3.12): Docker's `json-file` stdout and stderr, read
//! for `ToolService.GetToolLogs` (M12d, `tools:manage`). `ToolHost` has no logs method; the API
//! calls [`DockerToolHost::logs`], which redacts the container's relay token and credentials
//! (API-002, owner decision on #137). No line is ever written to tracing, the ledger or journald.

pub use crate::startup::{
    FailedStartupLogs, StartupLogsRefusal, StartupMeta, StartupSnapshot, ToolView,
};

use std::fmt;

use fort_core::toolhost::ToolServerId;

use crate::actor::Msg;
use crate::container::builder::{Redactor, redactions};
use crate::container::labels::{self, ContainerLabels};
use crate::container::{Docker, DockerStream, LogLine, LogsQuery};
use crate::host::ToolHostError;
use crate::lifecycle::DockerToolHost;

/// The logs of tool server `id`'s current container: the running one with the highest rev, else
/// the highest rev; `None` when it has none. A probe container or one whose labels do not parse
/// is never read.
pub async fn tool_logs(
    docker: &dyn Docker,
    id: &ToolServerId,
    q: LogsQuery,
) -> Result<Option<DockerStream<LogLine>>, ToolHostError> {
    let err = |e: crate::container::DockerError| e.toolhost(ToolHostError::DockerUnavailable);
    let filter = format!("{}={id}", labels::TOOL_SERVER);
    let found = docker.list_containers(&filter).await.map_err(err)?;
    let current = found
        .iter()
        .filter(|c| !c.labels.contains_key(labels::PROBE))
        .filter_map(|c| {
            let l = ContainerLabels::parse(&c.labels)?;
            (l.tool_server == *id).then_some(((c.running, l.rev), c.id.as_str()))
        })
        .max_by_key(|(key, _)| *key);
    match current {
        Some((_, cid)) => docker.logs(cid, q).await.map(Some).map_err(err),
        None => Ok(None),
    }
}

/// What `ToolService.GetToolLogs` gets for one tool server.
#[derive(Debug)]
pub enum LogsOutcome {
    /// The current container's lines, each redacted.
    Lines(RedactedLogs),
    /// No container serves or starts.
    NoContainer,
    /// A credential changed (rotated, or deleted and set again) since the container started:
    /// Fort no longer holds the value it was given, so nothing is read.
    CredentialsChanged,
    /// The container was adopted after fortd restarted, so the values it was given are not known
    /// to this process; a restart gives it a container this process built.
    CredentialsUnknown,
}

/// A container's log lines with its relay token and credentials cut out (API-002).
pub struct RedactedLogs {
    lines: DockerStream<LogLine>,
    redactor: Redactor,
}

impl RedactedLogs {
    /// The next line, redacted; `None` once the stream ends.
    pub async fn next(&mut self) -> Option<Result<LogLine, ToolHostError>> {
        let mut line = match self.lines.recv().await? {
            Ok(line) => line,
            Err(e) => return Some(Err(e.toolhost(ToolHostError::DockerUnavailable))),
        };
        self.redactor.apply(&mut line.line);
        Some(Ok(line))
    }
}

impl fmt::Debug for RedactedLogs {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RedactedLogs")
            .field("redactor", &self.redactor)
            .finish_non_exhaustive()
    }
}

impl DockerToolHost {
    /// The logs `GetToolLogs` streams: the serving container's (else a starting N+1's), read
    /// only once every credential it was given is proven to be in the redactor. Any failure
    /// to build the redactor is an error, and no line is read (fail closed).
    pub async fn logs(
        &self,
        id: &ToolServerId,
        q: LogsQuery,
    ) -> Result<LogsOutcome, ToolHostError> {
        let src = match self.call(*id, false, Msg::LogSource).await {
            None => None,
            Some(r) => r?,
        };
        let Some(src) = src else {
            return Ok(LogsOutcome::NoContainer);
        };
        let given = match &src.cred_prints {
            Some(p) => p.as_slice(),
            None if src.spec.credentials.is_empty() => &[],
            None => return Ok(LogsOutcome::CredentialsUnknown),
        };
        let secrets = &*self.shared.deps.secrets;
        let (redactor, now) = redactions(secrets, &src.spec, &src.token).await?;
        if now != given {
            return Ok(LogsOutcome::CredentialsChanged);
        }
        let docker = &*self.shared.deps.docker;
        let lines = docker
            .logs(&src.container_id, q)
            .await
            .map_err(|e| e.toolhost(ToolHostError::DockerUnavailable))?;
        Ok(LogsOutcome::Lines(RedactedLogs { lines, redactor }))
    }
}

impl DockerToolHost {
    /// Atomic transient state; the exit overlay never changes a persisted kind.
    #[allow(
        clippy::unused_async,
        reason = "the accepted host/API seam returns an atomic in-memory view"
    )]
    pub async fn view(&self, id: &ToolServerId) -> Option<ToolView> {
        self.shared.startup.view(id)
    }
    /// The last failed startup even while the previous revision keeps serving.
    pub async fn failed_startup_logs(
        &self,
        id: &ToolServerId,
        q: LogsQuery,
    ) -> Result<FailedStartupLogs, ToolHostError> {
        use crate::container::builder::verify_startup_prints;
        use StartupLogsRefusal as R;
        let refused = |r| Ok(FailedStartupLogs::Refused(r));
        if q.since.is_some() {
            return refused(R::SinceUnsupported);
        }
        if q.follow {
            return refused(R::FollowUnsupported);
        }
        let book = &self.shared.startup;
        let Ok(reader) = book.readers.clone().try_acquire_owned() else {
            return refused(R::Busy);
        };
        let Some(entry) = book.get(id) else {
            return refused(R::Unavailable);
        };
        let given = match &entry.prints {
            Some(p) => p.as_slice(),
            None if entry.credentials.is_empty() => &[],
            None => return refused(R::CredentialsUnknown),
        };
        let checked = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            verify_startup_prints(
                &*self.shared.deps.secrets,
                entry.project,
                &entry.credentials,
                given,
            ),
        )
        .await;
        match checked {
            Ok(Ok(true)) => {}
            Ok(Ok(false)) => return refused(R::CredentialsChanged),
            _ => return refused(R::Unavailable),
        }
        if entry.invalid() {
            return refused(R::Unavailable);
        }
        let Some(output) = &entry.output else {
            return refused(R::Unavailable);
        };
        let tail = usize::try_from(q.tail.filter(|n| *n > 0).unwrap_or(1000))
            .unwrap_or(99)
            .min(99);
        let start = output.lines.len().saturating_sub(tail).max(1);
        Ok(FailedStartupLogs::Snapshot(StartupSnapshot {
            entry,
            next: 0,
            start,
            _reader: reader,
        }))
    }
}
