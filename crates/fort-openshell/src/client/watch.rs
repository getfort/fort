//! The self-reconnecting watch (D1). A task follows `WatchSandbox` and reopens it with backoff
//! and jitter, resuming after the greatest cursor seen (D17). Every re-open yields `Lagged` so
//! the watcher resyncs (D11); `Ended` comes only when retrying cannot help: the sandbox is gone,
//! or the gateway denies or rejects the watch. Dropping the stream ends the task.

use std::pin::Pin;
use std::task::{Context, Poll};

use fort_core::runtime::{BoxStream, RuntimeError, RuntimeEvent, SandboxRef};
use tokio::sync::mpsc;
use tonic::transport::Channel;
use tonic::{Code, Status};

use super::errors::{self, code_name};
use super::retry::backoff;
use super::sandbox::scope;
use super::{ClientConfig, OpenShellRuntime};
use crate::pb::openshell::v1;
use crate::pb::openshell::v1::open_shell_client::OpenShellClient;
use v1::sandbox_stream_event::Payload;

/// Events buffered between the task and the watcher; a full buffer back-pressures the gateway,
/// which reports lag as a warning (`Lagged`).
const CAPACITY: usize = 64;

/// The watcher's end of the task's channel.
struct Events(mpsc::Receiver<RuntimeEvent>);

impl futures_core::Stream for Events {
    type Item = RuntimeEvent;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        self.0.poll_recv(cx)
    }
}

/// The events of `s`; outside a Tokio runtime, one `Ended { Unavailable }`.
pub(super) fn watch(rt: &OpenShellRuntime, s: &SandboxRef) -> BoxStream<'static, RuntimeEvent> {
    let (tx, rx) = mpsc::channel(CAPACITY);
    if tokio::runtime::Handle::try_current().is_err() {
        let _ = tx.try_send(RuntimeEvent::Ended {
            error: Some(RuntimeError::Unavailable {
                retry_after: rt.cfg.watch_reconnect_initial_backoff,
            }),
        });
        return Box::pin(Events(rx));
    }
    let closed = tx.clone();
    let pump = Pump {
        cfg: rt.cfg.clone(),
        client: rt.client.clone(),
        s: s.clone(),
        tx,
        cursor: String::new(),
        opened_before: false,
        failures: 1,
    };
    // Every await of the pump races the watcher going away.
    tokio::spawn(async move {
        tokio::select! {
            () = closed.closed() => {}
            () = pump.run() => {}
        }
    });
    Box::pin(Events(rx))
}

/// Keeps the byte-wise greatest non-empty cursor (the proto's only supported comparison).
pub(super) fn advance(cursor: &mut String, seen: &str) {
    if !seen.is_empty() && seen.as_bytes() > cursor.as_bytes() {
        seen.clone_into(cursor);
    }
}

/// After `OUT_OF_RANGE` or `INVALID_ARGUMENT` on a resume, the cursor is dropped and the watch
/// restarts without one (a new cursor space, maybe); `true` when it did.
pub(super) fn restart(status: &Status, cursor: &mut String) -> bool {
    let reset =
        matches!(status.code(), Code::OutOfRange | Code::InvalidArgument) && !cursor.is_empty();
    if reset {
        cursor.clear();
    }
    reset
}

/// The error that ends the watch (retrying cannot help), if any.
fn final_error(status: &Status) -> Option<RuntimeError> {
    match errors::map(status, &[]) {
        e @ (RuntimeError::NotFound
        | RuntimeError::Denied { .. }
        | RuntimeError::Rejected { .. }) => Some(e),
        _ => None,
    }
}

/// The task behind one watch.
struct Pump {
    cfg: ClientConfig,
    client: OpenShellClient<Channel>,
    s: SandboxRef,
    tx: mpsc::Sender<RuntimeEvent>,
    /// The greatest cursor seen (D17).
    cursor: String,
    /// `Lagged` is sent on every re-open, never before the first snapshot (D11).
    opened_before: bool,
    /// Failures since the last open: the backoff doubles with each.
    failures: u32,
}

impl Pump {
    /// Opens, reads and reopens until the watch must end.
    async fn run(mut self) {
        loop {
            match self.session().await {
                Read::Stop => return,
                Read::Clean => {}
                Read::Failed(status) => {
                    if restart(&status, &mut self.cursor) {
                        continue;
                    }
                    let code = code_name(status.code());
                    tracing::debug!(sandbox = %self.s.name, code, "watch failed");
                    if let Some(e) = final_error(&status) {
                        let _ = self.tx.send(RuntimeEvent::Ended { error: Some(e) }).await;
                        return;
                    }
                }
            }
            let (initial, max) = (
                self.cfg.watch_reconnect_initial_backoff,
                self.cfg.watch_reconnect_max_backoff,
            );
            tokio::time::sleep(backoff(initial, max, self.failures)).await;
            self.failures = self.failures.saturating_add(1);
        }
    }

    /// One open and its stream, resuming after the cursor.
    async fn session(&mut self) -> Read {
        let req = v1::WatchSandboxRequest {
            workspace_scope: scope(self.s.workspace.as_str()),
            sandbox: self.s.name.to_string(),
            follow_status: true,
            follow_events: true,
            follow_logs: false,
            event_tail: 0,
            stop_on_terminal: false,
            resume_after_cursor: self.cursor.clone(),
            ..Default::default()
        };
        // Opening is bounded like any call, so a gateway that stalls it never hangs the watch;
        // the open stream itself is long-lived.
        let open = self.client.watch_sandbox(req);
        let stream = match tokio::time::timeout(self.cfg.rpc_timeout, open).await {
            Ok(Ok(resp)) => resp.into_inner(),
            Ok(Err(status)) => return Read::Failed(status),
            Err(_) => return Read::Failed(Status::deadline_exceeded("watch open deadline")),
        };
        if self.opened_before && self.tx.send(RuntimeEvent::Lagged).await.is_err() {
            return Read::Stop;
        }
        self.opened_before = true;
        self.failures = 1;
        self.read(stream).await
    }

    async fn read(&mut self, mut stream: tonic::Streaming<v1::SandboxStreamEvent>) -> Read {
        loop {
            let msg = match stream.message().await {
                Ok(Some(msg)) => msg,
                Ok(None) => return Read::Clean,
                Err(status) => return Read::Failed(status),
            };
            advance(&mut self.cursor, &msg.cursor);
            if let (Some(Payload::Sandbox(sbx)), Some(known)) = (&msg.payload, &self.s.id)
                && sbx
                    .metadata
                    .as_ref()
                    .is_some_and(|m| m.id != known.as_str())
            {
                // A new incarnation under the same name is a different sandbox.
                let gone = Some(RuntimeError::NotFound);
                let _ = self.tx.send(RuntimeEvent::Ended { error: gone }).await;
                return Read::Stop;
            }
            if let Some(event) = super::observe::event(&msg)
                && self.tx.send(event).await.is_err()
            {
                return Read::Stop;
            }
        }
    }
}

/// How one opened stream ended.
enum Read {
    /// The gateway closed it: reopen.
    Clean,
    /// It failed with this status.
    Failed(Status),
    /// The watch is over (sandbox replaced, or the watcher went away).
    Stop,
}
