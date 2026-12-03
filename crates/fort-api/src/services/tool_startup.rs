//! Explicit finite diagnostic streaming; live queries remain in `tool_logs`.
use super::{
    tool::ToolApi,
    tool_logs::{chunk, query},
};
use crate::error::ApiError;
use fort_core::toolhost::ToolServerId;
use fort_proto::v1::{GetToolLogsRequest, GetToolLogsResponse, get_tool_logs_response::Part};
use fort_toolhost::logs::{FailedStartupLogs, StartupLogsRefusal as R, StartupSnapshot};
use std::{
    pin::Pin,
    sync::{Arc, Mutex, PoisonError},
    task::{Context, Poll},
    time::Duration,
};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;
use tonic::{
    Status,
    codegen::{
        BoxStream,
        tokio_stream::{Stream, wrappers::ReceiverStream},
    },
};
fn refused(reason: R) -> ApiError {
    let (reason, message) = match reason {
        R::SinceUnsupported => (
            "failed_startup_since_unsupported",
            "failed startup records do not support since",
        ),
        R::FollowUnsupported => (
            "failed_startup_follow_unsupported",
            "failed startup records do not support follow",
        ),
        R::CredentialsChanged => (
            "credentials_changed",
            "credentials changed since this container started",
        ),
        R::CredentialsUnknown => (
            "credentials_unknown",
            "creation-time credentials are unknown",
        ),
        R::Busy => ("failed_startup_busy", "failed startup readers are busy"),
        R::Unavailable => (
            "failed_startup_unavailable",
            "no verified failed startup diagnostic remains",
        ),
    };
    ApiError::Precondition { reason, message }
}
type Terminal = Arc<Mutex<Option<Status>>>;
struct Selected {
    inner: ReceiverStream<Result<GetToolLogsResponse, Status>>,
    terminal: Terminal,
}
impl Stream for Selected {
    type Item = Result<GetToolLogsResponse, Status>;
    fn poll_next(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        let this = self.get_mut();
        match Pin::new(&mut this.inner).poll_next(cx) {
            Poll::Ready(None) => Poll::Ready(
                this.terminal
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .take()
                    .map(Err),
            ),
            other => other,
        }
    }
}
pub(super) async fn stream(
    api: &ToolApi,
    closing: CancellationToken,
    id: ToolServerId,
    req: &GetToolLogsRequest,
) -> Result<BoxStream<GetToolLogsResponse>, ApiError> {
    let mut snapshot = match api
        .ops
        .failed_startup_logs(&id, query(req, &*api.clock))
        .await
        .map_err(|_| ApiError::RuntimeUnavailable)?
    {
        FailedStartupLogs::Snapshot(s) => s,
        FailedStartupLogs::Refused(r) => return Err(refused(r)),
    };
    let first = snapshot
        .next()
        .await
        .ok_or_else(|| refused(R::Unavailable))?
        .map_err(refused)?;
    let (tx, rx) = mpsc::channel(1);
    let terminal = Arc::new(Mutex::new(None));
    let end = terminal.clone();
    tokio::spawn(async move {
        if let Err(error) = pump(snapshot, first, closing, &tx).await {
            *end.lock().unwrap_or_else(PoisonError::into_inner) = Some(error.into());
        }
    });
    Ok(Box::pin(Selected {
        inner: ReceiverStream::new(rx),
        terminal,
    }))
}
async fn pump(
    mut snapshot: StartupSnapshot,
    mut line: fort_toolhost::container::LogLine,
    closing: CancellationToken,
    tx: &mpsc::Sender<Result<GetToolLogsResponse, Status>>,
) -> Result<(), ApiError> {
    loop {
        let response = GetToolLogsResponse {
            part: Some(Part::Chunk(chunk(&line))),
            failed_startup: true,
        };
        // A stalled receiver cannot pin a reader indefinitely; terminal status survives a full queue.
        let sent = tokio::select! {biased;()=closing.cancelled()=>return Err(ApiError::ShuttingDown),()=tx.closed()=>return Ok(()),r=tokio::time::timeout(Duration::from_secs(2),tx.send(Ok(response)))=>r};
        match sent {
            Ok(Ok(())) => {}
            Ok(Err(_)) => return Ok(()),
            Err(_) => return Err(refused(R::Unavailable)),
        }
        match snapshot.next().await {
            Some(Ok(next)) => line = next,
            Some(Err(r)) => return Err(refused(r)),
            None => return Ok(()),
        }
    }
}
