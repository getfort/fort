//! `ToolService.GetToolLogs` (design/10 §3.12): the current container's stdout and stderr, one
//! chunk per line, already redacted by the tool host (API-002). A line over 16 KiB is cut on a
//! character boundary; a call that does not follow ends after 4 MiB; a following call sends a
//! heartbeat when no line came for 15 s. Lines are never logged, ledgered or kept.

use std::sync::Arc;

use fort_core::Clock;
use fort_core::toolhost::ToolServerId;
use fort_proto::v1::get_tool_logs_response::Part;
use fort_proto::v1::{GetToolLogsRequest, GetToolLogsResponse, Heartbeat};
use fort_toolhost::container::{LogLine, LogsQuery};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;
use tonic::Status;
use tonic::codegen::BoxStream;
use tonic::codegen::tokio_stream::wrappers::ReceiverStream;

use super::agent::closing_status;
use super::tool::{LineSource, ToolApi, ToolLogs};
use crate::RESPONSE_LIMIT;
use crate::convert::common::ts;
use crate::error::ApiError;
use crate::watch::MAX_HEARTBEAT;

/// `tail_lines = 0`: this many.
pub(crate) const DEFAULT_TAIL: u32 = 1_000;
/// The most `tail_lines` asks for.
const MAX_TAIL: u32 = 10_000;
/// The longest line sent, in bytes.
pub(crate) const MAX_LINE: usize = 16 * 1024;
const TRUNCATED: &str = "…[truncated]";

/// `stdout: ` or `stderr: `, the line (cut on a char boundary past [`MAX_LINE`]) and `\n`.
pub(crate) fn chunk(l: &LogLine) -> Vec<u8> {
    let prefix = if l.stderr { "stderr: " } else { "stdout: " };
    let mut end = l.line.len().min(MAX_LINE);
    while !l.line.is_char_boundary(end) {
        end -= 1;
    }
    let text = l.line.get(..end).unwrap_or_default();
    let cut = end < l.line.len();
    let mut out = String::with_capacity(prefix.len() + end + TRUNCATED.len() + 1);
    out.push_str(prefix);
    out.push_str(text);
    if cut {
        out.push_str(TRUNCATED);
    }
    out.push('\n');
    out.into_bytes()
}

fn heartbeat(clock: &dyn Clock) -> GetToolLogsResponse {
    GetToolLogsResponse {
        failed_startup: false,
        part: Some(Part::Heartbeat(Heartbeat {
            server_time: Some(ts(clock.now())),
        })),
    }
}

/// The query for `req`: the tail (0 → 1,000, at most 10,000) and `since` as Unix seconds.
pub(crate) fn query(req: &GetToolLogsRequest, clock: &dyn Clock) -> LogsQuery {
    let now = clock.now().as_millis().div_euclid(1000);
    let tail = match req.tail_lines {
        0 => DEFAULT_TAIL,
        n => n.min(MAX_TAIL),
    };
    let since = req
        .since
        .as_ref()
        .map(|d| now.saturating_sub(d.seconds.max(0)));
    LogsQuery {
        tail: Some(tail),
        since,
        follow: req.follow,
    }
}

fn precondition(reason: &'static str, message: &'static str) -> ApiError {
    ApiError::Precondition { reason, message }
}

/// The response stream for tool server `id`; it ends with `UNAVAILABLE` once `closing` fires
/// (shutdown's drain, M08i2).
pub(crate) async fn stream(
    api: &ToolApi,
    closing: CancellationToken,
    id: ToolServerId,
    req: &GetToolLogsRequest,
) -> Result<BoxStream<GetToolLogsResponse>, ApiError> {
    if req.failed_startup {
        return super::tool_startup::stream(api, closing, id, req).await;
    }
    let source = match api.ops.logs(&id, query(req, &*api.clock)).await {
        Err(_) => return Err(ApiError::RuntimeUnavailable),
        Ok(ToolLogs::Lines(source)) => source,
        Ok(ToolLogs::NoContainer) => {
            return Err(precondition(
                "no_container",
                "the tool server has no container",
            ));
        }
        Ok(ToolLogs::CredentialsChanged) => {
            return Err(precondition(
                "credentials_changed",
                "credentials changed since this container started; logs return after its replace",
            ));
        }
        Ok(ToolLogs::CredentialsUnknown) => {
            return Err(precondition(
                "credentials_unknown",
                "this container was started before fortd's restart; restart the tool server to read its logs",
            ));
        }
    };
    let (tx, rx) = mpsc::channel(16);
    tokio::spawn(pump(source, req.follow, api.clock.clone(), closing, tx));
    Ok(Box::pin(ReceiverStream::new(rx)))
}

type Tx = mpsc::Sender<Result<GetToolLogsResponse, Status>>;

/// Sends each line until the source ends, the client goes, shutdown's drain starts, or (not
/// following) 4 MiB went out. The drain ends the stream whatever the pump is waiting on, a full
/// channel included (a client that stopped reading): the pump is dropped, and its last status
/// is sent only if there is room for it (gate 3 round 4).
pub(super) async fn pump(
    source: Box<dyn LineSource>,
    follow: bool,
    clock: Arc<dyn Clock>,
    closing: CancellationToken,
    tx: Tx,
) {
    let (stop, last) = (closing.clone(), tx.clone());
    tokio::select! {
        biased;
        () = stop.cancelled() => {}
        () = lines(source, follow, clock, closing, tx) => {}
    }
    // Whichever branch ended the stream, a started drain is told so: `lines` also returns on the
    // same cancellation, and one landing between the two checks of a poll would otherwise end
    // the stream with no status (SPA-633, the same as `Watch::pump`).
    closing_status(&stop, &last);
}

async fn lines(
    mut source: Box<dyn LineSource>,
    follow: bool,
    clock: Arc<dyn Clock>,
    closing: CancellationToken,
    tx: Tx,
) {
    let mut sent = 0usize;
    loop {
        let next = tokio::select! {
            biased;
            () = closing.cancelled() => return,
            () = tx.closed() => return,
            l = source.next() => Some(l),
            () = tokio::time::sleep(MAX_HEARTBEAT), if follow => None,
        };
        let msg = match next {
            None => heartbeat(&*clock),
            Some(None) => return,
            Some(Some(Err(_))) => {
                let _ = tx.send(Err(ApiError::RuntimeUnavailable.into())).await;
                return;
            }
            Some(Some(Ok(line))) => {
                let bytes = chunk(&line);
                sent = sent.saturating_add(bytes.len());
                if !follow && sent > RESPONSE_LIMIT {
                    return;
                }
                GetToolLogsResponse {
                    failed_startup: false,
                    part: Some(Part::Chunk(bytes)),
                }
            }
        };
        if tx.send(Ok(msg)).await.is_err() {
            return;
        }
    }
}
