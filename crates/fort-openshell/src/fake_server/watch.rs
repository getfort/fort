//! `WatchSandbox`: per sandbox, a bounded history of resumable events (platform events, each
//! with a cursor) and a broadcast of everything new. A valid `resume_after_cursor` replays the
//! buffered events after it, in order, then goes live; history and subscription are taken
//! under the world's lock, so nothing is lost or repeated. An unknown cursor, or one older than
//! the buffer, is `OUT_OF_RANGE` (design/06 §3.12.5).

use std::collections::{HashMap, VecDeque};
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::SystemTime;

use tokio::sync::broadcast;
use tonic::Status;

use crate::pb::openshell::v1;
use v1::sandbox_stream_event::Payload;

/// Resumable events kept per sandbox.
const HISTORY: usize = 256;
/// Events a slow watcher may fall behind before it gets a lag warning.
const CHANNEL: usize = 64;

/// One sandbox's event source. Cursors are `<sandbox id>:<n, 20 digits>` (byte order is
/// delivery order, as the protocol requires), so a cursor from another
/// sandbox, or from an earlier one of the same name, is never taken for this one.
pub(crate) struct Hub {
    space: String,
    tx: broadcast::Sender<v1::SandboxStreamEvent>,
    history: VecDeque<(u64, v1::SandboxStreamEvent)>,
    next: u64,
}

impl Hub {
    /// The event source of the sandbox `id`.
    pub fn new(id: &str) -> Self {
        Self {
            space: id.to_owned(),
            tx: broadcast::channel(CHANNEL).0,
            history: VecDeque::new(),
            next: 0,
        }
    }
}

fn now() -> prost_types::Timestamp {
    prost_types::Timestamp::from(SystemTime::now())
}

impl Hub {
    /// A status snapshot (not resumable: empty cursor).
    pub fn snapshot(&mut self, sandbox: v1::Sandbox) {
        let _ = self.tx.send(v1::SandboxStreamEvent {
            payload: Some(Payload::Sandbox(sandbox)),
            cursor: String::new(),
        });
    }

    /// A platform event with the next cursor.
    pub fn platform(&mut self, reason: &str, message: &str, metadata: HashMap<String, String>) {
        self.next = self.next.saturating_add(1);
        let event = v1::SandboxStreamEvent {
            payload: Some(Payload::Event(v1::PlatformEvent {
                event_time: Some(now()),
                source: "fake-openshell".to_owned(),
                r#type: "Normal".to_owned(),
                reason: reason.to_owned(),
                message: message.to_owned(),
                metadata,
            })),
            cursor: format!("{}:{:020}", self.space, self.next),
        };
        if self.history.len() == HISTORY {
            self.history.pop_front();
        }
        self.history.push_back((self.next, event.clone()));
        let _ = self.tx.send(event);
    }

    /// The buffered events after `cursor` (none for an empty one) and a live subscription.
    pub fn subscribe(
        &self,
        cursor: &str,
    ) -> Result<
        (
            Vec<v1::SandboxStreamEvent>,
            broadcast::Receiver<v1::SandboxStreamEvent>,
        ),
        Status,
    > {
        let rx = self.tx.subscribe();
        if cursor.is_empty() {
            return Ok((Vec::new(), rx));
        }
        let after: u64 = cursor
            .split_once(':')
            .filter(|(space, _)| *space == self.space)
            .and_then(|(_, n)| n.parse().ok())
            .ok_or_else(|| Status::out_of_range("unknown cursor"))?;
        let oldest = self
            .history
            .front()
            .map_or(self.next, |(c, _)| c.saturating_sub(1));
        if after > self.next || after < oldest {
            return Err(Status::out_of_range(
                "cursor is outside the retained history",
            ));
        }
        let replay = self
            .history
            .iter()
            .filter(|(c, _)| *c > after)
            .map(|(_, e)| e.clone())
            .collect();
        Ok((replay, rx))
    }

    /// Live subscriptions, for tests.
    #[cfg(test)]
    pub fn watchers(&self) -> usize {
        self.tx.receiver_count()
    }

    /// Ends every live subscription but keeps the sandbox, its history and its cursors;
    /// returns how many were open.
    pub fn end(&mut self) -> usize {
        let open = self.tx.receiver_count();
        self.tx = broadcast::channel(CHANNEL).0;
        open
    }

    /// One `SandboxStreamWarning` to every watcher (not resumable: empty cursor).
    pub fn warn(&mut self, message: &str) {
        let _ = self.tx.send(v1::SandboxStreamEvent {
            payload: Some(Payload::Warning(v1::SandboxStreamWarning {
                message: message.to_owned(),
            })),
            cursor: String::new(),
        });
    }

    /// Ends every watcher (the sandbox was deleted).
    pub fn close(&mut self) {
        self.tx = broadcast::channel(1).0;
    }
}

/// The response stream: the snapshot and replayed events first, then live ones from a
/// forwarding task; a lagged receiver yields one `SandboxStreamWarning` and continues.
pub(crate) struct WatchStream {
    first: VecDeque<v1::SandboxStreamEvent>,
    rx: tokio::sync::mpsc::Receiver<v1::SandboxStreamEvent>,
}

/// `stop_on_terminal` ends a watch at READY or a result phase (COMPLETED, STOPPED, ERROR).
pub(crate) fn terminal(e: &v1::SandboxStreamEvent) -> bool {
    let phase = match &e.payload {
        Some(Payload::Sandbox(s)) => s.status.as_ref().map(|st| st.phase),
        _ => None,
    };
    let ends = [
        v1::SandboxPhase::Ready,
        v1::SandboxPhase::Completed,
        v1::SandboxPhase::Stopped,
        v1::SandboxPhase::Error,
    ];
    phase.is_some_and(|p| ends.iter().any(|t| i32::from(*t) == p))
}

impl WatchStream {
    /// Starts forwarding `live` after `first`; the task ends when the hub closes, on a terminal
    /// phase with `stop_on_terminal`, or as soon as the caller goes away, even while idle. Without `live` (the
    /// snapshot was already terminal) the stream ends after `first`.
    pub fn new(
        first: Vec<v1::SandboxStreamEvent>,
        live: Option<broadcast::Receiver<v1::SandboxStreamEvent>>,
        stop_on_terminal: bool,
    ) -> Self {
        let (tx, rx) = tokio::sync::mpsc::channel(CHANNEL);
        let Some(mut live) = live else {
            return Self {
                first: first.into(),
                rx,
            };
        };
        tokio::spawn(async move {
            loop {
                let received = tokio::select! {
                    r = live.recv() => r,
                    () = tx.closed() => break,
                };
                let event = match received {
                    Ok(e) => e,
                    Err(broadcast::error::RecvError::Lagged(n)) => v1::SandboxStreamEvent {
                        payload: Some(Payload::Warning(v1::SandboxStreamWarning {
                            message: format!("watch lagged; {n} events dropped"),
                        })),
                        cursor: String::new(),
                    },
                    Err(broadcast::error::RecvError::Closed) => break,
                };
                let end = stop_on_terminal && terminal(&event);
                if tx.send(event).await.is_err() || end {
                    break;
                }
            }
        });
        Self {
            first: first.into(),
            rx,
        }
    }
}

impl futures_core::Stream for WatchStream {
    type Item = Result<v1::SandboxStreamEvent, Status>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        if let Some(e) = self.first.pop_front() {
            return Poll::Ready(Some(Ok(e)));
        }
        self.rx.poll_recv(cx).map(|e| e.map(Ok))
    }
}
