//! Live `watch` streams: every watcher of a sandbox gets a `Snapshot` whenever its resource
//! version moves, scripted `Platform`/`Lagged` events, and `Ended` when the sandbox goes or the
//! test ends the stream. Unbounded per-watcher channels, so a stream needs no task and no
//! tokio runtime to be polled.

use std::collections::BTreeMap;
use std::pin::Pin;
use std::task::{Context, Poll};

use fort_core::runtime::{
    RuntimeError, RuntimeEvent, SandboxName, SandboxObservation, WorkspaceRef,
};
use tokio::sync::mpsc::{UnboundedReceiver, UnboundedSender, unbounded_channel};

use super::world::Sandbox;

type Key = (WorkspaceRef, SandboxName);

/// Every open watch, and the resource version each last saw.
#[derive(Debug, Default)]
pub(super) struct Watchers {
    subs: BTreeMap<Key, Vec<UnboundedSender<RuntimeEvent>>>,
    sent: BTreeMap<Key, u64>,
}

impl Watchers {
    /// A new watcher of `key`, starting with `first`.
    pub fn subscribe(
        &mut self,
        key: Key,
        first: &SandboxObservation,
    ) -> UnboundedReceiver<RuntimeEvent> {
        let (tx, rx) = unbounded_channel();
        let _ = tx.send(RuntimeEvent::Snapshot(first.clone()));
        self.sent.insert(key.clone(), first.resource_version);
        self.subs.entry(key).or_default().push(tx);
        rx
    }

    /// Sends `event` to every watcher of `key`; `Ended` also closes them.
    pub fn send(&mut self, key: &Key, event: &RuntimeEvent) {
        let ended = matches!(event, RuntimeEvent::Ended { .. });
        if let Some(subs) = self.subs.get_mut(key) {
            subs.retain(|tx| tx.send(dup(event)).is_ok());
        }
        if ended {
            self.subs.remove(key);
            self.sent.remove(key);
        }
    }

    /// A snapshot to the watchers of every sandbox whose resource version moved, and
    /// `Ended { NotFound }` to the watchers of every sandbox that is gone.
    pub fn publish(&mut self, sandboxes: &BTreeMap<Key, Sandbox>) {
        let keys: Vec<Key> = self.subs.keys().cloned().collect();
        for key in keys {
            match sandboxes.get(&key) {
                None => self.send(
                    &key,
                    &RuntimeEvent::Ended {
                        error: Some(RuntimeError::NotFound),
                    },
                ),
                Some(s) if self.sent.get(&key) != Some(&s.obs.resource_version) => {
                    self.sent.insert(key.clone(), s.obs.resource_version);
                    self.send(&key, &RuntimeEvent::Snapshot(s.obs.clone()));
                }
                Some(_) => {}
            }
        }
    }
}

/// A copy of `e` (`RuntimeEvent` is not `Clone`).
fn dup(e: &RuntimeEvent) -> RuntimeEvent {
    match e {
        RuntimeEvent::Snapshot(o) => RuntimeEvent::Snapshot(o.clone()),
        RuntimeEvent::Platform {
            reason,
            message,
            at,
        } => RuntimeEvent::Platform {
            reason: reason.clone(),
            message: message.clone(),
            at: *at,
        },
        RuntimeEvent::Lagged => RuntimeEvent::Lagged,
        RuntimeEvent::Ended { error } => RuntimeEvent::Ended {
            error: error.clone(),
        },
    }
}

/// One watch stream.
pub(super) struct Live(pub UnboundedReceiver<RuntimeEvent>);

impl futures_core::Stream for Live {
    type Item = RuntimeEvent;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<RuntimeEvent>> {
        self.0.poll_recv(cx)
    }
}
