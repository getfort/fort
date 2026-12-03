//! [`WatchHub`]: a bounded broadcast per resource kind with a per-boot revision, a ring of the
//! last `buffer` deltas for resumes, and [`Subscription`]s that never block a producer.

use std::collections::VecDeque;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::sync::broadcast::{self, error::RecvError};
use tokio::time::{Instant, Interval, interval_at};
use ulid::Ulid;

use super::resume;
use crate::error::ApiError;
use crate::services::http::ApiMetrics;

/// API-008's longest gap between two messages on a stream.
pub const MAX_HEARTBEAT: Duration = Duration::from_secs(15);

/// What a subscriber receives.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WatchItem<T> {
    /// One object of the initial snapshot.
    Snapshot(T),
    /// The snapshot is complete; deltas follow.
    SnapshotEnd {
        /// Resume from here.
        resume: String,
    },
    /// A change.
    Delta {
        /// The object as it is now.
        item: T,
        /// Resume after this delta.
        resume: String,
    },
    /// Nothing happened for a while.
    Heartbeat,
    /// Roles or bindings changed: the service re-checks the caller's scope and emits removals.
    Rescope,
}

#[derive(Clone)]
enum Event<T> {
    Delta(u64, T),
    Rescope,
}

struct Ring<T> {
    rev: u64,
    /// The first revision a resume token may name: `rescope` raises it, so a token from before
    /// an authorisation change gets a fresh snapshot.
    floor: u64,
    items: VecDeque<(u64, T)>,
}

/// One resource kind's hub.
pub struct WatchHub<T> {
    boot: Ulid,
    buffer: usize,
    heartbeat: Duration,
    method: &'static str,
    metrics: Arc<ApiMetrics>,
    tx: broadcast::Sender<Event<T>>,
    ring: Mutex<Ring<T>>,
}

impl<T: Clone + Send + Sync + 'static> WatchHub<T> {
    /// A hub for `method` (`WatchAgents`) keeping `buffer` deltas, with heartbeats every
    /// `heartbeat`, never more than [`MAX_HEARTBEAT`] apart.
    pub fn new(
        buffer: usize,
        heartbeat: Duration,
        method: &'static str,
        metrics: Arc<ApiMetrics>,
    ) -> Self {
        let buffer = buffer.max(1);
        let (tx, _) = broadcast::channel(buffer);
        Self {
            boot: Ulid::generate(),
            buffer,
            heartbeat: heartbeat.min(MAX_HEARTBEAT).max(Duration::from_millis(1)),
            method,
            metrics,
            tx,
            ring: Mutex::new(Ring {
                rev: 0,
                floor: 0,
                items: VecDeque::new(),
            }),
        }
    }

    /// Publishes a change; never blocks. Returns its revision.
    pub fn publish(&self, item: T) -> u64 {
        let Ok(mut ring) = self.ring.lock() else {
            return 0;
        };
        ring.rev += 1;
        let rev = ring.rev;
        ring.items.push_back((rev, item.clone()));
        while ring.items.len() > self.buffer {
            ring.items.pop_front();
        }
        // No subscriber is fine.
        let _ = self.tx.send(Event::Delta(rev, item));
        rev
    }

    /// The boot id in this hub's resume tokens, which `Health.boot_id` shares (design/06 §3.15).
    pub fn boot(&self) -> Ulid {
        self.boot
    }

    /// Tells every subscriber that the caller's scope may have changed, and invalidates every
    /// resume token issued before now: a subscriber that was away when this happened gets a
    /// fresh, re-filtered snapshot instead of deltas it would have judged by its old scope.
    pub fn rescope(&self) {
        // Sent under the ring's lock, the same one `publish` sends under, so no delta published
        // after the change can reach a subscriber before it re-checks its scope.
        if let Ok(mut ring) = self.ring.lock() {
            ring.rev += 1;
            ring.floor = ring.rev;
            let _ = self.tx.send(Event::Rescope);
        }
    }

    /// Subscribes, then reads the snapshot, so that no update is lost: one published while
    /// `snapshot` runs arrives as a delta after `SnapshotEnd` (it may repeat a snapshot object).
    /// A `resume` token of this boot whose revision is still buffered skips the snapshot.
    pub async fn subscribe<F>(
        &self,
        resume: &str,
        snapshot: F,
        visible: Arc<dyn Fn(&T) -> bool + Send + Sync>,
    ) -> Result<Subscription<T>, ApiError>
    where
        F: Future<Output = Result<Vec<T>, ApiError>>,
    {
        let (rx, r0, floor0, replay) = {
            let ring = self.ring.lock().map_err(|_| ApiError::Internal)?;
            let rx = self.tx.subscribe();
            let replay = resume::parse(resume, self.boot).and_then(|rev| replay_after(&ring, rev));
            (rx, ring.rev, ring.floor, replay)
        };
        let boot = self.boot;
        let after = replay.as_ref().map_or(r0, |(_, last)| *last);
        // Rows are filtered when they are yielded (`next`), with the filter in force then.
        let pending: VecDeque<WatchItem<T>> = if let Some((items, _)) = replay {
            items
                .into_iter()
                .map(|(r, item)| WatchItem::Delta {
                    item,
                    resume: resume::token(boot, r),
                })
                .collect()
        } else {
            let rows = snapshot.await?;
            let mut out: VecDeque<_> = rows.into_iter().map(WatchItem::Snapshot).collect();
            out.push_back(WatchItem::SnapshotEnd {
                resume: resume::token(boot, r0),
            });
            // A scope change while the snapshot was read comes first, so the service sets the
            // new filter before any of those rows is yielded (they may postdate a revocation).
            let floor = self.ring.lock().map_err(|_| ApiError::Internal)?.floor;
            if floor != floor0 {
                out.push_front(WatchItem::Rescope);
            }
            out
        };
        self.metrics.streams(self.method, 1);
        Ok(Subscription {
            rx,
            pending,
            after,
            visible,
            boot,
            ticker: interval_at(Instant::now() + self.heartbeat, self.heartbeat),
            done: false,
            _gauge: Gauge {
                metrics: self.metrics.clone(),
                method: self.method,
            },
        })
    }
}

type Replay<T> = (Vec<(u64, T)>, u64);

/// The buffered deltas after `rev`, if `rev` is still covered by the ring.
fn replay_after<T: Clone>(ring: &Ring<T>, rev: u64) -> Option<Replay<T>> {
    if rev > ring.rev || rev < ring.floor {
        return None;
    }
    if rev < ring.rev && ring.items.front().is_none_or(|(first, _)| *first > rev + 1) {
        return None;
    }
    let items: Vec<(u64, T)> = ring
        .items
        .iter()
        .filter(|(r, _)| *r > rev)
        .cloned()
        .collect();
    Some((items, ring.rev))
}

struct Gauge {
    metrics: Arc<ApiMetrics>,
    method: &'static str,
}

impl Drop for Gauge {
    fn drop(&mut self) {
        self.metrics.streams(self.method, -1);
    }
}

/// One subscriber's stream.
pub struct Subscription<T> {
    rx: broadcast::Receiver<Event<T>>,
    pending: VecDeque<WatchItem<T>>,
    after: u64,
    visible: Arc<dyn Fn(&T) -> bool + Send + Sync>,
    boot: Ulid,
    ticker: Interval,
    done: bool,
    _gauge: Gauge,
}

impl<T: Clone + Send + Sync + 'static> Subscription<T> {
    /// Replaces the visibility filter (after a [`WatchItem::Rescope`]).
    pub fn set_visible(&mut self, visible: Arc<dyn Fn(&T) -> bool + Send + Sync>) {
        self.visible = visible;
    }

    /// The next item; `Err(SlowConsumer)` once when the subscriber fell behind, then `None`.
    pub async fn next(&mut self) -> Option<Result<WatchItem<T>, ApiError>> {
        if self.done {
            return None;
        }
        while let Some(item) = self.pending.pop_front() {
            match &item {
                WatchItem::Snapshot(t) | WatchItem::Delta { item: t, .. } if !(self.visible)(t) => {
                }
                _ => return Some(Ok(item)),
            }
        }
        loop {
            tokio::select! {
                ev = self.rx.recv() => match ev {
                    Ok(Event::Delta(rev, item)) => {
                        if rev <= self.after {
                            continue;
                        }
                        self.after = rev;
                        if (self.visible)(&item) {
                            let resume = resume::token(self.boot, rev);
                            return Some(Ok(WatchItem::Delta { item, resume }));
                        }
                    }
                    Ok(Event::Rescope) => return Some(Ok(WatchItem::Rescope)),
                    Err(RecvError::Lagged(_)) => {
                        self.done = true;
                        return Some(Err(ApiError::SlowConsumer));
                    }
                    Err(RecvError::Closed) => {
                        self.done = true;
                        return None;
                    }
                },
                _ = self.ticker.tick() => return Some(Ok(WatchItem::Heartbeat)),
            }
        }
    }
}

#[cfg(test)]
#[path = "hub_tests.rs"]
mod tests;
