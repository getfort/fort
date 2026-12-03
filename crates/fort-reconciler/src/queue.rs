//! The keyed work queue (design/06 §3.8): one entry per key (de-duplicated), one worker per key
//! at a time, delayed entries for backoff. Event pushes (apply, stop, watch, RPCs) keep the
//! earliest due time, so a stop is never delayed; resync and drift pushes never come before a
//! key's backoff floor, so a periodic resync does not cut a retry short (§3.7).
//!
//! Each lease carries a cancel token, so the stop dispatcher can end a key's pass in flight
//! (STP-006); [`KeyedQueue::lease_now`] leases a key ahead of the pool for the dispatcher's
//! follow-up pass.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use std::sync::atomic::{AtomicU8, AtomicU64, Ordering};
use tokio::sync::Notify;
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

use crate::QueueKey;

#[cfg(test)]
#[path = "queue_stop_tests.rs"]
mod stop_tests;

#[derive(Default)]
struct Inner {
    /// Event pushes: due as given, never behind a floor.
    events: BTreeMap<QueueKey, Instant>,
    /// Resync, drift and retry entries: due no earlier than the key's floor.
    resyncs: BTreeMap<QueueKey, Instant>,
    not_before: HashMap<QueueKey, Instant>,
    running: HashSet<QueueKey>,
    /// The cancel token of each leased key's pass.
    tokens: HashMap<QueueKey, CancellationToken>,
    stop_passes: HashMap<QueueKey, Arc<StopPass>>,
    /// Keys a [`KeyedQueue::lease_now`] waits for: the pool leaves them alone.
    reserved: HashMap<QueueKey, u32>,
    closed: bool,
}

impl Inner {
    /// When `key` is next due: its earliest event, or its resync entry held to its floor.
    fn due(&self, key: &QueueKey) -> Option<Instant> {
        let floor = self.not_before.get(key).copied();
        let resync = self
            .resyncs
            .get(key)
            .map(|t| floor.map_or(*t, |f| f.max(*t)));
        match (self.events.get(key).copied(), resync) {
            (Some(e), Some(r)) => Some(e.min(r)),
            (e, r) => e.or(r),
        }
    }

    fn lease(&mut self, key: QueueKey) -> Lease {
        self.events.remove(&key);
        self.resyncs.remove(&key);
        self.running.insert(key);
        let token = CancellationToken::new();
        self.tokens.insert(key, token.clone());
        self.stop_passes.insert(
            key,
            Arc::new(StopPass {
                key,
                token,
                next_offer: AtomicU64::new(0),
            }),
        );
        Lease { key }
    }
}

/// A [`KeyedQueue::lease_now`] waiting for its key; dropped, it gives the key back to the pool.
struct Reservation<'q> {
    queue: &'q KeyedQueue,
    key: QueueKey,
}

impl Drop for Reservation<'_> {
    fn drop(&mut self) {
        {
            let mut inner = self.queue.inner();
            if let Some(n) = inner.reserved.get_mut(&self.key) {
                *n = n.saturating_sub(1);
                if *n == 0 {
                    inner.reserved.remove(&self.key);
                }
            }
        }
        self.queue.notify.notify_waiters();
    }
}

/// A key handed to one worker until [`KeyedQueue::finish`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Lease {
    /// The key.
    pub key: QueueKey,
}

/// Private identity of the real leased pass. An old offer keeps this Arc alive,
/// so a later lease of the same key cannot be mistaken for the original pass.
pub(crate) struct StopPass {
    key: QueueKey,
    token: CancellationToken,
    next_offer: AtomicU64,
}
impl StopPass {
    pub(crate) fn cancelled(&self) -> bool {
        self.token.is_cancelled()
    }
    pub(crate) fn next_offer(&self) -> Option<u64> {
        self.next_offer
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |n| n.checked_add(1))
            .ok()
    }
}

/// The queue; shared by the handle, the timers and the workers.
#[derive(Default)]
pub struct KeyedQueue {
    inner: Mutex<Inner>,
    notify: Notify,
}

impl std::fmt::Debug for KeyedQueue {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("KeyedQueue")
    }
}

impl KeyedQueue {
    fn inner(&self) -> MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// An event: `key` is due at `due`, or earlier if already queued earlier.
    pub fn push(&self, key: QueueKey, due: Instant) {
        {
            let mut inner = self.inner();
            let at = inner.events.entry(key).or_insert(due);
            *at = (*at).min(due);
        }
        self.notify.notify_waiters();
    }

    /// A resync or drift tick: due at `now`, but never before the key's backoff floor, which
    /// a failing attempt may still set after this push.
    pub fn push_resync(&self, key: QueueKey, now: Instant) {
        {
            let mut inner = self.inner();
            let at = inner.resyncs.entry(key).or_insert(now);
            *at = (*at).min(now);
        }
        self.notify.notify_waiters();
    }

    /// The next due key not already leased; waits until one is due. `None` once closed.
    pub async fn next(&self) -> Option<Lease> {
        loop {
            let notified = self.notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            let wait = {
                let mut inner = self.inner();
                if inner.closed {
                    return None;
                }
                let now = Instant::now();
                let candidate = inner
                    .events
                    .keys()
                    .chain(inner.resyncs.keys())
                    .filter(|k| !inner.running.contains(k) && !inner.reserved.contains_key(k))
                    .filter_map(|k| inner.due(k).map(|at| (*k, at)))
                    .min_by_key(|(_, at)| *at);
                match candidate {
                    Some((key, at)) if at <= now => return Some(inner.lease(key)),
                    Some((_, at)) => Some(at),
                    None => None,
                }
            };
            match wait {
                Some(at) => {
                    tokio::select! {
                        () = tokio::time::sleep_until(at) => {}
                        () = &mut notified => {}
                    }
                }
                None => notified.await,
            }
        }
    }

    /// Leases `key` ahead of the pool, due or not: waits until no pass of it is running, while
    /// the pool leaves it alone. Its queued entries are taken with it. `None` once closed.
    pub async fn lease_now(&self, key: QueueKey) -> Option<Lease> {
        *self.inner().reserved.entry(key).or_insert(0) += 1;
        let _reservation = Reservation { queue: self, key };
        loop {
            let notified = self.notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            {
                let mut inner = self.inner();
                if inner.closed {
                    return None;
                }
                if !inner.running.contains(&key) {
                    return Some(inner.lease(key));
                }
            }
            notified.await;
        }
    }

    /// Cancels the pass of `key` in flight, if any (a stop, STP-006).
    pub fn cancel(&self, key: QueueKey) {
        if let Some(t) = self.inner().tokens.get(&key) {
            t.cancel();
        }
    }

    /// The cancel token of `lease`'s pass.
    pub fn token(&self, lease: &Lease) -> CancellationToken {
        self.inner()
            .tokens
            .get(&lease.key)
            .cloned()
            .unwrap_or_default()
    }

    pub(crate) fn stop_pass(&self, lease: &Lease) -> Option<Arc<StopPass>> {
        self.inner().stop_passes.get(&lease.key).cloned()
    }

    /// Serialized with cancel/finish of this exact lease. Cancellation before
    /// transfer refuses; after transfer the service owns the restrictive call.
    pub(crate) fn transfer_stop(
        &self,
        pass: &Arc<StopPass>,
        serial: u64,
        offer: &AtomicU8,
    ) -> bool {
        let inner = self.inner();
        !inner.closed
            && serial < pass.next_offer.load(Ordering::Acquire)
            && !pass.cancelled()
            && inner
                .stop_passes
                .get(&pass.key)
                .is_some_and(|current| Arc::ptr_eq(current, pass))
            && offer
                .compare_exchange(0, 2, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
    }

    /// The worker is done with `lease`; with `retry_at`, the key comes back then and resync
    /// pushes wait for it; without, its backoff floor is cleared.
    pub fn finish(&self, lease: Lease, retry_at: Option<Instant>) {
        {
            let mut inner = self.inner();
            inner.running.remove(&lease.key);
            inner.tokens.remove(&lease.key);
            inner.stop_passes.remove(&lease.key);
            match retry_at {
                Some(at) => {
                    inner.not_before.insert(lease.key, at);
                    inner.resyncs.entry(lease.key).or_insert(at);
                }
                None => {
                    inner.not_before.remove(&lease.key);
                }
            }
        }
        self.notify.notify_waiters();
    }

    /// Wakes every worker; `next` returns `None` from now on.
    pub fn close(&self) {
        self.inner().closed = true;
        self.notify.notify_waiters();
    }

    /// Keys waiting (not leased), for tests.
    pub fn queued(&self) -> usize {
        let inner = self.inner();
        inner
            .events
            .keys()
            .chain(inner.resyncs.keys())
            .collect::<HashSet<_>>()
            .len()
    }
}
