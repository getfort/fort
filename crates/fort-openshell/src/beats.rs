//! Progress signals of the served parts, for the watchdog (OPS-012, M08i3).
//!
//! A part served by tonic has two ways to stall that must not hide each other, so it has two
//! beats: `accept` is ticked only by [`Ticked`], which wraps the server's incoming-connection
//! stream and polls a timer inside the accept loop's own poll, so a tick means the accept loop
//! was scheduled and ran (no fake connection, no audit noise), and a stalled loop stops
//! ticking; `requests` is an on-demand beat held by the handlers' work guards, stale when
//! requests are in flight and none finishes.

use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

use fort_core::Heartbeat;
use futures_core::Stream;
use tokio::time::{Interval, MissedTickBehavior};

/// How often an idle accept loop ticks its beat.
pub(crate) const IDLE_TICK: Duration = Duration::from_secs(5);

/// The two beats of one served part. Clones share the beats.
#[derive(Clone, Debug)]
pub struct ServerBeats {
    /// The accept loop; ticked only by the `Ticked` accept stream. Stale until the server first polls.
    pub accept: Heartbeat,
    /// The handlers; fresh while idle, stale when work is in flight and none finishes.
    pub requests: Heartbeat,
}

impl ServerBeats {
    /// The beats of a part that has not started yet.
    pub fn fresh() -> Self {
        Self {
            accept: Heartbeat::ticking(),
            requests: Heartbeat::on_demand(),
        }
    }
}

/// An incoming-connection stream that also ticks `accept` every `every`, from inside the poll
/// the server's accept loop makes. It yields exactly what the inner stream yields, errors
/// included.
pub(crate) struct Ticked<I> {
    inner: I,
    accept: Heartbeat,
    every: Interval,
}

impl<I> Ticked<I> {
    /// Wraps `inner`; must be called inside the runtime (the timer is created here).
    pub(crate) fn new(inner: I, accept: Heartbeat, every: Duration) -> Self {
        let mut every = tokio::time::interval(every);
        every.set_missed_tick_behavior(MissedTickBehavior::Delay);
        Self {
            inner,
            accept,
            every,
        }
    }
}

impl<I: Stream + Unpin> Stream for Ticked<I> {
    type Item = I::Item;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        let this = &mut *self;
        // Poll the timer until it is `Pending`: tokio drops a timer's registration when
        // `poll_tick` returns `Ready`, so only a poll that ends in `Pending` re-arms the next
        // wake-up, and an idle server would otherwise sleep until a connection arrives.
        while this.every.poll_tick(cx).is_ready() {
            this.accept.tick();
        }
        Pin::new(&mut this.inner).poll_next(cx)
    }
}

#[cfg(test)]
#[path = "beats_tests.rs"]
pub(crate) mod tests;
