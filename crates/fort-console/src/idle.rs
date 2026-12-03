//! A connection's idle clock (#190 review): the listener closes a connection that has had no
//! request in flight for `Limits::idle_timeout`, counted from the connect. It bounds what
//! hyper's own timers leave open: the HTTP/2 preface and SETTINGS wait after TLS chose `h2`,
//! and an HTTP/2 peer that answers pings but sends nothing. A response still streaming its body
//! (an API watch) is in flight, so it is never cut.

use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::task::{Context, Poll};
use std::time::Duration;

use hyper::body::{Body as HttpBody, Bytes, Frame, SizeHint};
use tokio::time::Instant;
use tonic::body::Body;

/// Requests in flight on one connection and when the last one ended.
pub(crate) struct Activity {
    inflight: AtomicUsize,
    last: Mutex<Instant>,
}

impl Activity {
    pub(crate) fn new() -> Arc<Self> {
        Arc::new(Self {
            inflight: AtomicUsize::new(0),
            last: Mutex::new(Instant::now()),
        })
    }

    /// A request starts; it ends when the returned guard drops (with its response body).
    pub(crate) fn begin(self: &Arc<Self>) -> InFlight {
        self.inflight.fetch_add(1, Ordering::SeqCst);
        InFlight(self.clone())
    }

    /// Resolves once nothing has been in flight for `timeout`.
    pub(crate) async fn idle(&self, timeout: Duration) {
        loop {
            let last = *self.last.lock().unwrap_or_else(PoisonError::into_inner);
            let busy = self.inflight.load(Ordering::SeqCst) > 0;
            if !busy && last.elapsed() >= timeout {
                return;
            }
            let wait = if busy {
                timeout
            } else {
                timeout.saturating_sub(last.elapsed())
            };
            tokio::time::sleep(wait).await;
        }
    }
}

/// One request in flight.
pub(crate) struct InFlight(Arc<Activity>);

impl Drop for InFlight {
    fn drop(&mut self) {
        *self.0.last.lock().unwrap_or_else(PoisonError::into_inner) = Instant::now();
        self.0.inflight.fetch_sub(1, Ordering::SeqCst);
    }
}

/// `body`, holding `guard` until it is finished or dropped.
pub(crate) fn tracked(body: Body, guard: InFlight) -> Body {
    Body::new(Tracked {
        inner: body,
        _guard: guard,
    })
}

struct Tracked {
    inner: Body,
    _guard: InFlight,
}

impl HttpBody for Tracked {
    type Data = Bytes;
    type Error = tonic::Status;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, tonic::Status>>> {
        Pin::new(&mut self.inner).poll_frame(cx)
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(start_paused = true)]
    async fn idle_waits_for_requests_in_flight() {
        let timeout = Duration::from_secs(30);
        let a = Activity::new();
        let t0 = Instant::now();
        a.idle(timeout).await;
        assert_eq!(t0.elapsed(), timeout, "idle from the connect");

        // A request in flight for longer than the timeout is not idle; its end restarts the clock.
        let guard = a.begin();
        let end = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_secs(100)).await;
            drop(guard);
        });
        let t1 = Instant::now();
        a.idle(timeout).await;
        assert!(
            t1.elapsed() >= Duration::from_secs(130),
            "{:?}",
            t1.elapsed()
        );
        assert!(end.is_finished());
    }
}
