//! `Ticked` (OPS-012): the accept beat re-arms with no traffic, stops when nobody polls the
//! stream, and changes nothing the stream yields.

use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use fort_core::time::{MonotonicInstant, TimestampMs};
use fort_core::{Clock, Heartbeat};
use futures_core::Stream;

use super::{ServerBeats, Ticked};

/// Reads tokio's (paused) clock, so the beat's age moves with the test's sleeps.
pub(crate) struct TokioClock(tokio::time::Instant);

impl TokioClock {
    pub(crate) fn new() -> Self {
        Self(tokio::time::Instant::now())
    }
}

impl Clock for TokioClock {
    fn now(&self) -> TimestampMs {
        TimestampMs(0)
    }
    fn monotonic(&self) -> MonotonicInstant {
        MonotonicInstant(u64::try_from(self.0.elapsed().as_nanos()).unwrap())
    }
}

fn beat() -> Heartbeat {
    Heartbeat::with_clock(Arc::new(TokioClock::new()), false)
}

/// A stream with nothing to yield, ever.
struct Idle;

impl Stream for Idle {
    type Item = Result<u8, String>;
    fn poll_next(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        Poll::Pending
    }
}

/// A stream of fixed items.
struct Items(Vec<Option<Result<u8, String>>>);

impl Stream for Items {
    type Item = Result<u8, String>;
    fn poll_next(mut self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        Poll::Ready(if self.0.is_empty() {
            None
        } else {
            self.0.remove(0)
        })
    }
}

const SEC: Duration = Duration::from_secs(1);

#[tokio::test(start_paused = true)]
async fn heartbeat_ticked_stream_rearms_without_traffic() {
    // A real task drives the wrapped stream, as the server's accept loop does; the inner
    // stream is always pending and nobody connects. The beat stays fresh over a minute.
    let accept = beat();
    let mut stream = Ticked::new(Idle, accept.clone(), 5 * SEC);
    let driver = tokio::spawn(async move {
        std::future::poll_fn(|cx| Pin::new(&mut stream).poll_next(cx)).await
    });
    for _ in 0..12 {
        tokio::time::sleep(5 * SEC).await;
        assert!(accept.age() <= 6 * SEC, "{:?}", accept.age());
    }
    driver.abort();
}

#[tokio::test(start_paused = true)]
async fn heartbeat_ticked_stream_not_polled() {
    // The stream exists but nobody polls it (a stalled accept loop): the beat goes stale while a
    // sibling task and the rest of the process carry on.
    let accept = beat();
    let mut stream = Ticked::new(Idle, accept.clone(), 5 * SEC);
    let first = std::future::poll_fn(|cx| Poll::Ready(Pin::new(&mut stream).poll_next(cx))).await;
    assert!(first.is_pending());
    let other = ServerBeats::fresh();
    for _ in 0..12 {
        tokio::time::sleep(5 * SEC).await;
        other.requests.tick();
    }
    assert!(accept.age() >= 60 * SEC, "{:?}", accept.age());
    assert_eq!(other.requests.age(), Duration::ZERO);
}

#[tokio::test(start_paused = true)]
async fn heartbeat_ticked_stream_yields_inner_items() {
    let items = vec![
        Some(Ok(1)),
        Some(Err("accept failed".to_owned())),
        Some(Ok(3)),
    ];
    let mut stream = Ticked::new(Items(items), beat(), 5 * SEC);
    let mut got = Vec::new();
    while let Some(item) = std::future::poll_fn(|cx| Pin::new(&mut stream).poll_next(cx)).await {
        got.push(item);
    }
    assert_eq!(got, [Ok(1), Err("accept failed".to_owned()), Ok(3)]);
}
