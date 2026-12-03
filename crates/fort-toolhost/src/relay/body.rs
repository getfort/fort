//! Bodies: the bounded request read (step 5) and the metered response passthrough (§3.8).

use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::{Context, Poll};
use std::time::Duration;

use http_body_util::combinators::UnsyncBoxBody;
use http_body_util::{BodyExt, Empty, Full, LengthLimitError, Limited, StreamBody};
use hyper::body::{Body, Bytes, Frame, SizeHint};
use tokio::sync::mpsc;
use tokio::time::{Instant, Sleep};
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;

/// Any error a body can carry.
pub(crate) type BoxError = Box<dyn std::error::Error + Send + Sync>;

/// Every body the relay answers with.
pub(crate) type RelayBody = UnsyncBoxBody<Bytes, BoxError>;

pub(crate) fn empty() -> RelayBody {
    Empty::new().map_err(|e| match e {}).boxed_unsync()
}

pub(crate) fn full(b: impl Into<Bytes>) -> RelayBody {
    Full::new(b.into()).map_err(|e| match e {}).boxed_unsync()
}

/// Why the request body could not be read.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum BodyError {
    /// Over the limit (413).
    TooLarge,
    /// Not complete within the read timeout (408, no body).
    Timeout,
    /// The client broke off (400).
    Read,
}

/// Reads the whole body, refusing a `Content-Length` over `ceiling` before reading and a body
/// past it as soon as byte `ceiling + 1` arrives, without waiting for its end.
pub(crate) async fn read_limited<B>(
    body: B,
    content_length: Option<u64>,
    ceiling: u64,
    timeout: Duration,
) -> Result<Bytes, BodyError>
where
    B: Body<Data = Bytes>,
    B::Error: Into<BoxError>,
{
    if content_length.is_some_and(|n| n > ceiling) {
        return Err(BodyError::TooLarge);
    }
    let limited = Limited::new(body, usize::try_from(ceiling).unwrap_or(usize::MAX));
    match tokio::time::timeout(timeout, limited.collect()).await {
        Err(_) => Err(BodyError::Timeout),
        Ok(Err(e)) if e.downcast_ref::<LengthLimitError>().is_some() => Err(BodyError::TooLarge),
        Ok(Err(_)) => Err(BodyError::Read),
        Ok(Ok(c)) => Ok(c.to_bytes()),
    }
}

/// The relay cut the stream (byte cap, idle or total timeout).
#[derive(Debug)]
pub(crate) struct Cut;

impl std::fmt::Display for Cut {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("relay cut the response")
    }
}

impl std::error::Error for Cut {}

/// The status recorded for a stream the relay cut or the upstream broke.
pub(crate) const CUT_STATUS: u16 = 599;

/// Called once with the status to record and the bytes sent.
pub(crate) type OnDone = Box<dyn FnOnce(u16, u64) + Send>;

/// The limits on one response.
#[derive(Clone, Copy)]
pub(crate) struct Limits {
    /// No bytes for this long closes the stream (SSE only).
    pub idle: Option<Duration>,
    /// The whole response's time cap.
    pub total: Duration,
    /// The byte cap (non-SSE only).
    pub max_bytes: Option<u64>,
}

/// The response passthrough: frames go through unchanged as they arrive. It enforces the limits
/// and calls `on_done` exactly once: at the end, on an error or cut (599), or when dropped because
/// the client went away.
pub(crate) struct Metered<B> {
    inner: B,
    status: u16,
    bytes: u64,
    idle_for: Option<Duration>,
    idle: Pin<Box<Sleep>>,
    total: Pin<Box<Sleep>>,
    max_bytes: Option<u64>,
    on_done: Option<OnDone>,
}

impl<B> Metered<B> {
    pub fn new(inner: B, status: u16, limits: Limits, on_done: OnDone) -> Self {
        let now = Instant::now();
        let idle_for = limits.idle;
        Self {
            inner,
            status,
            bytes: 0,
            idle_for,
            idle: Box::pin(tokio::time::sleep_until(
                now + idle_for.unwrap_or(limits.total),
            )),
            total: Box::pin(tokio::time::sleep_until(now + limits.total)),
            max_bytes: limits.max_bytes,
            on_done: Some(on_done),
        }
    }

    fn finish(&mut self, status: u16) {
        if let Some(f) = self.on_done.take() {
            f(status, self.bytes);
        }
    }

    /// The client's body was dropped. A response the upstream already ended was delivered
    /// (hyper drops a body once its `content-length` is met, unpolled when that is 0), so it
    /// keeps its status; anything else is cut when `self` drops.
    fn client_gone(&mut self)
    where
        B: Body,
    {
        if self.inner.is_end_stream() {
            let status = self.status;
            self.finish(status);
        }
    }

    fn cut(&mut self) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
        self.finish(CUT_STATUS);
        Poll::Ready(Some(Err(Box::new(Cut))))
    }
}

impl<B> Body for Metered<B>
where
    B: Body<Data = Bytes> + Unpin,
    B::Error: Into<BoxError>,
{
    type Data = Bytes;
    type Error = BoxError;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
        let this = self.get_mut();
        if this.on_done.is_none() {
            return Poll::Ready(None);
        }
        // The total cap holds even while frames are ready (a slow reader never extends it).
        if this.total.as_mut().poll(cx).is_ready() {
            return this.cut();
        }
        match Pin::new(&mut this.inner).poll_frame(cx) {
            Poll::Ready(Some(Ok(frame))) => {
                if let Some(data) = frame.data_ref() {
                    this.bytes = this.bytes.saturating_add(data.len() as u64);
                    if this.max_bytes.is_some_and(|max| this.bytes > max) {
                        return this.cut();
                    }
                    if let Some(d) = this.idle_for {
                        this.idle.as_mut().reset(Instant::now() + d);
                    }
                }
                Poll::Ready(Some(Ok(frame)))
            }
            Poll::Ready(Some(Err(_))) => this.cut(),
            Poll::Ready(None) => {
                let status = this.status;
                this.finish(status);
                Poll::Ready(None)
            }
            Poll::Pending => {
                if this.idle_for.is_some() && this.idle.as_mut().poll(cx).is_ready() {
                    return this.cut();
                }
                Poll::Pending
            }
        }
    }

    fn is_end_stream(&self) -> bool {
        self.on_done.is_none() || self.inner.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
}

impl<B> Drop for Metered<B> {
    fn drop(&mut self) {
        // Dropped before the end (the client went away, or shutdown cut it): incomplete, 599,
        // with the bytes sent so far.
        self.finish(CUT_STATUS);
    }
}

/// A frame on its way to the client.
type Item = Result<Frame<Bytes>, BoxError>;

/// The client's side of [`pump`]. A stream the pump cut ends in an error, never cleanly, so
/// hyper resets it rather than closing a truncated response well-framed.
struct Rx {
    rx: mpsc::Receiver<Item>,
    cut: Arc<AtomicBool>,
}

impl futures_core::Stream for Rx {
    type Item = Item;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Item>> {
        match self.rx.poll_recv(cx) {
            Poll::Ready(None) if self.cut.swap(false, Ordering::AcqRel) => {
                Poll::Ready(Some(Err(Box::new(Cut))))
            }
            other => other,
        }
    }
}

/// The response body the client reads. A task on `pumps` owns the upstream body
/// ([`Metered`]) and hands frames over one at a time, so its deadline holds even when the client
/// stops reading and hyper stops polling: past the total cap the task cuts the stream, records
/// 599 and releases the upstream connection, the permits and the ledger slot. When the client's
/// body is dropped (the client went away, or shutdown cut the connection) the task ends at once
/// and records too, so waiting on `pumps` waits for every result. A stop of the agent (`stop`)
/// cuts it the same way as the total cap, in either wait: for the next frame, or handing one to a
/// client that is not reading.
pub(crate) fn pump<B>(
    pumps: &TaskTracker,
    inner: B,
    status: u16,
    limits: Limits,
    on_done: OnDone,
    stop: CancellationToken,
) -> RelayBody
where
    B: Body<Data = Bytes> + Send + Unpin + 'static,
    B::Error: Into<BoxError>,
{
    let (tx, rx) = mpsc::channel::<Item>(1);
    let cut = Arc::new(AtomicBool::new(false));
    let late = cut.clone();
    let deadline = Instant::now() + limits.total;
    let mut m = Metered::new(inner, status, limits, on_done);
    pumps.spawn(async move {
        loop {
            let next = tokio::select! {
                // A stop goes first, so a stream with frames always ready is still cut. Then the
                // upstream's end, so a finished response is never taken for a client that went
                // away.
                biased;
                () = stop.cancelled() => Step::Late,
                f = m.frame() => Step::Frame(f),
                () = tx.closed() => Step::Gone,
                () = tokio::time::sleep_until(deadline) => Step::Late,
            };
            let frame = match next {
                // `Metered` records as it ends, or as it drops when cut short.
                Step::Frame(None) => return,
                Step::Gone => return m.client_gone(),
                Step::Late => return cut_late(&mut m, &late),
                Step::Frame(Some(f)) => f,
            };
            let last = frame.is_err();
            let sent = tokio::select! {
                biased;
                () = stop.cancelled() => return cut_late(&mut m, &late),
                sent = tx.send(frame) => sent.is_ok(),
                () = tokio::time::sleep_until(deadline) => return cut_late(&mut m, &late),
            };
            if !sent || last {
                return;
            }
        }
    });
    StreamBody::new(Rx { rx, cut }).boxed_unsync()
}

/// The total cap passed or the agent was stopped: 599, and the client's stream ends in an error.
fn cut_late<B>(m: &mut Metered<B>, cut: &AtomicBool) {
    cut.store(true, Ordering::Release);
    m.finish(CUT_STATUS);
}

/// What the pump waits for next.
enum Step {
    Frame(Option<Item>),
    Gone,
    Late,
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use http_body_util::StreamBody;
    use tokio::sync::mpsc;
    use tokio_stream_shim::Rx;

    use super::*;

    /// A body fed by a channel, so a test can stall it.
    mod tokio_stream_shim {
        use super::*;

        pub(crate) struct Rx(pub mpsc::Receiver<Result<Frame<Bytes>, BoxError>>);

        impl futures_core::Stream for Rx {
            type Item = Result<Frame<Bytes>, BoxError>;
            fn poll_next(
                mut self: Pin<&mut Self>,
                cx: &mut Context<'_>,
            ) -> Poll<Option<Self::Item>> {
                self.0.poll_recv(cx)
            }
        }
    }

    fn channel() -> (mpsc::Sender<Result<Frame<Bytes>, BoxError>>, StreamBody<Rx>) {
        let (tx, rx) = mpsc::channel(8);
        (tx, StreamBody::new(Rx(rx)))
    }

    #[tokio::test]
    async fn body_limits() {
        let ok = read_limited(
            Full::new(Bytes::from_static(b"abc")),
            Some(3),
            3,
            Duration::from_secs(1),
        );
        assert_eq!(ok.await.unwrap(), Bytes::from_static(b"abc"));
        let cl = read_limited(Full::new(Bytes::new()), Some(4), 3, Duration::from_secs(1));
        assert_eq!(cl.await, Err(BodyError::TooLarge));
        let over = read_limited(
            Full::new(Bytes::from_static(b"abcd")),
            None,
            3,
            Duration::from_secs(1),
        );
        assert_eq!(over.await, Err(BodyError::TooLarge));
    }

    // The first byte past the ceiling answers 413 at once, though the sender then stalls.
    #[tokio::test]
    async fn body_excess_byte_rejects_before_eof() {
        let (tx, body) = channel();
        tx.send(Ok(Frame::data(Bytes::from_static(b"abcd"))))
            .await
            .unwrap();
        let got = read_limited(body, None, 3, Duration::from_secs(30));
        let got = tokio::time::timeout(Duration::from_secs(5), got)
            .await
            .unwrap();
        assert_eq!(got, Err(BodyError::TooLarge));
        drop(tx);
    }

    #[tokio::test(start_paused = true)]
    async fn body_read_timeout() {
        let (tx, body) = channel();
        let got = read_limited(body, None, 3, Duration::from_secs(10)).await;
        assert_eq!(got, Err(BodyError::Timeout));
        drop(tx);
    }

    type Seen = Arc<Mutex<Vec<(u16, u64)>>>;

    fn recorder() -> (Seen, OnDone) {
        let seen = Arc::new(Mutex::new(Vec::new()));
        let s = seen.clone();
        (seen, Box::new(move |st, n| s.lock().unwrap().push((st, n))))
    }

    #[tokio::test]
    async fn metered_records_once() {
        let (seen, done) = recorder();
        let limits = Limits {
            idle: None,
            total: Duration::from_secs(5),
            max_bytes: Some(10),
        };
        let m = Metered::new(Full::new(Bytes::from_static(b"hello")), 200, limits, done);
        assert_eq!(
            m.collect().await.unwrap().to_bytes(),
            Bytes::from_static(b"hello")
        );
        assert_eq!(*seen.lock().unwrap(), vec![(200, 5)]);
        let (seen, done) = recorder();
        let limits = Limits {
            idle: None,
            total: Duration::from_secs(5),
            max_bytes: Some(3),
        };
        let m = Metered::new(Full::new(Bytes::from_static(b"hello")), 200, limits, done);
        assert!(m.collect().await.is_err());
        assert_eq!(*seen.lock().unwrap(), vec![(CUT_STATUS, 5)]);
    }

    // An expired total cap cuts the stream though data is ready.
    #[tokio::test(start_paused = true)]
    async fn metered_total_cap_with_ready_data() {
        let (seen, done) = recorder();
        let limits = Limits {
            idle: None,
            total: Duration::from_secs(1),
            max_bytes: None,
        };
        let mut m = Metered::new(Full::new(Bytes::from_static(b"ready")), 200, limits, done);
        tokio::time::sleep(Duration::from_secs(2)).await;
        assert!(m.frame().await.unwrap().is_err());
        assert_eq!(*seen.lock().unwrap(), vec![(CUT_STATUS, 0)]);
    }

    #[tokio::test(start_paused = true)]
    async fn metered_idle_cuts_and_drop_records() {
        let (seen, done) = recorder();
        let (tx, body) = channel();
        let limits = Limits {
            idle: Some(Duration::from_mins(5)),
            total: Duration::from_mins(10),
            max_bytes: None,
        };
        let mut m = Metered::new(body, 200, limits, done);
        tx.send(Ok(Frame::data(Bytes::from_static(b"data: 1\n\n"))))
            .await
            .unwrap();
        assert!(m.frame().await.unwrap().is_ok());
        assert!(
            m.frame().await.unwrap().is_err(),
            "300 s idle cuts the stream"
        );
        assert_eq!(*seen.lock().unwrap(), vec![(CUT_STATUS, 9)]);
        let (seen, done) = recorder();
        let limits = Limits {
            idle: None,
            total: Duration::from_secs(5),
            max_bytes: None,
        };
        drop(Metered::new(Empty::<Bytes>::new(), 200, limits, done));
        assert_eq!(*seen.lock().unwrap(), vec![(CUT_STATUS, 0)]);
        drop(tx);
    }
}
