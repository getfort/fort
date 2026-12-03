//! Body wrappers of the layer: [`read_first_frame`] buffers the first gRPC message within the
//! size limit (API-009), [`Prefixed`] re-chains it in front of the rest of the body while
//! checking every later frame's length, and [`Observed`] rewrites a framework status in the
//! trailers ([`super::normalize`]).

use std::future::poll_fn;
use std::pin::Pin;
use std::task::{Context, Poll};

use hyper::body::{Body as HttpBody, Bytes, Frame, SizeHint};
use tonic::codegen::http::HeaderMap;

use crate::error::ApiError;

/// The gRPC length prefix: one flag byte and a big-endian u32.
const PREFIX: usize = 5;

/// A boxed error for bodies.
pub type BoxError = Box<dyn std::error::Error + Send + Sync>;

/// The first message (prefix included), and whether the rest of the body is empty.
pub struct FirstFrame {
    /// The prefix and message bytes.
    pub bytes: Vec<u8>,
    /// Bytes read past the first message (a client stream's next frames).
    pub rest: Vec<u8>,
}

impl FirstFrame {
    /// The message without its prefix.
    pub fn message(&self) -> &[u8] {
        self.bytes.get(PREFIX..).unwrap_or_default()
    }
}

/// The message length announced by a 5-byte prefix; a compressed frame is refused (none is
/// negotiated).
fn announced(prefix: &[u8]) -> Result<usize, ApiError> {
    match prefix {
        [0, a, b, c, d] => {
            usize::try_from(u32::from_be_bytes([*a, *b, *c, *d])).map_err(|_| ApiError::TooLarge)
        }
        [_, ..] => Err(ApiError::invalid(
            "",
            "compressed messages are not accepted",
        )),
        [] => Err(ApiError::invalid("", "the request has no message")),
    }
}

/// Reads the first gRPC frame of `body`, refusing a length above `limit` before reading it.
pub async fn read_first_frame<B>(body: &mut B, limit: usize) -> Result<FirstFrame, ApiError>
where
    B: HttpBody<Data = Bytes> + Unpin,
{
    let mut buf: Vec<u8> = Vec::new();
    let mut need: Option<usize> = None;
    loop {
        if need.is_none() && buf.len() >= PREFIX {
            let len = announced(buf.get(..PREFIX).unwrap_or_default())?;
            if len > limit {
                return Err(ApiError::TooLarge);
            }
            need = Some(PREFIX + len);
        }
        if let Some(n) = need
            && buf.len() >= n
        {
            let rest = buf.split_off(n);
            return Ok(FirstFrame { bytes: buf, rest });
        }
        match poll_fn(|cx| Pin::new(&mut *body).poll_frame(cx)).await {
            Some(Ok(frame)) => {
                if let Ok(data) = frame.into_data() {
                    buf.extend_from_slice(&data);
                }
            }
            Some(Err(_)) => return Err(ApiError::invalid("", "the request body failed")),
            None if buf.is_empty() => {
                return Err(ApiError::invalid("", "the request has no message"));
            }
            None => return Err(ApiError::invalid("", "the request message is truncated")),
        }
    }
}

/// The first frame followed by the rest of the original body. Later frames' prefixes are
/// checked as they stream past: one over `limit` ends the body with an error.
pub struct Prefixed<B> {
    head: Option<Bytes>,
    rest: B,
    limit: usize,
    /// Bytes still owed to the current frame; `None` when the next byte starts a prefix.
    owed: usize,
    prefix: Vec<u8>,
}

impl<B> Prefixed<B> {
    /// The first frame, the bytes already read past it (checked like every later frame), then
    /// `rest`.
    pub fn new(first: FirstFrame, rest: B, limit: usize) -> Result<Self, ApiError> {
        let mut me = Self {
            head: None,
            rest,
            limit,
            owed: 0,
            prefix: Vec::new(),
        };
        me.scan(&first.rest)?;
        let mut head = first.bytes;
        head.extend_from_slice(&first.rest);
        me.head = (!head.is_empty()).then(|| Bytes::from(head));
        Ok(me)
    }

    /// Advances the frame scanner over `data`; `Err` when a frame is over the limit.
    fn scan(&mut self, mut data: &[u8]) -> Result<(), ApiError> {
        while !data.is_empty() {
            if self.owed > 0 {
                let take = self.owed.min(data.len());
                self.owed -= take;
                data = data.get(take..).unwrap_or_default();
                continue;
            }
            let take = (PREFIX - self.prefix.len()).min(data.len());
            self.prefix
                .extend_from_slice(data.get(..take).unwrap_or_default());
            data = data.get(take..).unwrap_or_default();
            if self.prefix.len() == PREFIX {
                let len = announced(&self.prefix)?;
                if len > self.limit {
                    return Err(ApiError::TooLarge);
                }
                self.owed = len;
                self.prefix.clear();
            }
        }
        Ok(())
    }
}

impl<B> HttpBody for Prefixed<B>
where
    B: HttpBody<Data = Bytes> + Unpin,
    B::Error: Into<BoxError>,
{
    type Data = Bytes;
    type Error = BoxError;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
        if let Some(head) = self.head.take() {
            return Poll::Ready(Some(Ok(Frame::data(head))));
        }
        match Pin::new(&mut self.rest).poll_frame(cx) {
            Poll::Ready(Some(Ok(frame))) => {
                if let Some(data) = frame.data_ref() {
                    let data = data.clone();
                    if let Err(e) = self.scan(&data) {
                        // A `Status` with details, which tonic's decoder passes to the handler
                        // as it is (API-009).
                        return Poll::Ready(Some(Err(Box::new(tonic::Status::from(e)))));
                    }
                }
                Poll::Ready(Some(Ok(frame)))
            }
            Poll::Ready(Some(Err(e))) => Poll::Ready(Some(Err(e.into()))),
            Poll::Ready(None) => Poll::Ready(None),
            Poll::Pending => Poll::Pending,
        }
    }

    fn is_end_stream(&self) -> bool {
        self.head.is_none() && self.rest.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        SizeHint::default()
    }
}

/// A response body whose trailers go through `rewrite` (status normalisation, metrics).
pub struct Observed<B> {
    inner: B,
    rewrite: Option<Rewrite>,
}

/// What [`Observed`] applies to the trailers.
type Rewrite = Box<dyn FnOnce(&mut HeaderMap) + Send>;

impl<B> Observed<B> {
    /// `inner`, with `rewrite` applied to its trailers.
    pub fn new(inner: B, rewrite: impl FnOnce(&mut HeaderMap) + Send + 'static) -> Self {
        Self {
            inner,
            rewrite: Some(Box::new(rewrite)),
        }
    }
}

impl<B> HttpBody for Observed<B>
where
    B: HttpBody<Data = Bytes> + Unpin,
{
    type Data = Bytes;
    type Error = B::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, B::Error>>> {
        match Pin::new(&mut self.inner).poll_frame(cx) {
            Poll::Ready(Some(Ok(frame))) => match frame.into_trailers() {
                Ok(mut trailers) => {
                    if let Some(rewrite) = self.rewrite.take() {
                        rewrite(&mut trailers);
                    }
                    Poll::Ready(Some(Ok(Frame::trailers(trailers))))
                }
                Err(frame) => Poll::Ready(Some(Ok(frame))),
            },
            other => other,
        }
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
}
/// A streaming response body cut at a client deadline (`DeadlineLayer`): when the timer fires
/// before the stream ends, it ends with trailers carrying `DEADLINE_EXCEEDED` and its
/// `ErrorDetail` (API-005), and `on_cut` runs once (the request metric).
pub struct Deadlined<B> {
    inner: B,
    sleep: Pin<Box<tokio::time::Sleep>>,
    done: bool,
    on_cut: Option<Box<dyn FnOnce() + Send>>,
}

impl<B> Deadlined<B> {
    /// `inner`, ended after `left`.
    pub fn new(inner: B, left: std::time::Duration, on_cut: Box<dyn FnOnce() + Send>) -> Self {
        Self {
            inner,
            sleep: Box::pin(tokio::time::sleep(left)),
            done: false,
            on_cut: Some(on_cut),
        }
    }
}

impl<B> HttpBody for Deadlined<B>
where
    B: HttpBody<Data = Bytes> + Unpin,
    B::Error: Into<BoxError>,
{
    type Data = Bytes;
    type Error = BoxError;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
        if self.done {
            return Poll::Ready(None);
        }
        // The deadline first: a body that is always ready must not outrun it.
        if self.sleep.as_mut().poll(cx).is_ready() {
            return self.cut();
        }
        match Pin::new(&mut self.inner).poll_frame(cx) {
            Poll::Ready(Some(Ok(f))) => {
                self.done = f.is_trailers();
                return Poll::Ready(Some(Ok(f)));
            }
            Poll::Ready(Some(Err(e))) => return Poll::Ready(Some(Err(e.into()))),
            Poll::Ready(None) => {
                self.done = true;
                return Poll::Ready(None);
            }
            Poll::Pending => {}
        }
        Poll::Pending
    }
}

impl<B> Deadlined<B> {
    /// Ends the stream with the deadline's trailers.
    fn cut(&mut self) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
        self.done = true;
        if let Some(f) = self.on_cut.take() {
            f();
        }
        let mut trailers = HeaderMap::new();
        if tonic::Status::from(ApiError::DeadlineExceeded)
            .add_header(&mut trailers)
            .is_err()
        {
            return Poll::Ready(Some(Err("deadline trailers".into())));
        }
        Poll::Ready(Some(Ok(Frame::trailers(trailers))))
    }
}
