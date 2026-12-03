//! Before-parser byte admission for the finite startup-only HTTP connection.
use std::{
    io,
    pin::Pin,
    task::{Context, Poll},
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use zeroize::Zeroizing;
const WIRE: usize = 256 * 1024;
const REQUEST: usize = 1024;
pub(super) struct BudgetIo<T> {
    inner: T,
    scratch: Zeroizing<[u8; 8192]>,
    read: usize,
    written: usize,
}
impl<T> BudgetIo<T> {
    pub(super) fn new(inner: T) -> Self {
        Self {
            inner,
            scratch: Zeroizing::new([0; 8192]),
            read: 0,
            written: 0,
        }
    }
    fn remaining(&self) -> usize {
        WIRE.saturating_sub(self.read.saturating_add(self.written))
    }
}
fn exhausted() -> io::Error {
    io::Error::other("startup wire limit")
}
impl<T: AsyncRead + Unpin> AsyncRead for BudgetIo<T> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let cap = buf.remaining().min(8192).min(this.remaining());
        if cap == 0 {
            return Poll::Ready(Err(exhausted()));
        }
        let Some(scratch) = this.scratch.get_mut(..cap) else {
            return Poll::Ready(Err(exhausted()));
        };
        let mut temp = ReadBuf::new(scratch);
        match Pin::new(&mut this.inner).poll_read(cx, &mut temp) {
            Poll::Ready(Ok(())) => {
                this.read += temp.filled().len();
                buf.put_slice(temp.filled());
                Poll::Ready(Ok(()))
            }
            other => other,
        }
    }
}
impl<T: AsyncWrite + Unpin> AsyncWrite for BudgetIo<T> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let cap = buf
            .len()
            .min(this.remaining())
            .min(REQUEST.saturating_sub(this.written));
        if cap == 0 {
            return Poll::Ready(Err(exhausted()));
        }
        let Some(bytes) = buf.get(..cap) else {
            return Poll::Ready(Err(exhausted()));
        };
        let result = Pin::new(&mut this.inner).poll_write(cx, bytes);
        if let Poll::Ready(Ok(n)) = &result {
            this.written += *n;
        }
        result
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}
#[cfg(test)]
#[path = "startup_io/tests.rs"]
mod tests;
