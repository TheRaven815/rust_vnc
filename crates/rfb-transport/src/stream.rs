//! Type-erased async stream abstraction (`IoStream` / `BoxedStream`) ready for
//! transparent wrapping with TLS (`tokio-rustls`) or AES-GCM record layers.

use std::fmt;
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

/// Blanket trait for any bidirectional async byte stream usable by RFB transport & crypto layers.
pub trait IoStream: AsyncRead + AsyncWrite + Unpin + Send {}

impl<T> IoStream for T where T: AsyncRead + AsyncWrite + Unpin + Send {}

/// Type-erased [`IoStream`] wrapper allowing in-place protocol upgrades (TCP -> TLS / AES-GCM).
pub struct BoxedStream {
    inner: Box<dyn IoStream>,
    label: &'static str,
}

impl BoxedStream {
    /// Wraps any [`IoStream`] inside a [`BoxedStream`] with a diagnostic label (e.g. `"tcp"`).
    #[must_use]
    pub fn new<S: IoStream + 'static>(stream: S, label: &'static str) -> Self {
        Self {
            inner: Box::new(stream),
            label,
        }
    }

    /// Returns the diagnostic transport label for this stream layer.
    #[must_use]
    pub const fn label(&self) -> &'static str {
        self.label
    }
}

impl fmt::Debug for BoxedStream {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BoxedStream")
            .field("label", &self.label)
            .finish_non_exhaustive()
    }
}

impl AsyncRead for BoxedStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(self.inner.as_mut()).poll_read(cx, buf)
    }
}

impl AsyncWrite for BoxedStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(self.inner.as_mut()).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(self.inner.as_mut()).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(self.inner.as_mut()).poll_shutdown(cx)
    }
}
