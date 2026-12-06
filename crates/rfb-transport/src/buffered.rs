//! Buffered RFB stream reader/writer with timeout enforcement and memory-cap protection.

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::{Buf, Bytes};
use rfb_core::RfbError;
use tokio::io::{
    AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader, BufWriter, ReadBuf,
};
use tokio::time::timeout;

use crate::stream::BoxedStream;

/// Default read/write buffer size (64 KiB) for RFB framebuffer traffic.
pub const DEFAULT_IO_BUFFER_SIZE: usize = 64 * 1024;

/// Buffered bidirectional RFB stream wrapping a [`BoxedStream`].
#[derive(Debug)]
pub struct BufferedStream {
    inner: BufReader<BufWriter<BoxedStream>>,
    read_timeout: Option<Duration>,
    write_timeout: Option<Duration>,
}

impl BufferedStream {
    /// Wraps a [`BoxedStream`] with default 64 KiB read/write buffers.
    #[must_use]
    pub fn new(stream: BoxedStream) -> Self {
        Self::with_capacity(stream, DEFAULT_IO_BUFFER_SIZE, DEFAULT_IO_BUFFER_SIZE)
    }

    /// Wraps a [`BoxedStream`] with explicit read/write buffer capacities.
    #[must_use]
    pub fn with_capacity(stream: BoxedStream, read_cap: usize, write_cap: usize) -> Self {
        let writer = BufWriter::with_capacity(write_cap, stream);
        Self {
            inner: BufReader::with_capacity(read_cap, writer),
            read_timeout: None,
            write_timeout: None,
        }
    }

    /// Sets optional per-operation read and write timeouts.
    #[must_use]
    pub const fn with_timeouts(
        mut self,
        read_timeout: Option<Duration>,
        write_timeout: Option<Duration>,
    ) -> Self {
        self.read_timeout = read_timeout;
        self.write_timeout = write_timeout;
        self
    }

    /// Updates the read timeout (e.g., shorter during handshake, longer/none during idle viewing).
    pub fn set_read_timeout(&mut self, read_timeout: Option<Duration>) {
        self.read_timeout = read_timeout;
    }

    /// Updates the write timeout.
    pub fn set_write_timeout(&mut self, write_timeout: Option<Duration>) {
        self.write_timeout = write_timeout;
    }

    /// Flushes any pending writes and unwraps the underlying [`BoxedStream`], preserving
    /// any already-buffered unread bytes so pipelined TLS (`VeNCrypt`) or `AES-EAX` (`RA2`/`RA256`)
    /// handshakes never lose bytes.
    pub async fn into_inner_flushed(mut self) -> Result<BoxedStream, RfbError> {
        self.flush().await?;
        let buf = self.inner.buffer();
        let leftover = if buf.is_empty() {
            None
        } else {
            Some(Bytes::copy_from_slice(buf))
        };
        let inner = self.inner.into_inner().into_inner();
        match leftover {
            Some(prefix) => Ok(BoxedStream::new(
                PrefixedStream { prefix, inner },
                "prefixed",
            )),
            None => Ok(inner),
        }
    }

    /// Reads an exact number of bytes into `buf`, enforcing `read_timeout` if configured.
    pub async fn read_exact(&mut self, buf: &mut [u8]) -> Result<(), RfbError> {
        match self.read_timeout {
            Some(dur) => {
                timeout(dur, self.inner.read_exact(buf))
                    .await
                    .map_err(|_| RfbError::Timeout)?
                    .map_err(RfbError::Io)?;
            }
            None => {
                self.inner.read_exact(buf).await.map_err(RfbError::Io)?;
            }
        }
        Ok(())
    }

    /// Reads a single `u8`.
    pub async fn read_u8(&mut self) -> Result<u8, RfbError> {
        let mut b = [0u8; 1];
        self.read_exact(&mut b).await?;
        Ok(b[0])
    }

    /// Reads a big-endian `u16`.
    pub async fn read_u16_be(&mut self) -> Result<u16, RfbError> {
        let mut b = [0u8; 2];
        self.read_exact(&mut b).await?;
        Ok(u16::from_be_bytes(b))
    }

    /// Reads a big-endian `u32`.
    pub async fn read_u32_be(&mut self) -> Result<u32, RfbError> {
        let mut b = [0u8; 4];
        self.read_exact(&mut b).await?;
        Ok(u32::from_be_bytes(b))
    }

    /// Reads a big-endian `i32`.
    pub async fn read_i32_be(&mut self) -> Result<i32, RfbError> {
        let mut b = [0u8; 4];
        self.read_exact(&mut b).await?;
        Ok(i32::from_be_bytes(b))
    }

    /// Allocates and reads `len` bytes, rejecting any request exceeding `max_len`
    /// to prevent memory-exhaustion `DoS` from malicious packet length fields.
    pub async fn read_vec_bounded(
        &mut self,
        len: usize,
        max_len: usize,
        context: &'static str,
    ) -> Result<Vec<u8>, RfbError> {
        if len > max_len {
            return Err(RfbError::LimitExceeded {
                context,
                actual: len,
                limit: max_len,
            });
        }
        let mut buf = vec![0u8; len];
        if len > 0 {
            self.read_exact(&mut buf).await?;
        }
        Ok(buf)
    }

    /// Reads a `u32` length-prefixed UTF-8 (lossy) string bounded by `max_len`.
    pub async fn read_reason_string(
        &mut self,
        max_len: usize,
        context: &'static str,
    ) -> Result<String, RfbError> {
        let raw_len = self.read_u32_be().await?;
        let len = usize::try_from(raw_len).map_err(|_| RfbError::LimitExceeded {
            context,
            actual: usize::MAX,
            limit: max_len,
        })?;
        let bytes = self.read_vec_bounded(len, max_len, context).await?;
        Ok(String::from_utf8_lossy(&bytes).into_owned())
    }

    /// Buffers bytes for writing (call [`Self::flush`] to ensure transmission).
    pub async fn write_all(&mut self, data: &[u8]) -> Result<(), RfbError> {
        match self.write_timeout {
            Some(dur) => {
                timeout(dur, self.inner.write_all(data))
                    .await
                    .map_err(|_| RfbError::Timeout)?
                    .map_err(RfbError::Io)?;
            }
            None => {
                self.inner.write_all(data).await.map_err(RfbError::Io)?;
            }
        }
        Ok(())
    }

    /// Writes `data` and immediately flushes the underlying stream.
    pub async fn write_and_flush(&mut self, data: &[u8]) -> Result<(), RfbError> {
        self.write_all(data).await?;
        self.flush().await
    }

    /// Flushes all buffered output bytes to the underlying stream.
    pub async fn flush(&mut self) -> Result<(), RfbError> {
        match self.write_timeout {
            Some(dur) => {
                timeout(dur, self.inner.flush())
                    .await
                    .map_err(|_| RfbError::Timeout)?
                    .map_err(RfbError::Io)?;
            }
            None => {
                self.inner.flush().await.map_err(RfbError::Io)?;
            }
        }
        Ok(())
    }

    /// Shuts down the write half cleanly.
    pub async fn shutdown(&mut self) -> Result<(), RfbError> {
        let _ = self.flush().await;
        self.inner.shutdown().await.map_err(RfbError::Io)
    }
}

impl AsyncRead for BufferedStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

/// Preserves already-buffered unread bytes ahead of a [`BoxedStream`] during protocol upgrades.
struct PrefixedStream {
    prefix: Bytes,
    inner: BoxedStream,
}

impl AsyncRead for PrefixedStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.prefix.has_remaining() {
            let take = self.prefix.remaining().min(buf.remaining());
            buf.put_slice(&self.prefix[..take]);
            self.prefix.advance(take);
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for PrefixedStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}
