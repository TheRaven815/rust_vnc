//! Reading steps shared by the framing layer and the decoders, so that both apply the same limits.

use rfb_core::RfbError;
use tokio::io::{AsyncRead, AsyncReadExt};

use crate::zlib::MAX_COMPRESSED_RECT_BYTES;

/// Reads a `u32` count or length and refuses more than `limit`.
pub(crate) async fn read_u32_limited<R: AsyncRead + Unpin + Send>(
    reader: &mut R,
    context: &'static str,
    limit: usize,
) -> Result<usize, RfbError> {
    let mut bytes = [0; 4];
    reader.read_exact(&mut bytes).await?;
    let value = usize::try_from(u32::from_be_bytes(bytes)).unwrap_or(usize::MAX);
    if value > limit {
        return Err(RfbError::LimitExceeded {
            context,
            actual: value,
            limit,
        });
    }
    Ok(value)
}

/// Replaces the content of `buf` with the next `len` bytes.
pub(crate) async fn read_into<R: AsyncRead + Unpin + Send>(
    reader: &mut R,
    buf: &mut Vec<u8>,
    len: usize,
) -> Result<(), RfbError> {
    buf.resize(len, 0);
    if len > 0 {
        reader.read_exact(buf).await?;
    }
    Ok(())
}

/// Reads the `u32` length and the data of a `Zlib`, `ZRLE` or `JPEG` rectangle into `buf`.
pub(crate) async fn read_compressed<R: AsyncRead + Unpin + Send>(
    reader: &mut R,
    buf: &mut Vec<u8>,
) -> Result<(), RfbError> {
    let len = read_u32_limited(reader, "Rect.compressed_length", MAX_COMPRESSED_RECT_BYTES).await?;
    read_into(reader, buf, len).await
}
