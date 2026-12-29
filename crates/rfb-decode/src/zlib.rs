//! RFC 6143 / `RealVNC` `Zlib (6)` persistent-stream decoder and bounded decompression helpers.

use flate2::{Decompress, FlushDecompress, Status};
use rfb_core::{Rect, RfbError};
use rfb_framebuffer::WritableFramebuffer;
use tokio::io::{AsyncRead, AsyncReadExt};

/// Upper bound on a single compressed rectangle payload (32 MiB).
pub const MAX_COMPRESSED_RECT_BYTES: usize = 32 * 1024 * 1024;

/// Upper bound on a single decompressed rectangle payload (160 MiB: accommodates full 8K
/// 7680x4320 32-bit frames (~126.6 MiB) while still guarding against zip bombs).
pub const MAX_DECOMPRESSED_RECT_BYTES: usize = 160 * 1024 * 1024;

/// Room beyond the allowed output. Lets zlib finish a block that fills the output exactly, and
/// shows when there is too much of it.
const OUTPUT_SLACK: usize = 64;

/// Decompresses `compressed` into `out` (reusing allocation) using a persistent `flate2::Decompress`
/// context, enforcing a strict `max_output` decompression-bomb cap. Memory for `expected` bytes
/// is reserved in advance.
pub(crate) fn inflate_bounded(
    decompressor: &mut Decompress,
    compressed: &[u8],
    out: &mut Vec<u8>,
    expected: usize,
    max_output: usize,
) -> Result<(), RfbError> {
    out.clear();
    let mut rest = compressed;
    if rest.is_empty() {
        return Ok(());
    }
    out.reserve(expected.min(max_output) + OUTPUT_SLACK);

    // Output that fills the buffer completely may not be all of it.
    while !rest.is_empty() || out.len() == out.capacity() {
        if out.len() == out.capacity() {
            let more = out.len().min(max_output.saturating_sub(out.len()));
            out.reserve(more + OUTPUT_SLACK);
        }
        let (before_in, before_out) = (decompressor.total_in(), out.len());
        let status = decompressor
            .decompress_vec(rest, out, FlushDecompress::Sync)
            .map_err(|err| RfbError::ProtocolViolation(format!("zlib inflate failed: {err}")))?;
        let consumed = usize::try_from(decompressor.total_in() - before_in).unwrap_or(0);
        rest = rest.get(consumed..).unwrap_or_default();

        if out.len() > max_output {
            return Err(RfbError::LimitExceeded {
                context: "zlib.decompressed_size",
                actual: out.len(),
                limit: max_output,
            });
        }
        if status == Status::StreamEnd {
            break;
        }
        if consumed == 0 && out.len() == before_out {
            if rest.is_empty() {
                break;
            }
            return Err(RfbError::ProtocolViolation(
                "zlib inflate stalled before consuming compressed input".to_owned(),
            ));
        }
    }
    Ok(())
}

/// Decompresses `compressed` using a persistent `Decompress` context and verifies that the
/// decompressed output equals `expected_len` bytes exactly.
pub(crate) fn inflate_exact(
    decompressor: &mut Decompress,
    compressed: &[u8],
    out: &mut Vec<u8>,
    expected_len: usize,
) -> Result<(), RfbError> {
    if expected_len > MAX_DECOMPRESSED_RECT_BYTES {
        return Err(RfbError::LimitExceeded {
            context: "zlib.expected_decompressed_size",
            actual: expected_len,
            limit: MAX_DECOMPRESSED_RECT_BYTES,
        });
    }
    inflate_bounded(decompressor, compressed, out, expected_len, expected_len)?;
    if out.len() != expected_len {
        return Err(RfbError::ProtocolViolation(format!(
            "zlib decompressed length mismatch: expected {expected_len}, got {}",
            out.len()
        )));
    }
    Ok(())
}

/// Persistent-stream `Zlib (6)` decoder (`flate2` pure-Rust `zlib-rs` backend).
pub struct ZlibDecoder {
    decompressor: Decompress,
    compressed_buf: Vec<u8>,
    raw_buf: Vec<u8>,
}

impl std::fmt::Debug for ZlibDecoder {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ZlibDecoder")
            .field("total_in", &self.decompressor.total_in())
            .field("total_out", &self.decompressor.total_out())
            .finish_non_exhaustive()
    }
}

impl Default for ZlibDecoder {
    fn default() -> Self {
        Self::new()
    }
}

impl ZlibDecoder {
    /// Creates a new `Zlib (6)` decoder with a fresh persistent zlib stream.
    #[must_use]
    pub fn new() -> Self {
        Self {
            decompressor: Decompress::new(true),
            compressed_buf: Vec::new(),
            raw_buf: Vec::new(),
        }
    }

    /// Resets the persistent zlib dictionary (e.g. for a new session).
    pub fn reset(&mut self) {
        self.decompressor.reset(true);
    }

    /// Reads a `Zlib (6)` rectangle (`u32 length` + zlib payload) and writes pixels into `fb`.
    pub async fn decode<R: AsyncRead + Unpin + Send>(
        &mut self,
        reader: &mut R,
        rect: Rect,
        fb: &mut dyn WritableFramebuffer,
    ) -> Result<(), RfbError> {
        rect.validate_bounds(fb.width(), fb.height())?;

        let mut len_bytes = [0u8; 4];
        reader.read_exact(&mut len_bytes).await?;
        let comp_len = usize::try_from(u32::from_be_bytes(len_bytes)).map_err(|_| {
            RfbError::LimitExceeded {
                context: "Zlib.compressed_length",
                actual: usize::MAX,
                limit: MAX_COMPRESSED_RECT_BYTES,
            }
        })?;
        if comp_len > MAX_COMPRESSED_RECT_BYTES {
            return Err(RfbError::LimitExceeded {
                context: "Zlib.compressed_length",
                actual: comp_len,
                limit: MAX_COMPRESSED_RECT_BYTES,
            });
        }

        self.compressed_buf.resize(comp_len, 0);
        if comp_len > 0 {
            reader.read_exact(&mut self.compressed_buf).await?;
        }

        if rect.is_empty() {
            return Ok(());
        }

        let expected = rect
            .pixel_count()
            .checked_mul(fb.converter().src_bpp())
            .ok_or(RfbError::LimitExceeded {
                context: "Zlib.expected_decompressed_size",
                actual: usize::MAX,
                limit: MAX_DECOMPRESSED_RECT_BYTES,
            })?;

        inflate_exact(
            &mut self.decompressor,
            &self.compressed_buf,
            &mut self.raw_buf,
            expected,
        )?;
        fb.write_raw_rect(rect, &self.raw_buf)?;
        fb.mark_dirty(rect);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::cast_possible_truncation)]

    use super::*;
    use flate2::{Compress, Compression, FlushCompress};

    #[test]
    fn output_may_fill_the_buffer_exactly_but_not_exceed_the_limit() -> Result<(), RfbError> {
        let mut compress = Compress::new(Compression::new(6), true);
        let mut inflate = Decompress::new(true);
        let mut out = Vec::new();
        // Sizes around powers of two, with buffers that start too small, and one stream for all.
        for len in [1, 63, 64, 65, 4095, 4096, 4097, 100_000, 64] {
            let data: Vec<u8> = (0..len).map(|i: usize| (i % 251) as u8).collect();
            let mut packed = Vec::with_capacity(len + 1024);
            compress
                .compress_vec(&data, &mut packed, FlushCompress::Sync)
                .map_err(|err| RfbError::ProtocolViolation(err.to_string()))?;
            if len % 2 == 0 {
                inflate_exact(&mut inflate, &packed, &mut out, len)?;
            } else {
                out = Vec::new();
                inflate_bounded(&mut inflate, &packed, &mut out, 1, 1 << 20)?;
            }
            assert_eq!(out, data, "{len}");
        }

        let mut packed = Vec::with_capacity(1024);
        let mut compress = Compress::new(Compression::new(6), true);
        compress
            .compress_vec(&[7; 5000], &mut packed, FlushCompress::Sync)
            .map_err(|err| RfbError::ProtocolViolation(err.to_string()))?;
        for limit in [10, 4000, 4999] {
            let mut inflate = Decompress::new(true);
            let result = inflate_bounded(&mut inflate, &packed, &mut out, 10, limit);
            assert!(
                matches!(result, Err(RfbError::LimitExceeded { .. })),
                "{limit}"
            );
        }
        assert!(inflate_exact(&mut Decompress::new(true), &packed, &mut out, 5001).is_err());
        Ok(())
    }
}
