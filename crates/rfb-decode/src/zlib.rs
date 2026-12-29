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

/// Decompresses `compressed` into `out` (reusing allocation) using a persistent `flate2::Decompress`
/// context, enforcing a strict `max_output` decompression-bomb cap.
pub(crate) fn inflate_bounded(
    decompressor: &mut Decompress,
    compressed: &[u8],
    out: &mut Vec<u8>,
    max_output: usize,
) -> Result<(), RfbError> {
    out.clear();
    if compressed.is_empty() {
        return Ok(());
    }

    let mut in_pos = 0usize;
    let mut chunk = [0u8; 16 * 1024];

    loop {
        let before_in = decompressor.total_in();
        let before_out = decompressor.total_out();
        let status = decompressor
            .decompress(&compressed[in_pos..], &mut chunk, FlushDecompress::Sync)
            .map_err(|err| RfbError::ProtocolViolation(format!("zlib inflate failed: {err}")))?;

        let consumed = usize::try_from(decompressor.total_in() - before_in).unwrap_or(0);
        let produced = usize::try_from(decompressor.total_out() - before_out).unwrap_or(0);
        in_pos = in_pos.saturating_add(consumed);

        if produced > 0 {
            let new_len = out.len().saturating_add(produced);
            if new_len > max_output {
                return Err(RfbError::LimitExceeded {
                    context: "zlib.decompressed_size",
                    actual: new_len,
                    limit: max_output,
                });
            }
            out.extend_from_slice(&chunk[..produced]);
        }

        match status {
            Status::StreamEnd => break,
            Status::Ok | Status::BufError => {
                if in_pos >= compressed.len() && produced < chunk.len() {
                    break;
                }
                if consumed == 0 && produced == 0 {
                    if in_pos >= compressed.len() {
                        break;
                    }
                    return Err(RfbError::ProtocolViolation(
                        "zlib inflate stalled before consuming compressed input".to_owned(),
                    ));
                }
            }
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
    inflate_bounded(decompressor, compressed, out, expected_len)?;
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
        fb.write_raw_rect(rect, &self.raw_buf)
    }
}
