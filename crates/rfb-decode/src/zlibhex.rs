//! `ZlibHex (8)` decoder: 16×16 Hextile tiles augmented with two persistent `zlib` streams
//! (`ZlibRaw = 0x20` for compressed raw tiles and `Zlib = 0x40` for compressed subrects).

use flate2::{Decompress, FlushDecompress, Status};
use rfb_core::{Rect, RfbError};
use rfb_framebuffer::WritableFramebuffer;
use tokio::io::{AsyncRead, AsyncReadExt};

const SUBENCODING_RAW: u8 = 1 << 0;
const SUBENCODING_BG_SPECIFIED: u8 = 1 << 1;
const SUBENCODING_FG_SPECIFIED: u8 = 1 << 2;
const SUBENCODING_ANY_SUBRECTS: u8 = 1 << 3;
const SUBENCODING_SUBRECTS_COLOURED: u8 = 1 << 4;
const SUBENCODING_ZLIB_RAW: u8 = 1 << 5;
const SUBENCODING_ZLIB: u8 = 1 << 6;

const MAX_TILE_RAW_BYTES: usize = 16 * 16 * 4;
/// Maximum decompressed payload for a single `ZlibHex` tile (worst case: 255 coloured subrects at 32bpp).
const MAX_TILE_ZLIB_BYTES: usize = 1 + 255 * 6 + 16;

/// Stateful `ZlibHex (8)` decoder maintaining the two persistent zlib streams across rectangles.
pub struct ZlibHexDecoder {
    raw_stream: Decompress,
    encoded_stream: Decompress,
    compressed_buf: Vec<u8>,
    inflated_buf: Vec<u8>,
    tile_buf: [u8; MAX_TILE_RAW_BYTES],
}

impl std::fmt::Debug for ZlibHexDecoder {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ZlibHexDecoder").finish_non_exhaustive()
    }
}

impl Default for ZlibHexDecoder {
    fn default() -> Self {
        Self::new()
    }
}

impl ZlibHexDecoder {
    /// Creates a new `ZlibHex (8)` decoder with fresh persistent zlib contexts.
    #[must_use]
    pub fn new() -> Self {
        Self {
            raw_stream: Decompress::new(true),
            encoded_stream: Decompress::new(true),
            compressed_buf: Vec::with_capacity(1024),
            inflated_buf: Vec::with_capacity(MAX_TILE_ZLIB_BYTES),
            tile_buf: [0u8; MAX_TILE_RAW_BYTES],
        }
    }

    /// Resets both persistent zlib streams.
    pub fn reset(&mut self) {
        self.raw_stream.reset(true);
        self.encoded_stream.reset(true);
    }

    /// Reads and decodes a `ZlibHex (8)` rectangle from `reader` into `fb`.
    #[allow(clippy::too_many_lines)]
    pub async fn decode<R: AsyncRead + Unpin + Send>(
        &mut self,
        reader: &mut R,
        rect: Rect,
        fb: &mut dyn WritableFramebuffer,
    ) -> Result<(), RfbError> {
        rect.validate_bounds(fb.width(), fb.height())?;
        if rect.is_empty() {
            return Ok(());
        }

        let bpp = fb.converter().src_bpp();
        let mut bg = [0u8, 0, 0, 0xFF];
        let mut fg = [0u8, 0, 0, 0xFF];
        let mut px_buf = [0u8; 4];

        let mut ty: u16 = 0;
        while ty < rect.height {
            let th = (rect.height - ty).min(16);
            let mut tx: u16 = 0;
            while tx < rect.width {
                let tw = (rect.width - tx).min(16);
                let tile_rect = Rect::new(rect.x + tx, rect.y + ty, tw, th);

                let mut subenc = [0u8; 1];
                reader.read_exact(&mut subenc).await?;
                let flags = subenc[0];

                if (flags & SUBENCODING_ZLIB_RAW) != 0 {
                    let expected = usize::from(tw) * usize::from(th) * bpp;
                    let mut len_be = [0u8; 2];
                    reader.read_exact(&mut len_be).await?;
                    let comp_len = usize::from(u16::from_be_bytes(len_be));
                    self.compressed_buf.resize(comp_len, 0);
                    if comp_len > 0 {
                        reader.read_exact(&mut self.compressed_buf).await?;
                    }
                    inflate_exact(
                        &mut self.raw_stream,
                        &self.compressed_buf,
                        expected,
                        &mut self.inflated_buf,
                    )?;
                    fb.write_raw_rect(tile_rect, &self.inflated_buf[..expected])?;
                } else if (flags & SUBENCODING_RAW) != 0 {
                    let raw_len = usize::from(tw) * usize::from(th) * bpp;
                    reader.read_exact(&mut self.tile_buf[..raw_len]).await?;
                    fb.write_raw_rect(tile_rect, &self.tile_buf[..raw_len])?;
                } else {
                    if (flags & SUBENCODING_BG_SPECIFIED) != 0 {
                        reader.read_exact(&mut px_buf[..bpp]).await?;
                        bg = fb
                            .converter()
                            .convert_pixel(&px_buf[..bpp], fb.colour_map());
                    }
                    fb.fill_rect(tile_rect, bg)?;

                    if (flags & SUBENCODING_FG_SPECIFIED) != 0 {
                        reader.read_exact(&mut px_buf[..bpp]).await?;
                        fg = fb
                            .converter()
                            .convert_pixel(&px_buf[..bpp], fb.colour_map());
                    }

                    if (flags & SUBENCODING_ZLIB) != 0 {
                        let mut len_be = [0u8; 2];
                        reader.read_exact(&mut len_be).await?;
                        let comp_len = usize::from(u16::from_be_bytes(len_be));
                        self.compressed_buf.resize(comp_len, 0);
                        if comp_len > 0 {
                            reader.read_exact(&mut self.compressed_buf).await?;
                        }
                        inflate_bounded(
                            &mut self.encoded_stream,
                            &self.compressed_buf,
                            MAX_TILE_ZLIB_BYTES,
                            &mut self.inflated_buf,
                        )?;
                        let coloured = (flags & SUBENCODING_SUBRECTS_COLOURED) != 0;
                        decode_subrects_slice(
                            &self.inflated_buf,
                            coloured,
                            bpp,
                            fg,
                            tile_rect,
                            fb,
                        )?;
                    } else if (flags & SUBENCODING_ANY_SUBRECTS) != 0 {
                        let mut count_byte = [0u8; 1];
                        reader.read_exact(&mut count_byte).await?;
                        let subrect_count = usize::from(count_byte[0]);
                        let coloured = (flags & SUBENCODING_SUBRECTS_COLOURED) != 0;
                        let per_subrect = if coloured { bpp + 2 } else { 2 };
                        let total = subrect_count * per_subrect;
                        self.inflated_buf.resize(1 + total, 0);
                        self.inflated_buf[0] = count_byte[0];
                        if total > 0 {
                            reader.read_exact(&mut self.inflated_buf[1..]).await?;
                        }
                        decode_subrects_slice(
                            &self.inflated_buf,
                            coloured,
                            bpp,
                            fg,
                            tile_rect,
                            fb,
                        )?;
                    }
                }

                tx += 16;
            }
            ty += 16;
        }

        fb.mark_dirty(rect);
        Ok(())
    }
}

fn decode_subrects_slice(
    data: &[u8],
    coloured: bool,
    bpp: usize,
    fg: [u8; 4],
    tile_rect: Rect,
    fb: &mut dyn WritableFramebuffer,
) -> Result<(), RfbError> {
    if data.is_empty() {
        return Err(RfbError::ProtocolViolation(
            "ZlibHex subrect stream is empty".to_owned(),
        ));
    }
    let count = usize::from(data[0]);
    let mut pos = 1usize;
    for _ in 0..count {
        let color = if coloured {
            if pos + bpp > data.len() {
                return Err(RfbError::ProtocolViolation(
                    "ZlibHex coloured subrect truncated".to_owned(),
                ));
            }
            let c = fb
                .converter()
                .convert_pixel(&data[pos..pos + bpp], fb.colour_map());
            pos += bpp;
            c
        } else {
            fg
        };
        if pos + 2 > data.len() {
            return Err(RfbError::ProtocolViolation(
                "ZlibHex subrect geometry truncated".to_owned(),
            ));
        }
        let xy = data[pos];
        let wh = data[pos + 1];
        pos += 2;
        let sx = u16::from(xy >> 4);
        let sy = u16::from(xy & 0x0F);
        let sw = u16::from((wh >> 4) + 1);
        let sh = u16::from((wh & 0x0F) + 1);
        if sx + sw > tile_rect.width || sy + sh > tile_rect.height {
            return Err(RfbError::RectOutOfBounds {
                x: tile_rect.x + sx,
                y: tile_rect.y + sy,
                width: sw,
                height: sh,
                fb_width: fb.width(),
                fb_height: fb.height(),
            });
        }
        fb.fill_rect(Rect::new(tile_rect.x + sx, tile_rect.y + sy, sw, sh), color)?;
    }
    Ok(())
}

fn inflate_exact(
    stream: &mut Decompress,
    input: &[u8],
    expected_len: usize,
    out: &mut Vec<u8>,
) -> Result<(), RfbError> {
    inflate_bounded(stream, input, expected_len, out)?;
    if out.len() != expected_len {
        return Err(RfbError::ProtocolViolation(format!(
            "ZlibHex ZlibRaw inflated {} bytes, expected {expected_len}",
            out.len()
        )));
    }
    Ok(())
}

fn inflate_bounded(
    stream: &mut Decompress,
    input: &[u8],
    max_output: usize,
    out: &mut Vec<u8>,
) -> Result<(), RfbError> {
    out.clear();
    let mut in_offset = 0usize;
    let mut chunk = [0u8; 512];

    loop {
        let before_in = stream.total_in();
        let before_out = stream.total_out();
        let status = stream
            .decompress(&input[in_offset..], &mut chunk, FlushDecompress::Sync)
            .map_err(|err| RfbError::ProtocolViolation(format!("ZlibHex inflate failed: {err}")))?;
        let consumed = usize::try_from(stream.total_in() - before_in).unwrap_or(0);
        let produced = usize::try_from(stream.total_out() - before_out).unwrap_or(0);
        in_offset += consumed;

        if out.len().saturating_add(produced) > max_output {
            return Err(RfbError::DecompressionLimitExceeded { limit: max_output });
        }
        out.extend_from_slice(&chunk[..produced]);

        match status {
            Status::Ok => {
                if in_offset >= input.len() && produced == 0 {
                    break;
                }
                if consumed == 0 && produced == 0 {
                    break;
                }
            }
            Status::BufError | Status::StreamEnd => break,
        }
    }
    Ok(())
}
