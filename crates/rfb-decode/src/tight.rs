//! `Tight (7)` decoder with 4 persistent zlib streams, `Fill` / `JPEG` / `Basic` modes,
//! and `Copy` / `Palette` / `Gradient` filters (100% pure Rust via `flate2` + `zune-jpeg`).

use flate2::Decompress;
use rfb_core::{PixelFormat, Rect, RfbError};
use rfb_framebuffer::{ColorConverter, ColourMap, WritableFramebuffer};
use tokio::io::{AsyncRead, AsyncReadExt};

use crate::jpeg::decode_jpeg_into_rect;
use crate::zlib::{MAX_COMPRESSED_RECT_BYTES, inflate_exact};

/// Minimum uncompressed byte length required before Tight applies zlib compression.
const TIGHT_MIN_TO_COMPRESS: usize = 12;

/// Tight compression control modes (high nibble of control byte).
const TIGHT_FILL: u8 = 0x08;
const TIGHT_JPEG: u8 = 0x09;

/// Tight basic filter identifiers.
const FILTER_COPY: u8 = 0;
const FILTER_PALETTE: u8 = 1;
const FILTER_GRADIENT: u8 = 2;

/// Returns `true` when `pf` uses Tight's 3-byte `[R, G, B]` `TPIXEL` format.
#[must_use]
pub(crate) const fn uses_3byte_tpixel(pf: PixelFormat) -> bool {
    pf.true_colour
        && pf.bits_per_pixel == 32
        && pf.depth == 24
        && pf.red_max == 255
        && pf.green_max == 255
        && pf.blue_max == 255
}

/// Returns the number of wire bytes per `TPIXEL` for `pf` (`3` for 24-in-32 true-colour, else bpp).
#[must_use]
pub(crate) const fn tpixel_len(pf: PixelFormat) -> usize {
    if uses_3byte_tpixel(pf) {
        3
    } else {
        pf.bytes_per_pixel()
    }
}

/// Converts a single `TPIXEL` slice into a 32-bit target framebuffer pixel.
#[inline]
fn convert_tpixel(raw: &[u8], conv: &ColorConverter, cmap: &ColourMap) -> [u8; 4] {
    if uses_3byte_tpixel(conv.src_format()) {
        conv.dst_order().pack_rgb(raw[0], raw[1], raw[2])
    } else {
        conv.convert_pixel(raw, cmap)
    }
}

/// Reads Tight's 1..=3 byte compact length (7 bits per byte, MSB continuation bit).
pub(crate) async fn read_compact_len<R: AsyncRead + Unpin + Send>(
    reader: &mut R,
    raw_out: Option<&mut Vec<u8>>,
) -> Result<usize, RfbError> {
    let mut b0 = [0u8; 1];
    reader.read_exact(&mut b0).await?;
    let mut len = usize::from(b0[0] & 0x7F);
    let mut out = raw_out;
    if let Some(buf) = out.as_deref_mut() {
        buf.push(b0[0]);
    }
    if (b0[0] & 0x80) != 0 {
        let mut b1 = [0u8; 1];
        reader.read_exact(&mut b1).await?;
        if let Some(buf) = out.as_deref_mut() {
            buf.push(b1[0]);
        }
        len |= usize::from(b1[0] & 0x7F) << 7;
        if (b1[0] & 0x80) != 0 {
            let mut b2 = [0u8; 1];
            reader.read_exact(&mut b2).await?;
            if let Some(buf) = out {
                buf.push(b2[0]);
            }
            len |= usize::from(b2[0]) << 14;
        }
    }
    Ok(len)
}

/// Stateful `Tight (7)` decoder maintaining 4 independent persistent zlib streams.
pub struct TightDecoder {
    streams: [Decompress; 4],
    comp_buf: Vec<u8>,
    raw_buf: Vec<u8>,
    row_out: Vec<u8>,
}

impl std::fmt::Debug for TightDecoder {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TightDecoder")
            .field(
                "stream_bytes_in",
                &[
                    self.streams[0].total_in(),
                    self.streams[1].total_in(),
                    self.streams[2].total_in(),
                    self.streams[3].total_in(),
                ],
            )
            .finish_non_exhaustive()
    }
}

impl Default for TightDecoder {
    fn default() -> Self {
        Self::new()
    }
}

impl TightDecoder {
    /// Creates a new `Tight (7)` decoder with 4 initialized zlib streams.
    #[must_use]
    pub fn new() -> Self {
        Self {
            streams: [
                Decompress::new(true),
                Decompress::new(true),
                Decompress::new(true),
                Decompress::new(true),
            ],
            comp_buf: Vec::new(),
            raw_buf: Vec::new(),
            row_out: Vec::new(),
        }
    }

    /// Resets all 4 persistent zlib streams.
    pub fn reset(&mut self) {
        for stream in &mut self.streams {
            stream.reset(true);
        }
    }

    /// Reads and decodes a `Tight (7)` rectangle from `reader` into `fb`.
    pub async fn decode<R: AsyncRead + Unpin + Send>(
        &mut self,
        reader: &mut R,
        rect: Rect,
        fb: &mut dyn WritableFramebuffer,
    ) -> Result<(), RfbError> {
        rect.validate_bounds(fb.width(), fb.height())?;

        let mut ctrl_byte = [0u8; 1];
        reader.read_exact(&mut ctrl_byte).await?;
        let ctrl = ctrl_byte[0];

        // Low 4 bits reset zlib streams 0..4 independently before decoding.
        for (i, stream) in self.streams.iter_mut().enumerate() {
            if (ctrl & (1u8 << i)) != 0 {
                stream.reset(true);
            }
        }

        let mode = ctrl >> 4;
        match mode {
            TIGHT_FILL => self.decode_fill(reader, rect, fb).await,
            TIGHT_JPEG => self.decode_jpeg(reader, rect, fb).await,
            0..=7 => {
                let stream_id = usize::from(mode & 0x03);
                let has_filter = (mode & 0x04) != 0;
                self.decode_basic(reader, rect, stream_id, has_filter, fb)
                    .await
            }
            other => Err(RfbError::ProtocolViolation(format!(
                "unsupported Tight compression control mode 0x{other:X}"
            ))),
        }
    }

    async fn decode_fill<R: AsyncRead + Unpin + Send>(
        &mut self,
        reader: &mut R,
        rect: Rect,
        fb: &mut dyn WritableFramebuffer,
    ) -> Result<(), RfbError> {
        let tlen = tpixel_len(fb.converter().src_format());
        let mut px_raw = [0u8; 4];
        reader.read_exact(&mut px_raw[..tlen]).await?;
        if rect.is_empty() {
            return Ok(());
        }
        let px = convert_tpixel(&px_raw[..tlen], fb.converter(), fb.colour_map());
        fb.fill_rect(rect, px)
    }

    async fn decode_jpeg<R: AsyncRead + Unpin + Send>(
        &mut self,
        reader: &mut R,
        rect: Rect,
        fb: &mut dyn WritableFramebuffer,
    ) -> Result<(), RfbError> {
        let jpeg_len = read_compact_len(reader, None).await?;
        if jpeg_len > MAX_COMPRESSED_RECT_BYTES {
            return Err(RfbError::LimitExceeded {
                context: "Tight.jpeg_length",
                actual: jpeg_len,
                limit: MAX_COMPRESSED_RECT_BYTES,
            });
        }
        self.comp_buf.resize(jpeg_len, 0);
        if jpeg_len > 0 {
            reader.read_exact(&mut self.comp_buf).await?;
        }
        decode_jpeg_into_rect(&self.comp_buf, rect, fb)
    }

    async fn decode_basic<R: AsyncRead + Unpin + Send>(
        &mut self,
        reader: &mut R,
        rect: Rect,
        stream_id: usize,
        has_filter: bool,
        fb: &mut dyn WritableFramebuffer,
    ) -> Result<(), RfbError> {
        let filter_id = if has_filter {
            let mut f = [0u8; 1];
            reader.read_exact(&mut f).await?;
            f[0]
        } else {
            FILTER_COPY
        };

        match filter_id {
            FILTER_COPY => self.decode_copy_filter(reader, rect, stream_id, fb).await,
            FILTER_PALETTE => {
                self.decode_palette_filter(reader, rect, stream_id, fb)
                    .await
            }
            FILTER_GRADIENT => {
                self.decode_gradient_filter(reader, rect, stream_id, fb)
                    .await
            }
            other => Err(RfbError::ProtocolViolation(format!(
                "unsupported Tight filter id {other}"
            ))),
        }
    }

    async fn read_tight_data<R: AsyncRead + Unpin + Send>(
        &mut self,
        reader: &mut R,
        stream_id: usize,
        uncompressed_len: usize,
    ) -> Result<(), RfbError> {
        if uncompressed_len < TIGHT_MIN_TO_COMPRESS {
            self.raw_buf.resize(uncompressed_len, 0);
            if uncompressed_len > 0 {
                reader.read_exact(&mut self.raw_buf).await?;
            }
            return Ok(());
        }

        let comp_len = read_compact_len(reader, None).await?;
        if comp_len > MAX_COMPRESSED_RECT_BYTES {
            return Err(RfbError::LimitExceeded {
                context: "Tight.compressed_length",
                actual: comp_len,
                limit: MAX_COMPRESSED_RECT_BYTES,
            });
        }
        self.comp_buf.resize(comp_len, 0);
        if comp_len > 0 {
            reader.read_exact(&mut self.comp_buf).await?;
        }
        inflate_exact(
            &mut self.streams[stream_id],
            &self.comp_buf,
            &mut self.raw_buf,
            uncompressed_len,
        )
    }

    async fn decode_copy_filter<R: AsyncRead + Unpin + Send>(
        &mut self,
        reader: &mut R,
        rect: Rect,
        stream_id: usize,
        fb: &mut dyn WritableFramebuffer,
    ) -> Result<(), RfbError> {
        let pf = fb.converter().src_format();
        let tlen = tpixel_len(pf);
        let data_len = rect.pixel_count() * tlen;
        self.read_tight_data(reader, stream_id, data_len).await?;

        if rect.is_empty() {
            return Ok(());
        }

        let w = usize::from(rect.width);
        let row_tbytes = w * tlen;
        self.row_out.resize(w * 4, 0);

        for dy in 0..rect.height {
            let src_start = usize::from(dy) * row_tbytes;
            let src_row = &self.raw_buf[src_start..src_start + row_tbytes];
            {
                let conv = fb.converter();
                let cmap = fb.colour_map();
                for (src_px, dst_px) in src_row
                    .chunks_exact(tlen)
                    .zip(self.row_out.as_chunks_mut::<4>().0.iter_mut())
                {
                    *dst_px = convert_tpixel(src_px, conv, cmap);
                }
            }
            fb.write_converted_row(rect.x, rect.y + dy, &self.row_out)?;
        }

        fb.mark_dirty(rect);
        Ok(())
    }

    async fn decode_palette_filter<R: AsyncRead + Unpin + Send>(
        &mut self,
        reader: &mut R,
        rect: Rect,
        stream_id: usize,
        fb: &mut dyn WritableFramebuffer,
    ) -> Result<(), RfbError> {
        let mut count_minus_1 = [0u8; 1];
        reader.read_exact(&mut count_minus_1).await?;
        let num_colors = usize::from(count_minus_1[0]) + 1;

        let pf = fb.converter().src_format();
        let tlen = tpixel_len(pf);
        let mut pal_raw = vec![0u8; num_colors * tlen];
        reader.read_exact(&mut pal_raw).await?;

        let mut palette = Vec::with_capacity(num_colors);
        {
            let conv = fb.converter();
            let cmap = fb.colour_map();
            for chunk in pal_raw.chunks_exact(tlen) {
                palette.push(convert_tpixel(chunk, conv, cmap));
            }
        }

        let w = usize::from(rect.width);
        let h = usize::from(rect.height);
        let row_bytes = if num_colors <= 2 { w.div_ceil(8) } else { w };
        let data_len = row_bytes * h;
        self.read_tight_data(reader, stream_id, data_len).await?;

        if rect.is_empty() {
            return Ok(());
        }

        self.row_out.resize(w * 4, 0);
        for dy in 0..rect.height {
            let src_start = usize::from(dy) * row_bytes;
            let src_row = &self.raw_buf[src_start..src_start + row_bytes];
            if num_colors <= 2 {
                for col in 0..w {
                    let bit = (src_row[col / 8] >> (7 - (col % 8))) & 1;
                    let px = palette.get(usize::from(bit)).copied().unwrap_or(palette[0]);
                    self.row_out[col * 4..(col + 1) * 4].copy_from_slice(&px);
                }
            } else {
                for (col, &entry) in src_row.iter().enumerate().take(w) {
                    let idx = usize::from(entry);
                    let px = palette.get(idx).copied().ok_or_else(|| {
                        RfbError::ProtocolViolation(format!(
                            "Tight palette index {idx} out of range (len={num_colors})"
                        ))
                    })?;
                    self.row_out[col * 4..(col + 1) * 4].copy_from_slice(&px);
                }
            }
            fb.write_converted_row(rect.x, rect.y + dy, &self.row_out)?;
        }

        fb.mark_dirty(rect);
        Ok(())
    }

    async fn decode_gradient_filter<R: AsyncRead + Unpin + Send>(
        &mut self,
        reader: &mut R,
        rect: Rect,
        stream_id: usize,
        fb: &mut dyn WritableFramebuffer,
    ) -> Result<(), RfbError> {
        let pf = fb.converter().src_format();
        if !uses_3byte_tpixel(pf) {
            return Err(RfbError::ProtocolViolation(
                "Tight Gradient filter requires 24-bit depth true-colour PixelFormat".to_owned(),
            ));
        }

        let width = usize::from(rect.width);
        let height = usize::from(rect.height);
        let data_len = width * height * 3;
        self.read_tight_data(reader, stream_id, data_len).await?;

        if rect.is_empty() {
            return Ok(());
        }

        let order = fb.output_order();
        let mut prev_row = vec![0u8; width * 3];
        let mut curr_row = vec![0u8; width * 3];
        self.row_out.resize(width * 4, 0);

        for dy in 0..rect.height {
            let src_start = usize::from(dy) * width * 3;
            let diffs = &self.raw_buf[src_start..src_start + width * 3];

            for col in 0..width {
                for ch in 0..3 {
                    let idx = col * 3 + ch;
                    let left = if col > 0 {
                        i32::from(curr_row[idx - 3])
                    } else {
                        0
                    };
                    let above = if dy > 0 { i32::from(prev_row[idx]) } else { 0 };
                    let top_left = if col > 0 && dy > 0 {
                        i32::from(prev_row[idx - 3])
                    } else {
                        0
                    };
                    let est = (left + above - top_left).clamp(0, 255);
                    let val = (est + i32::from(diffs[idx])) & 0xFF;
                    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
                    {
                        curr_row[idx] = val as u8;
                    }
                }
                let red = curr_row[col * 3];
                let green = curr_row[col * 3 + 1];
                let blue = curr_row[col * 3 + 2];
                self.row_out[col * 4..(col + 1) * 4]
                    .copy_from_slice(&order.pack_rgb(red, green, blue));
            }

            fb.write_converted_row(rect.x, rect.y + dy, &self.row_out)?;
            std::mem::swap(&mut prev_row, &mut curr_row);
        }

        fb.mark_dirty(rect);
        Ok(())
    }
}

/// Reads the exact wire byte sequence for a `Tight (7)` rectangle without decompressing it.
///
/// Used by the async network wire framer (`P3.3.2`) so heavy zlib/JPEG work executes off the
/// network I/O task on the dedicated CPU decoder thread.
pub(crate) async fn read_tight_rect_bytes<R: AsyncRead + Unpin + Send>(
    reader: &mut R,
    rect: Rect,
    pf: PixelFormat,
    out: &mut Vec<u8>,
) -> Result<(), RfbError> {
    let mut ctrl_byte = [0u8; 1];
    reader.read_exact(&mut ctrl_byte).await?;
    let ctrl = ctrl_byte[0];
    out.push(ctrl);

    let tlen = tpixel_len(pf);
    let mode = ctrl >> 4;
    match mode {
        TIGHT_FILL => {
            read_append_exact(reader, tlen, out).await?;
            Ok(())
        }
        TIGHT_JPEG => {
            let jpeg_len = read_compact_len(reader, Some(out)).await?;
            if jpeg_len > MAX_COMPRESSED_RECT_BYTES {
                return Err(RfbError::LimitExceeded {
                    context: "Tight.jpeg_length",
                    actual: jpeg_len,
                    limit: MAX_COMPRESSED_RECT_BYTES,
                });
            }
            read_append_exact(reader, jpeg_len, out).await
        }
        0..=7 => {
            let has_filter = (mode & 0x04) != 0;
            let filter_id = if has_filter {
                let mut f = [0u8; 1];
                reader.read_exact(&mut f).await?;
                out.push(f[0]);
                f[0]
            } else {
                FILTER_COPY
            };

            let w = usize::from(rect.width);
            let h = usize::from(rect.height);
            let uncompressed_len = match filter_id {
                FILTER_COPY => rect.pixel_count() * tlen,
                FILTER_PALETTE => {
                    let mut cm1 = [0u8; 1];
                    reader.read_exact(&mut cm1).await?;
                    out.push(cm1[0]);
                    let num_colors = usize::from(cm1[0]) + 1;
                    read_append_exact(reader, num_colors * tlen, out).await?;
                    let row_bytes = if num_colors <= 2 { w.div_ceil(8) } else { w };
                    row_bytes * h
                }
                FILTER_GRADIENT => {
                    if !uses_3byte_tpixel(pf) {
                        return Err(RfbError::ProtocolViolation(
                            "Tight Gradient filter requires 24-bit depth true-colour PixelFormat"
                                .to_owned(),
                        ));
                    }
                    w * h * 3
                }
                other => {
                    return Err(RfbError::ProtocolViolation(format!(
                        "unsupported Tight filter id {other}"
                    )));
                }
            };

            if uncompressed_len < TIGHT_MIN_TO_COMPRESS {
                read_append_exact(reader, uncompressed_len, out).await
            } else {
                let comp_len = read_compact_len(reader, Some(out)).await?;
                if comp_len > MAX_COMPRESSED_RECT_BYTES {
                    return Err(RfbError::LimitExceeded {
                        context: "Tight.compressed_length",
                        actual: comp_len,
                        limit: MAX_COMPRESSED_RECT_BYTES,
                    });
                }
                read_append_exact(reader, comp_len, out).await
            }
        }
        other => Err(RfbError::ProtocolViolation(format!(
            "unsupported Tight compression control mode 0x{other:X}"
        ))),
    }
}

async fn read_append_exact<R: AsyncRead + Unpin + Send>(
    reader: &mut R,
    len: usize,
    out: &mut Vec<u8>,
) -> Result<(), RfbError> {
    if len == 0 {
        return Ok(());
    }
    let old_len = out.len();
    out.resize(old_len + len, 0);
    reader.read_exact(&mut out[old_len..]).await?;
    Ok(())
}
