//! `Tight (7)` decoder with 4 persistent zlib streams, `Fill` / `JPEG` / `Basic` modes,
//! and `Copy` / `Palette` / `Gradient` filters (100% pure Rust via `flate2` + `zune-jpeg`).

use flate2::Decompress;
use rfb_core::{PixelFormat, Rect, RfbError};
use rfb_framebuffer::{ColorConverter, ColourMap, WritableFramebuffer};
use tokio::io::{AsyncRead, AsyncReadExt};

use crate::jpeg::{JpegBuffers, decode_jpeg_into_rect};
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
    jpeg: JpegBuffers,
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
            jpeg: JpegBuffers::new(),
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
        fb.fill_rect(rect, px)?;
        fb.mark_dirty(rect);
        Ok(())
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
        decode_jpeg_into_rect(&self.comp_buf, rect, &mut self.jpeg, fb)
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
            if uses_3byte_tpixel(pf) {
                fb.output_order().pack_rgb_row(src_row, &mut self.row_out);
            } else {
                fb.converter()
                    .convert_row(src_row, &mut self.row_out, fb.colour_map());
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
        let mut pal_raw = [0u8; 256 * 4];
        let pal_raw = &mut pal_raw[..num_colors * tlen];
        reader.read_exact(pal_raw).await?;

        let mut palette = [[0u8; 4]; 256];
        {
            let conv = fb.converter();
            let cmap = fb.colour_map();
            for (slot, chunk) in palette.iter_mut().zip(pal_raw.chunks_exact(tlen)) {
                *slot = convert_tpixel(chunk, conv, cmap);
            }
        }
        if num_colors == 1 {
            palette[1] = palette[0];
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
                for (bits, pixels) in src_row.iter().zip(self.row_out.chunks_mut(8 * 4)) {
                    for (col, dst) in pixels.as_chunks_mut::<4>().0.iter_mut().enumerate() {
                        *dst = palette[usize::from((bits >> (7 - col)) & 1)];
                    }
                }
            } else {
                let highest = usize::from(src_row.iter().copied().max().unwrap_or(0));
                if highest >= num_colors {
                    return Err(RfbError::ProtocolViolation(format!(
                        "Tight palette index {highest} out of range (len={num_colors})"
                    )));
                }
                for (&index, dst) in src_row.iter().zip(self.row_out.as_chunks_mut::<4>().0) {
                    *dst = palette[usize::from(index)];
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
        let stride = width * 3;
        self.row_out.resize(width * 4, 0);
        for (row, y) in (rect.y..rect.y + rect.height).enumerate() {
            let (finished, current) = self.raw_buf.split_at_mut(row * stride);
            let current = &mut current[..stride];
            undo_gradient(&finished[row.saturating_sub(1) * stride..], current);
            order.pack_rgb_row(current, &mut self.row_out);
            fb.write_converted_row(rect.x, y, &self.row_out)?;
        }

        fb.mark_dirty(rect);
        Ok(())
    }
}

/// Turns differences from the prediction in `row` into colours. `above` is the finished row
/// before it, or empty.
fn undo_gradient(above: &[u8], row: &mut [u8]) {
    let row = row.as_chunks_mut::<3>().0;
    let mut left = [0u8; 3];
    if above.is_empty() {
        for pixel in row {
            for (value, left) in pixel.iter_mut().zip(left) {
                *value = value.wrapping_add(left);
            }
            left = *pixel;
        }
        return;
    }
    let mut above_left = [0u8; 3];
    for (pixel, &above) in row.iter_mut().zip(above.as_chunks::<3>().0) {
        for i in 0..3 {
            let sum = i16::from(left[i]) + i16::from(above[i]) - i16::from(above_left[i]);
            let expected = u8::try_from(sum.clamp(0, 255)).unwrap_or(0);
            pixel[i] = pixel[i].wrapping_add(expected);
        }
        left = *pixel;
        above_left = above;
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
