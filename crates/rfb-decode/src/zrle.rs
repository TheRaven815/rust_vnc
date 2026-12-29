//! RFC 6143 §7.7.5 `TRLE (15)` (16x16 tiles) and §7.7.6 `ZRLE (16)` (64x64 tiles) decoders with
//! full `CPIXEL` support.

use flate2::Decompress;
use rfb_core::{PixelFormat, Rect, RfbError};
use rfb_framebuffer::{ColorConverter, ColourMap, WritableFramebuffer, expand_3byte_row};
use tokio::io::{AsyncRead, AsyncReadExt};

use crate::zlib::{MAX_COMPRESSED_RECT_BYTES, MAX_DECOMPRESSED_RECT_BYTES, inflate_bounded};

/// `TRLE` tile edge length in pixels (RFC 6143 §7.7.5).
const TRLE_TILE_DIM: u16 = 16;

/// `ZRLE` tile edge length in pixels (RFC 6143 §7.7.6).
const ZRLE_TILE_DIM: u16 = 64;

/// Maximum palette entries in TRLE/ZRLE (`255 - 128 = 127` for Palette RLE, `16` for Packed).
const MAX_PALETTE_SIZE: usize = 128;

/// Wire layout of `CPIXEL` (compressed pixel) per RFC 6143 §7.7.6.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CpixelLayout {
    /// Native 1, 2, or 4 bytes per pixel (`pf.bytes_per_pixel()`).
    Full(usize),
    /// 3-byte `CPIXEL` occupying the least-significant 3 bytes of a 32-bit true-colour pixel.
    ThreeLow,
    /// 3-byte `CPIXEL` occupying the most-significant 3 bytes of a 32-bit true-colour pixel.
    ThreeHigh,
}

impl CpixelLayout {
    /// Determines the exact `CPIXEL` wire layout for `pf` per RFC 6143 §7.7.6.
    #[must_use]
    pub(crate) const fn from_pixel_format(pf: PixelFormat) -> Self {
        if pf.true_colour && pf.bits_per_pixel == 32 && pf.depth <= 24 {
            let mask = ((pf.red_max as u32) << pf.red_shift)
                | ((pf.green_max as u32) << pf.green_shift)
                | ((pf.blue_max as u32) << pf.blue_shift);
            if (mask & 0xFF00_0000) == 0 {
                return Self::ThreeLow;
            }
            if mask.trailing_zeros() >= 8 {
                return Self::ThreeHigh;
            }
        }
        Self::Full(pf.bytes_per_pixel())
    }

    /// Number of bytes per `CPIXEL` on the wire (`1`, `2`, `3`, or `4`).
    #[must_use]
    pub(crate) const fn byte_len(self) -> usize {
        match self {
            Self::Full(n) => n,
            Self::ThreeLow | Self::ThreeHigh => 3,
        }
    }

    /// Converts a wire `CPIXEL` slice (length `== self.byte_len()`) into a 32-bit framebuffer pixel.
    #[inline]
    pub(crate) fn convert(self, raw: &[u8], conv: &ColorConverter, cmap: &ColourMap) -> [u8; 4] {
        match self {
            Self::Full(_) => conv.convert_pixel(raw, cmap),
            Self::ThreeLow => {
                let expanded = if conv.src_format().big_endian {
                    [0, raw[0], raw[1], raw[2]]
                } else {
                    [raw[0], raw[1], raw[2], 0]
                };
                conv.convert_pixel(&expanded, cmap)
            }
            Self::ThreeHigh => {
                let expanded = if conv.src_format().big_endian {
                    [raw[0], raw[1], raw[2], 0]
                } else {
                    [0, raw[0], raw[1], raw[2]]
                };
                conv.convert_pixel(&expanded, cmap)
            }
        }
    }
}

impl CpixelLayout {
    /// Converts a row of `CPIXEL`s to 32-bit framebuffer pixels.
    fn convert_row(self, src: &[u8], dst: &mut [u8], conv: &ColorConverter, cmap: &ColourMap) {
        if let Self::Full(_) = self {
            conv.convert_row(src, dst, cmap);
            return;
        }
        // With whole bytes per channel, converting only moves bytes. See where each one goes.
        let pf = conv.src_format();
        if (pf.red_max, pf.green_max, pf.blue_max) == (255, 255, 255)
            && let [a @ 1..=3, b @ 1..=3, c @ 1..=3, _] = self.convert(&[1, 2, 3], conv, cmap)
        {
            expand_3byte_row(src, dst, [a, b, c].map(|v| usize::from(v) - 1));
            return;
        }
        for (src, dst) in src
            .as_chunks::<3>()
            .0
            .iter()
            .zip(dst.as_chunks_mut::<4>().0)
        {
            *dst = self.convert(src, conv, cmap);
        }
    }
}

/// In-memory cursor for parsing TRLE/ZRLE tile data without async overhead.
struct SliceReader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> SliceReader<'a> {
    const fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    fn read_u8(&mut self) -> Result<u8, RfbError> {
        let Some(&b) = self.data.get(self.pos) else {
            return Err(RfbError::ProtocolViolation(
                "unexpected end of TRLE/ZRLE tile stream".to_owned(),
            ));
        };
        self.pos += 1;
        Ok(b)
    }

    fn read_exact(&mut self, len: usize) -> Result<&'a [u8], RfbError> {
        let end = self
            .pos
            .checked_add(len)
            .ok_or_else(|| RfbError::ProtocolViolation("TRLE/ZRLE offset overflow".to_owned()))?;
        let slice = self.data.get(self.pos..end).ok_or_else(|| {
            RfbError::ProtocolViolation(format!(
                "truncated TRLE/ZRLE tile data: need {len} bytes, only {} remain",
                self.data.len().saturating_sub(self.pos)
            ))
        })?;
        self.pos = end;
        Ok(slice)
    }

    fn read_rle_length(&mut self, max_remaining: usize) -> Result<usize, RfbError> {
        let mut run = 1usize;
        loop {
            let b = self.read_u8()?;
            run = run.saturating_add(usize::from(b));
            if run > max_remaining {
                return Err(RfbError::ProtocolViolation(format!(
                    "TRLE/ZRLE RLE run {run} exceeds remaining tile pixels {max_remaining}"
                )));
            }
            if b < 255 {
                return Ok(run);
            }
        }
    }
}

/// Decodes a sequence of `tile_dim`-sized TRLE/ZRLE tiles from `data` into `fb` within `rect`.
fn decode_tiles_from_slice(
    data: &[u8],
    rect: Rect,
    tile_dim: u16,
    allow_palette_reuse: bool,
    tile_pixels: &mut Vec<u8>,
    fb: &mut dyn WritableFramebuffer,
) -> Result<(), RfbError> {
    rect.validate_bounds(fb.width(), fb.height())?;
    if rect.is_empty() {
        return Ok(());
    }

    let pf = fb.converter().src_format();
    let cpixel = CpixelLayout::from_pixel_format(pf);
    let cpixel_len = cpixel.byte_len();

    let mut reader = SliceReader::new(data);
    let mut palette = [[0u8; 4]; MAX_PALETTE_SIZE];
    let mut palette_len = 0usize;
    tile_pixels.resize(usize::from(tile_dim) * usize::from(tile_dim) * 4, 0);

    let mut ty: u16 = 0;
    while ty < rect.height {
        let th = (rect.height - ty).min(tile_dim);
        let mut tx: u16 = 0;
        while tx < rect.width {
            let tw = (rect.width - tx).min(tile_dim);
            let tile_rect = Rect::new(rect.x + tx, rect.y + ty, tw, th);
            let subenc = reader.read_u8()?;

            decode_single_tile(
                &mut reader,
                subenc,
                tile_rect,
                cpixel,
                cpixel_len,
                allow_palette_reuse,
                &mut palette,
                &mut palette_len,
                tile_pixels,
                fb,
            )?;

            tx = tx.saturating_add(tile_dim);
        }
        ty = ty.saturating_add(tile_dim);
    }

    fb.mark_dirty(rect);
    Ok(())
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
fn decode_single_tile(
    reader: &mut SliceReader<'_>,
    subenc: u8,
    tile_rect: Rect,
    cpixel: CpixelLayout,
    cpixel_len: usize,
    allow_palette_reuse: bool,
    palette: &mut [[u8; 4]; MAX_PALETTE_SIZE],
    palette_len: &mut usize,
    tile_pixels: &mut [u8],
    fb: &mut dyn WritableFramebuffer,
) -> Result<(), RfbError> {
    let tw = usize::from(tile_rect.width);
    let th = usize::from(tile_rect.height);
    let tile_count = tw * th;

    match subenc {
        // Raw tile
        0 => {
            let raw = reader.read_exact(tile_count * cpixel_len)?;
            let pixels = &mut tile_pixels[..tile_count * 4];
            cpixel.convert_row(raw, pixels, fb.converter(), fb.colour_map());
            write_tile_rows(tile_rect, &tile_pixels[..tile_count * 4], fb)
        }
        // Solid colour tile
        1 => {
            let raw = reader.read_exact(cpixel_len)?;
            let px = cpixel.convert(raw, fb.converter(), fb.colour_map());
            fb.fill_rect(tile_rect, px)
        }
        // Packed palette (2..=16 colours)
        2..=16 => {
            let pal_size = usize::from(subenc);
            read_palette(reader, pal_size, cpixel, cpixel_len, palette, fb)?;
            *palette_len = pal_size;
            decode_packed_palette_tile(reader, tile_rect, &palette[..pal_size], tile_pixels, fb)
        }
        // Reuse previous packed palette (TRLE only)
        127 if allow_palette_reuse => {
            let pal_size = *palette_len;
            if !(2..=16).contains(&pal_size) {
                return Err(RfbError::ProtocolViolation(format!(
                    "TRLE subencoding 127 requires prior packed palette of 2..=16 colours, got {pal_size}"
                )));
            }
            decode_packed_palette_tile(reader, tile_rect, &palette[..pal_size], tile_pixels, fb)
        }
        // Plain RLE
        128 => {
            let mut written = 0usize;
            while written < tile_count {
                let raw = reader.read_exact(cpixel_len)?;
                let px = cpixel.convert(raw, fb.converter(), fb.colour_map());
                let run = reader.read_rle_length(tile_count - written)?;
                for dst in tile_pixels[written * 4..(written + run) * 4]
                    .as_chunks_mut::<4>()
                    .0
                {
                    dst.copy_from_slice(&px);
                }
                written += run;
            }
            write_tile_rows(tile_rect, &tile_pixels[..tile_count * 4], fb)
        }
        // Reuse previous RLE palette (TRLE only)
        129 if allow_palette_reuse => {
            let pal_size = *palette_len;
            if pal_size < 2 {
                return Err(RfbError::ProtocolViolation(format!(
                    "TRLE subencoding 129 requires prior palette of >=2 colours, got {pal_size}"
                )));
            }
            decode_palette_rle_tile(reader, tile_rect, &palette[..pal_size], tile_pixels, fb)
        }
        // Palette RLE (2..=127 colours)
        130..=255 => {
            let pal_size = usize::from(subenc - 128);
            read_palette(reader, pal_size, cpixel, cpixel_len, palette, fb)?;
            *palette_len = pal_size;
            decode_palette_rle_tile(reader, tile_rect, &palette[..pal_size], tile_pixels, fb)
        }
        other => Err(RfbError::ProtocolViolation(format!(
            "unsupported TRLE/ZRLE tile subencoding {other}"
        ))),
    }
}

fn read_palette(
    reader: &mut SliceReader<'_>,
    pal_size: usize,
    cpixel: CpixelLayout,
    cpixel_len: usize,
    palette: &mut [[u8; 4]; MAX_PALETTE_SIZE],
    fb: &dyn WritableFramebuffer,
) -> Result<(), RfbError> {
    let raw = reader.read_exact(pal_size * cpixel_len)?;
    let conv = fb.converter();
    let cmap = fb.colour_map();
    for (slot, chunk) in palette[..pal_size]
        .iter_mut()
        .zip(raw.chunks_exact(cpixel_len))
    {
        *slot = cpixel.convert(chunk, conv, cmap);
    }
    Ok(())
}

fn decode_packed_palette_tile(
    reader: &mut SliceReader<'_>,
    tile_rect: Rect,
    palette: &[[u8; 4]],
    tile_pixels: &mut [u8],
    fb: &mut dyn WritableFramebuffer,
) -> Result<(), RfbError> {
    let tw = usize::from(tile_rect.width);
    let th = usize::from(tile_rect.height);
    let bits_per_index: usize = if palette.len() <= 2 {
        1
    } else if palette.len() <= 4 {
        2
    } else {
        4
    };
    let mask = (1u8 << bits_per_index) - 1;
    let pixels_per_byte = 8 / bits_per_index;
    let row_bytes = tw.div_ceil(pixels_per_byte);

    for row in 0..th {
        let packed = reader.read_exact(row_bytes)?;
        let out_row = &mut tile_pixels[row * tw * 4..(row + 1) * tw * 4];
        for col in 0..tw {
            let byte = packed[col / pixels_per_byte];
            let shift = 8 - bits_per_index * ((col % pixels_per_byte) + 1);
            let idx = usize::from((byte >> shift) & mask);
            let px = palette.get(idx).copied().ok_or_else(|| {
                RfbError::ProtocolViolation(format!(
                    "TRLE/ZRLE packed palette index {idx} out of range (len={})",
                    palette.len()
                ))
            })?;
            out_row[col * 4..(col + 1) * 4].copy_from_slice(&px);
        }
    }

    write_tile_rows(tile_rect, &tile_pixels[..tw * th * 4], fb)
}

fn decode_palette_rle_tile(
    reader: &mut SliceReader<'_>,
    tile_rect: Rect,
    palette: &[[u8; 4]],
    tile_pixels: &mut [u8],
    fb: &mut dyn WritableFramebuffer,
) -> Result<(), RfbError> {
    let tw = usize::from(tile_rect.width);
    let th = usize::from(tile_rect.height);
    let tile_count = tw * th;

    let mut written = 0usize;
    while written < tile_count {
        let tag = reader.read_u8()?;
        let idx = usize::from(tag & 0x7F);
        let px = palette.get(idx).copied().ok_or_else(|| {
            RfbError::ProtocolViolation(format!(
                "TRLE/ZRLE RLE palette index {idx} out of range (len={})",
                palette.len()
            ))
        })?;
        let run = if (tag & 0x80) != 0 {
            reader.read_rle_length(tile_count - written)?
        } else {
            1
        };
        for dst in tile_pixels[written * 4..(written + run) * 4]
            .as_chunks_mut::<4>()
            .0
        {
            dst.copy_from_slice(&px);
        }
        written += run;
    }

    write_tile_rows(tile_rect, &tile_pixels[..tile_count * 4], fb)
}

fn write_tile_rows(
    tile_rect: Rect,
    tile_pixels: &[u8],
    fb: &mut dyn WritableFramebuffer,
) -> Result<(), RfbError> {
    let row_bytes = usize::from(tile_rect.width) * 4;
    for dy in 0..tile_rect.height {
        let start = usize::from(dy) * row_bytes;
        fb.write_converted_row(
            tile_rect.x,
            tile_rect.y + dy,
            &tile_pixels[start..start + row_bytes],
        )?;
    }
    Ok(())
}

/// RFC 6143 §7.7.6 `ZRLE (16)` decoder with a persistent session zlib stream.
pub struct ZrleDecoder {
    decompressor: Decompress,
    compressed_buf: Vec<u8>,
    inflated_buf: Vec<u8>,
    tile_pixels: Vec<u8>,
}

impl std::fmt::Debug for ZrleDecoder {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ZrleDecoder")
            .field("total_in", &self.decompressor.total_in())
            .field("total_out", &self.decompressor.total_out())
            .finish_non_exhaustive()
    }
}

impl Default for ZrleDecoder {
    fn default() -> Self {
        Self::new()
    }
}

impl ZrleDecoder {
    /// Creates a new `ZRLE (16)` decoder with a persistent zlib context.
    #[must_use]
    pub fn new() -> Self {
        Self {
            decompressor: Decompress::new(true),
            compressed_buf: Vec::new(),
            inflated_buf: Vec::new(),
            tile_pixels: Vec::new(),
        }
    }

    /// Resets the persistent zlib context.
    pub fn reset(&mut self) {
        self.decompressor.reset(true);
    }

    /// Reads a `ZRLE (16)` rectangle (`u32 length` + zlib payload) and decodes tiles into `fb`.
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
                context: "ZRLE.compressed_length",
                actual: usize::MAX,
                limit: MAX_COMPRESSED_RECT_BYTES,
            }
        })?;
        if comp_len > MAX_COMPRESSED_RECT_BYTES {
            return Err(RfbError::LimitExceeded {
                context: "ZRLE.compressed_length",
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

        inflate_bounded(
            &mut self.decompressor,
            &self.compressed_buf,
            &mut self.inflated_buf,
            self.compressed_buf.len() * 4,
            MAX_DECOMPRESSED_RECT_BYTES,
        )?;
        decode_tiles_from_slice(
            &self.inflated_buf,
            rect,
            ZRLE_TILE_DIM,
            false,
            &mut self.tile_pixels,
            fb,
        )
    }
}

/// RFC 6143 §7.7.5 uncompressed `TRLE (15)` 16x16 tiled decoder.
#[derive(Debug, Default)]
pub struct TrleDecoder {
    tile_buf: Vec<u8>,
    tile_pixels: Vec<u8>,
}

impl TrleDecoder {
    /// Creates a new `TRLE (15)` decoder.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            tile_buf: Vec::new(),
            tile_pixels: Vec::new(),
        }
    }

    /// Reads an uncompressed `TRLE (15)` rectangle directly from `reader` and decodes into `fb`.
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

        self.tile_buf.clear();
        let cpixel_len = CpixelLayout::from_pixel_format(fb.converter().src_format()).byte_len();
        read_trle_rect_bytes(reader, rect, cpixel_len, &mut self.tile_buf).await?;
        decode_tiles_from_slice(
            &self.tile_buf,
            rect,
            TRLE_TILE_DIM,
            true,
            &mut self.tile_pixels,
            fb,
        )
    }
}

/// Reads the exact wire byte sequence for an uncompressed `TRLE (15)` rectangle into `out`.
///
/// Used both by [`TrleDecoder`] and by the async network wire framer (`P3.3.2`).
#[allow(clippy::too_many_lines)]
pub(crate) async fn read_trle_rect_bytes<R: AsyncRead + Unpin + Send>(
    reader: &mut R,
    rect: Rect,
    cpixel_len: usize,
    out: &mut Vec<u8>,
) -> Result<(), RfbError> {
    let mut prev_pal_size = 0usize;
    let mut ty: u16 = 0;

    while ty < rect.height {
        let th = usize::from((rect.height - ty).min(TRLE_TILE_DIM));
        let mut tx: u16 = 0;
        while tx < rect.width {
            let tw = usize::from((rect.width - tx).min(TRLE_TILE_DIM));
            let tile_count = tw * th;

            let mut sub_byte = [0u8; 1];
            reader.read_exact(&mut sub_byte).await?;
            let subenc = sub_byte[0];
            out.push(subenc);

            match subenc {
                0 => {
                    read_append(reader, tile_count * cpixel_len, out).await?;
                }
                1 => {
                    read_append(reader, cpixel_len, out).await?;
                }
                2..=16 => {
                    let pal_size = usize::from(subenc);
                    prev_pal_size = pal_size;
                    read_append(reader, pal_size * cpixel_len, out).await?;
                    let packed_len = packed_palette_byte_len(tw, th, pal_size);
                    read_append(reader, packed_len, out).await?;
                }
                127 => {
                    if !(2..=16).contains(&prev_pal_size) {
                        return Err(RfbError::ProtocolViolation(
                            "TRLE subencoding 127 without valid prior packed palette".to_owned(),
                        ));
                    }
                    let packed_len = packed_palette_byte_len(tw, th, prev_pal_size);
                    read_append(reader, packed_len, out).await?;
                }
                128 => {
                    let mut written = 0usize;
                    while written < tile_count {
                        read_append(reader, cpixel_len, out).await?;
                        let run = read_rle_run_append(reader, tile_count - written, out).await?;
                        written += run;
                    }
                }
                129 => {
                    if prev_pal_size < 2 {
                        return Err(RfbError::ProtocolViolation(
                            "TRLE subencoding 129 without valid prior RLE palette".to_owned(),
                        ));
                    }
                    read_palette_rle_runs(reader, tile_count, out).await?;
                }
                130..=255 => {
                    let pal_size = usize::from(subenc - 128);
                    prev_pal_size = pal_size;
                    read_append(reader, pal_size * cpixel_len, out).await?;
                    read_palette_rle_runs(reader, tile_count, out).await?;
                }
                other => {
                    return Err(RfbError::ProtocolViolation(format!(
                        "unsupported TRLE subencoding {other}"
                    )));
                }
            }

            tx = tx.saturating_add(TRLE_TILE_DIM);
        }
        ty = ty.saturating_add(TRLE_TILE_DIM);
    }

    Ok(())
}

const fn packed_palette_byte_len(tw: usize, th: usize, pal_size: usize) -> usize {
    let bits = if pal_size <= 2 {
        1
    } else if pal_size <= 4 {
        2
    } else {
        4
    };
    let pixels_per_byte = 8 / bits;
    tw.div_ceil(pixels_per_byte) * th
}

async fn read_palette_rle_runs<R: AsyncRead + Unpin + Send>(
    reader: &mut R,
    tile_count: usize,
    out: &mut Vec<u8>,
) -> Result<(), RfbError> {
    let mut written = 0usize;
    while written < tile_count {
        let mut tag = [0u8; 1];
        reader.read_exact(&mut tag).await?;
        out.push(tag[0]);
        let run = if (tag[0] & 0x80) != 0 {
            read_rle_run_append(reader, tile_count - written, out).await?
        } else {
            1
        };
        written += run;
    }
    Ok(())
}

async fn read_rle_run_append<R: AsyncRead + Unpin + Send>(
    reader: &mut R,
    max_remaining: usize,
    out: &mut Vec<u8>,
) -> Result<usize, RfbError> {
    let mut run = 1usize;
    loop {
        let mut b = [0u8; 1];
        reader.read_exact(&mut b).await?;
        out.push(b[0]);
        run = run.saturating_add(usize::from(b[0]));
        if run > max_remaining {
            return Err(RfbError::ProtocolViolation(format!(
                "TRLE RLE run {run} exceeds remaining tile pixels {max_remaining}"
            )));
        }
        if b[0] < 255 {
            return Ok(run);
        }
    }
}

async fn read_append<R: AsyncRead + Unpin + Send>(
    reader: &mut R,
    len: usize,
    out: &mut Vec<u8>,
) -> Result<(), RfbError> {
    if len == 0 {
        return Ok(());
    }
    let new_len = out.len().saturating_add(len);
    if new_len > MAX_DECOMPRESSED_RECT_BYTES {
        return Err(RfbError::LimitExceeded {
            context: "TRLE.rect_bytes",
            actual: new_len,
            limit: MAX_DECOMPRESSED_RECT_BYTES,
        });
    }
    let old_len = out.len();
    out.resize(new_len, 0);
    reader.read_exact(&mut out[old_len..]).await?;
    Ok(())
}
