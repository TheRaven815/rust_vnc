//! `Tight (7)` rectangles: one colour, palette, JPEG, or full colour with an optional gradient
//! filter.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError};

use flate2::Compress;
use jpeg_encoder::{ColorType, Encoder as JpegEncoder, SamplingFactor};
use rfb_core::{Rect, RfbError};
use rfb_framebuffer::OutputPixelOrder;

use super::palette::{MAX_COLOURS, Palette, pack_indices};
use super::pixels::{FrameView, Layout};
use super::{deflate, limit_exceeded};

/// Largest rectangle that is encoded as one piece. Small pieces are more often plain or fit a
/// palette.
pub(super) const TILE: (u16, u16) = (256, 128);

/// Data below this size is sent without zlib.
const MIN_TO_COMPRESS: usize = 12;
/// Largest length the compact form can express.
const MAX_COMPACT_LEN: usize = 0x003F_FFFF;

const FILL: u8 = 0x80;
const JPEG: u8 = 0x90;
/// Marks a filter byte after the control byte.
const HAS_FILTER: u8 = 0x40;
const FILTER_PALETTE: u8 = 1;
const FILTER_GRADIENT: u8 = 2;

/// Each kind of data has its own zlib stream, because it compresses best with its own history.
const STREAM_COPY: usize = 0;
const STREAM_MONO: usize = 1;
const STREAM_INDEXED: usize = 2;
const STREAM_GRADIENT: usize = 3;

/// JPEG is only for photo-like areas: its headers alone take about 600 bytes, and text gets
/// visible artifacts.
const MIN_JPEG_PIXELS: usize = 2048;
const MIN_JPEG_SIDE: u16 = 8;
/// More colours than this count as photo-like when the viewer accepts JPEG.
const MAX_COLOURS_WITH_JPEG: usize = 96;

/// Quality and chroma subsampling for the JPEG quality levels 0 to 9, as in `TigerVNC`.
const JPEG_LEVELS: [(u8, SamplingFactor); 10] = [
    (15, SamplingFactor::R_4_2_0),
    (29, SamplingFactor::R_4_2_0),
    (41, SamplingFactor::R_4_2_0),
    (42, SamplingFactor::R_4_2_2),
    (62, SamplingFactor::R_4_2_2),
    (77, SamplingFactor::R_4_2_2),
    (79, SamplingFactor::R_4_4_4),
    (86, SamplingFactor::R_4_4_4),
    (92, SamplingFactor::R_4_4_4),
    (100, SamplingFactor::R_4_4_4),
];

/// JPEG pieces of one captured frame. Viewers with the same quality level share them, so each
/// piece is compressed only once.
#[derive(Debug, Default)]
pub struct JpegTiles(Mutex<HashMap<JpegTile, Arc<[u8]>>>);

/// Area and quality level.
type JpegTile = (Rect, u8);

impl JpegTiles {
    fn get_or_encode(
        &self,
        view: FrameView<'_>,
        rect: Rect,
        level: u8,
        scratch: &mut Vec<u8>,
    ) -> Result<Arc<[u8]>, RfbError> {
        let key = (rect, level);
        let lock = || self.0.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(jpeg) = lock().get(&key) {
            return Ok(Arc::clone(jpeg));
        }
        scratch.clear();
        for row in view.rows(rect) {
            scratch.extend_from_slice(row);
        }
        let mut jpeg = Vec::with_capacity(16 * 1024);
        let (quality, sampling) = JPEG_LEVELS[usize::from(level).min(JPEG_LEVELS.len() - 1)];
        let mut encoder = JpegEncoder::new(&mut jpeg, quality);
        encoder.set_sampling_factor(sampling);
        let colours = match view.order {
            OutputPixelOrder::Rgba8 => ColorType::Rgba,
            OutputPixelOrder::Bgra8 => ColorType::Bgra,
        };
        encoder
            .encode(scratch, rect.width, rect.height, colours)
            .map_err(|err| RfbError::ProtocolViolation(format!("JPEG encode failed: {err}")))?;
        let jpeg: Arc<[u8]> = jpeg.into();
        lock().insert(key, Arc::clone(&jpeg));
        Ok(jpeg)
    }
}

#[cfg(test)]
impl JpegTiles {
    pub(super) fn len(&self) -> usize {
        self.0.lock().unwrap_or_else(PoisonError::into_inner).len()
    }
}

/// Zlib streams and buffers of one viewer.
pub(super) struct TightEncoder {
    pub(super) streams: [Compress; 4],
    /// Data before and after compression.
    raw: Vec<u8>,
    packed: Vec<u8>,
}

impl TightEncoder {
    pub(super) const fn new(streams: [Compress; 4]) -> Self {
        Self {
            streams,
            raw: Vec::new(),
            packed: Vec::new(),
        }
    }

    /// Appends the payload for `rect`, whose wire values are `pixels`. `jpeg` holds the quality
    /// level if the viewer accepts JPEG, and the pieces compressed so far.
    #[allow(clippy::too_many_arguments, clippy::cast_possible_truncation)]
    pub(super) fn encode(
        &mut self,
        view: FrameView<'_>,
        rect: Rect,
        pixels: &[u32],
        layout: Layout,
        jpeg: Option<(u8, &JpegTiles)>,
        palette: &mut Palette,
        indices: &mut Vec<u8>,
        out: &mut Vec<u8>,
    ) -> Result<(), RfbError> {
        let width = usize::from(rect.width);
        let jpeg = jpeg.filter(|_| {
            // The specification allows JPEG only for 16 and 32 bits per pixel.
            layout.len() > 1
                && pixels.len() >= MIN_JPEG_PIXELS
                && rect.width.min(rect.height) >= MIN_JPEG_SIDE
        });
        let limit = if jpeg.is_some() {
            MAX_COLOURS_WITH_JPEG
        } else {
            MAX_COLOURS
        };
        // Indices only pay off with several pixels per colour, and for 8-bit pixels only as bits.
        let limit = if layout.len() == 1 {
            2
        } else {
            limit.min(pixels.len() / 4).max(2)
        };
        if palette.fill(pixels, limit, indices) {
            let colours = palette.colours();
            if colours.len() == 1 {
                out.push(FILL);
                layout.write(colours, out);
                return Ok(());
            }
            let mono = colours.len() == 2;
            let stream = if mono { STREAM_MONO } else { STREAM_INDEXED };
            out.extend([
                HAS_FILTER | (stream as u8) << 4,
                FILTER_PALETTE,
                (colours.len() - 1) as u8,
            ]);
            layout.write(colours, out);
            if mono {
                self.raw.clear();
                pack_indices(indices, width, 1, &mut self.raw);
                return self.compress(stream, out);
            }
            return write_compressed(&mut self.streams[stream], indices, &mut self.packed, out);
        }

        if let Some((level, tiles)) = jpeg {
            let data = tiles.get_or_encode(view, rect, level, &mut self.raw)?;
            out.push(JPEG);
            write_compact_len(data.len(), out)?;
            out.extend_from_slice(&data);
            return Ok(());
        }

        self.raw.clear();
        layout.write(pixels, &mut self.raw);
        if matches!(layout, Layout::Three(_)) && is_smooth(&self.raw, width) {
            apply_gradient(&mut self.raw, width);
            out.extend([HAS_FILTER | (STREAM_GRADIENT as u8) << 4, FILTER_GRADIENT]);
            self.compress(STREAM_GRADIENT, out)
        } else {
            out.push((STREAM_COPY as u8) << 4);
            self.compress(STREAM_COPY, out)
        }
    }

    fn compress(&mut self, stream: usize, out: &mut Vec<u8>) -> Result<(), RfbError> {
        write_compressed(&mut self.streams[stream], &self.raw, &mut self.packed, out)
    }
}

fn write_compressed(
    stream: &mut Compress,
    data: &[u8],
    packed: &mut Vec<u8>,
    out: &mut Vec<u8>,
) -> Result<(), RfbError> {
    if data.len() < MIN_TO_COMPRESS {
        out.extend_from_slice(data);
        return Ok(());
    }
    packed.clear();
    deflate(stream, data, packed)?;
    write_compact_len(packed.len(), out)?;
    out.extend_from_slice(packed);
    Ok(())
}

/// Appends a length with 7 bits in the first two bytes and 8 bits in the third.
#[allow(clippy::cast_possible_truncation)]
fn write_compact_len(len: usize, out: &mut Vec<u8>) -> Result<(), RfbError> {
    if len > MAX_COMPACT_LEN {
        return Err(limit_exceeded("Tight.compact_length", len, MAX_COMPACT_LEN));
    }
    let low = (len & 0x7F) as u8;
    let middle = ((len >> 7) & 0x7F) as u8;
    match len {
        0..=0x7F => out.push(low),
        0x80..=0x3FFF => out.extend([low | 0x80, middle]),
        _ => out.extend([low | 0x80, middle | 0x80, (len >> 14) as u8]),
    }
    Ok(())
}

/// Value the gradient filter expects at one channel of a pixel.
fn predict(left: u8, above: u8, above_left: u8) -> u8 {
    let sum = i16::from(left) + i16::from(above) - i16::from(above_left);
    u8::try_from(sum.clamp(0, 255)).unwrap_or(0)
}

/// Whether the gradient filter will help: neighbours differ, but only a little. Areas with many
/// equal neighbours compress better without it.
fn is_smooth(rgb: &[u8], width: usize) -> bool {
    const ROW_STEP: usize = 8;
    const MAX_AVERAGE_ERROR: usize = 6;
    let rows: Vec<&[u8]> = rgb.chunks_exact(width * 3).collect();
    let (mut pixels, mut equal, mut error) = (0usize, 0usize, 0usize);
    for pair in rows.windows(2).step_by(ROW_STEP) {
        let (above, row) = (pair[0], pair[1]);
        for at in (3..row.len()).step_by(3) {
            pixels += 1;
            equal += usize::from(row[at..at + 3] == row[at - 3..at]);
            for i in at..at + 3 {
                error += usize::from(row[i].abs_diff(predict(row[i - 3], above[i], above[i - 3])));
            }
        }
    }
    pixels > 0 && equal * 4 < pixels && error < pixels * 3 * MAX_AVERAGE_ERROR
}

/// Replaces every value by its difference from the prediction.
fn apply_gradient(rgb: &mut [u8], width: usize) {
    let stride = width * 3;
    // Backwards, so that the neighbours still have their original values.
    for i in (0..rgb.len()).rev() {
        let (first_column, first_row) = (i % stride < 3, i < stride);
        let left = if first_column { 0 } else { rgb[i - 3] };
        let above = if first_row { 0 } else { rgb[i - stride] };
        let above_left = if first_column || first_row {
            0
        } else {
            rgb[i - stride - 3]
        };
        rgb[i] = rgb[i].wrapping_sub(predict(left, above, above_left));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compact_lengths_use_one_to_three_bytes() -> Result<(), RfbError> {
        for (len, expected) in [
            (0x7F, &[0x7F][..]),
            (0x80, &[0x80, 0x01]),
            (10_000, &[0x90, 0x4E]),
            (0x4000, &[0x80, 0x80, 0x01]),
            (MAX_COMPACT_LEN, &[0xFF, 0xFF, 0xFF]),
        ] {
            let mut out = Vec::new();
            write_compact_len(len, &mut out)?;
            assert_eq!(out, expected, "{len}");
        }
        assert!(write_compact_len(MAX_COMPACT_LEN + 1, &mut Vec::new()).is_err());
        Ok(())
    }

    #[test]
    #[allow(clippy::cast_possible_truncation)]
    fn gradient_is_only_for_slowly_changing_areas() {
        let area = |colour: fn(usize, usize) -> u8| -> Vec<u8> {
            (0..64 * 64)
                .flat_map(|i| [colour(i % 64, i / 64); 3])
                .collect()
        };
        assert!(is_smooth(&area(|x, y| (x * 2 + y) as u8), 64));
        assert!(!is_smooth(&area(|_, y| y as u8), 64), "equal neighbours");
        assert!(!is_smooth(&area(|x, y| (x * x * 31 + y * 97) as u8), 64));
    }
}
