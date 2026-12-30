//! `JPEG (21)` decoder based on `zune-jpeg`.

use rfb_core::{Rect, RfbError};
use rfb_framebuffer::WritableFramebuffer;
use tokio::io::AsyncRead;
use zune_jpeg::JpegDecoder as ZuneJpeg;
use zune_jpeg::zune_core::colorspace::ColorSpace;
use zune_jpeg::zune_core::options::DecoderOptions;

use crate::wire::read_compressed;

/// Buffers for decoded JPEG pixels, kept between rectangles.
#[derive(Debug, Default)]
pub(crate) struct JpegBuffers {
    pixels: Vec<u8>,
    row: Vec<u8>,
}

impl JpegBuffers {
    pub(crate) const fn new() -> Self {
        Self {
            pixels: Vec::new(),
            row: Vec::new(),
        }
    }
}

/// Decodes a JPEG byte slice into RGB pixels and blits them into `fb` at `rect`.
///
/// Uses pure-Rust `zune-jpeg`.
pub(crate) fn decode_jpeg_into_rect(
    jpeg_bytes: &[u8],
    rect: Rect,
    JpegBuffers { pixels, row }: &mut JpegBuffers,
    fb: &mut dyn WritableFramebuffer,
) -> Result<(), RfbError> {
    rect.validate_bounds(fb.width(), fb.height())?;
    if rect.is_empty() {
        return Ok(());
    }

    let options = DecoderOptions::default()
        .set_max_width(usize::from(rect.width))
        .set_max_height(usize::from(rect.height))
        .jpeg_set_out_colorspace(ColorSpace::RGB);
    let mut decoder = ZuneJpeg::new_with_options(std::io::Cursor::new(jpeg_bytes), options);
    // Validate JPEG header dimensions BEFORE allocating or decoding pixel buffers so a small
    // crafted JPEG claiming huge dimensions cannot cause an OOM allocation.
    decoder
        .decode_headers()
        .map_err(|err| RfbError::ProtocolViolation(format!("JPEG header decode failed: {err}")))?;
    let (w, h) = decoder.dimensions().ok_or_else(|| {
        RfbError::ProtocolViolation("JPEG header did not contain image dimensions".to_owned())
    })?;
    if w != usize::from(rect.width) || h != usize::from(rect.height) {
        return Err(RfbError::ProtocolViolation(format!(
            "JPEG dimensions {w}x{h} do not match rect {}x{}",
            rect.width, rect.height
        )));
    }

    let rgb = w * h * 3;
    let size = decoder.output_buffer_size().unwrap_or(0);
    if size != rgb && size != w * h {
        return Err(RfbError::ProtocolViolation(format!(
            "unexpected JPEG output size {size} for {w}x{h} pixels"
        )));
    }
    pixels.resize(size, 0);
    decoder
        .decode_into(pixels)
        .map_err(|err| RfbError::ProtocolViolation(format!("JPEG decode failed: {err}")))?;

    let order = fb.output_order();
    row.resize(w * 4, 0);
    for (y, src) in (rect.y..).zip(pixels.chunks_exact(size / h)) {
        if size == rgb {
            order.pack_rgb_row(src, row);
        } else {
            for (&luma, dst) in src.iter().zip(row.as_chunks_mut::<4>().0) {
                *dst = [luma, luma, luma, 0xFF];
            }
        }
        fb.write_converted_row(rect.x, y, row)?;
    }

    fb.mark_dirty(rect);
    Ok(())
}

/// Standalone `JPEG (21)` rectangle decoder (`u32 length` + JPEG bitstream).
#[derive(Debug, Default)]
pub struct JpegDecoder {
    buf: Vec<u8>,
    buffers: JpegBuffers,
}

impl JpegDecoder {
    /// Creates a new standalone `JPEG (21)` decoder.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            buf: Vec::new(),
            buffers: JpegBuffers::new(),
        }
    }

    /// Reads a standalone `JPEG (21)` rectangle from `reader` and writes pixels into `fb`.
    pub async fn decode<R: AsyncRead + Unpin + Send>(
        &mut self,
        reader: &mut R,
        rect: Rect,
        fb: &mut dyn WritableFramebuffer,
    ) -> Result<(), RfbError> {
        rect.validate_bounds(fb.width(), fb.height())?;

        read_compressed(reader, &mut self.buf).await?;
        decode_jpeg_into_rect(&self.buf, rect, &mut self.buffers, fb)
    }
}
