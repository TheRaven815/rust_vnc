//! Standalone `JPEG (21)` pure-Rust decoder (`zune-jpeg`) and `VideoDecoder` trait scaffold
//! for future optional `--features h264` video encodings (`20` / `50`).

use rfb_core::{Encoding, Rect, RfbError};
use rfb_framebuffer::WritableFramebuffer;
use tokio::io::{AsyncRead, AsyncReadExt};
use zune_jpeg::JpegDecoder as ZuneJpeg;
use zune_jpeg::zune_core::colorspace::ColorSpace;
use zune_jpeg::zune_core::options::DecoderOptions;

use crate::zlib::MAX_COMPRESSED_RECT_BYTES;

/// Decodes a JPEG byte slice into RGB pixels and blits them into `fb` at `rect`.
///
/// Uses pure-Rust `zune-jpeg` by default (zero C/CMake/NASM dependencies).
pub(crate) fn decode_jpeg_into_rect(
    jpeg_bytes: &[u8],
    rect: Rect,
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

    let pixels = decoder
        .decode()
        .map_err(|err| RfbError::ProtocolViolation(format!("JPEG decode failed: {err}")))?;

    let order = fb.output_order();
    let mut row_out = vec![0u8; w * 4];
    let expected_rgb = w.saturating_mul(h).saturating_mul(3);
    let expected_luma = w.saturating_mul(h);

    if pixels.len() >= expected_rgb {
        let row_rgb_len = w * 3;
        for dy in 0..rect.height {
            let src_start = usize::from(dy) * row_rgb_len;
            let src_row = &pixels[src_start..src_start + row_rgb_len];
            for (src_px, dst_px) in src_row
                .as_chunks::<3>()
                .0
                .iter()
                .zip(row_out.as_chunks_mut::<4>().0.iter_mut())
            {
                *dst_px = order.pack_rgb(src_px[0], src_px[1], src_px[2]);
            }
            fb.write_converted_row(rect.x, rect.y + dy, &row_out)?;
        }
    } else if pixels.len() == expected_luma {
        for dy in 0..rect.height {
            let src_start = usize::from(dy) * w;
            let src_row = &pixels[src_start..src_start + w];
            for (&luma, dst_px) in src_row
                .iter()
                .zip(row_out.as_chunks_mut::<4>().0.iter_mut())
            {
                *dst_px = order.pack_rgb(luma, luma, luma);
            }
            fb.write_converted_row(rect.x, rect.y + dy, &row_out)?;
        }
    } else {
        return Err(RfbError::ProtocolViolation(format!(
            "JPEG output truncated: expected {expected_rgb} (RGB) or {expected_luma} (Luma) bytes, got {}",
            pixels.len()
        )));
    }

    fb.mark_dirty(rect);
    Ok(())
}

/// Standalone `JPEG (21)` rectangle decoder (`u32 length` + JPEG bitstream).
#[derive(Debug, Default)]
pub struct JpegDecoder {
    buf: Vec<u8>,
}

impl JpegDecoder {
    /// Creates a new standalone `JPEG (21)` decoder.
    #[must_use]
    pub const fn new() -> Self {
        Self { buf: Vec::new() }
    }

    /// Reads a standalone `JPEG (21)` rectangle from `reader` and writes pixels into `fb`.
    pub async fn decode<R: AsyncRead + Unpin + Send>(
        &mut self,
        reader: &mut R,
        rect: Rect,
        fb: &mut dyn WritableFramebuffer,
    ) -> Result<(), RfbError> {
        rect.validate_bounds(fb.width(), fb.height())?;

        let mut len_bytes = [0u8; 4];
        reader.read_exact(&mut len_bytes).await?;
        let jpeg_len = usize::try_from(u32::from_be_bytes(len_bytes)).map_err(|_| {
            RfbError::LimitExceeded {
                context: "Jpeg.length",
                actual: usize::MAX,
                limit: MAX_COMPRESSED_RECT_BYTES,
            }
        })?;
        if jpeg_len > MAX_COMPRESSED_RECT_BYTES {
            return Err(RfbError::LimitExceeded {
                context: "Jpeg.length",
                actual: jpeg_len,
                limit: MAX_COMPRESSED_RECT_BYTES,
            });
        }

        self.buf.resize(jpeg_len, 0);
        if jpeg_len > 0 {
            reader.read_exact(&mut self.buf).await?;
        }

        decode_jpeg_into_rect(&self.buf, rect, fb)
    }
}

/// RFB `OpenH264 (50)` / `H.264 (20)` frame header flags.
pub mod h264_flags {
    /// Reset the decoder context for this rectangle (`0x01`).
    pub const RESET_CONTEXT: u32 = 0x01;
    /// Reset all active H.264 decoder contexts (`0x02`).
    pub const RESET_ALL_CONTEXTS: u32 = 0x02;
}

/// Wire header parsed from an RFB `OpenH264 (50)` / `H.264 (20)` rectangle payload.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct H264FrameHeader {
    /// Byte length of the Annex-B NAL bitstream following this 8-byte header.
    pub payload_len: u32,
    /// Decoder control flags ([`h264_flags`]).
    pub flags: u32,
}

impl H264FrameHeader {
    /// Fixed wire size of the H.264 rectangle header (`u32 len + u32 flags = 8` bytes).
    pub const WIRE_LEN: usize = 8;

    /// Parses an 8-byte big-endian H.264 rectangle header.
    #[must_use]
    pub const fn from_be_bytes(bytes: [u8; Self::WIRE_LEN]) -> Self {
        let payload_len = u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
        let flags = u32::from_be_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
        Self { payload_len, flags }
    }
}

/// Counts Annex-B NAL units (`0x00 0x00 0x01` or `0x00 0x00 0x00 0x01`) inside `bitstream`.
#[must_use]
pub fn count_annex_b_nal_units(bitstream: &[u8]) -> usize {
    let mut count = 0usize;
    let mut i = 0usize;
    while i + 3 <= bitstream.len() {
        if bitstream[i] == 0 && bitstream[i + 1] == 0 {
            if bitstream[i + 2] == 1 {
                count += 1;
                i += 3;
                continue;
            }
            if i + 4 <= bitstream.len() && bitstream[i + 2] == 0 && bitstream[i + 3] == 1 {
                count += 1;
                i += 4;
                continue;
            }
        }
        i += 1;
    }
    count
}

/// Abstraction for video-stream RFB decoders (such as optional `--features h264`
/// supporting `OpenH264` / `H.264` encodings `20` and `50`).
pub trait VideoDecoder: Send + std::fmt::Debug {
    /// Human-readable codec name (e.g. `"H.264"`).
    fn codec_name(&self) -> &'static str;

    /// RFB encoding identifier handled by this decoder, if mapped to a standard [`Encoding`].
    fn encoding(&self) -> Option<Encoding>;

    /// Decodes a single video frame payload into `fb` within `rect`.
    fn decode_frame(
        &mut self,
        rect: Rect,
        payload: &[u8],
        fb: &mut dyn WritableFramebuffer,
    ) -> Result<(), RfbError>;

    /// Resets decoder reference frames (e.g. after `DesktopSize` resize).
    fn reset(&mut self);
}

/// Placeholder no-op [`VideoDecoder`] used when optional native video features are disabled.
#[derive(Debug, Default, Clone, Copy)]
pub struct UnavailableVideoDecoder;

impl VideoDecoder for UnavailableVideoDecoder {
    fn codec_name(&self) -> &'static str {
        "none (pure-Rust build)"
    }

    fn encoding(&self) -> Option<Encoding> {
        None
    }

    fn decode_frame(
        &mut self,
        _rect: Rect,
        _payload: &[u8],
        _fb: &mut dyn WritableFramebuffer,
    ) -> Result<(), RfbError> {
        Err(RfbError::UnsupportedEncoding(Encoding::OpenH264.to_i32()))
    }

    fn reset(&mut self) {}
}

/// Stateful RFB `H.264 (20)` / `OpenH264 (50)` rectangle decoder delegating Annex-B payloads
/// to a pluggable [`VideoDecoder`] backend (defaulting to [`UnavailableVideoDecoder`] in
/// 100% pure-Rust builds).
#[derive(Debug)]
pub struct H264Decoder {
    backend: Box<dyn VideoDecoder>,
    buf: Vec<u8>,
}

impl Default for H264Decoder {
    fn default() -> Self {
        Self::new()
    }
}

impl H264Decoder {
    /// Creates an `H264Decoder` using the default compiled [`VideoDecoder`] backend.
    #[must_use]
    pub fn new() -> Self {
        Self::with_backend(Box::new(UnavailableVideoDecoder))
    }

    /// Creates an `H264Decoder` backed by a custom [`VideoDecoder`] implementation.
    #[must_use]
    pub fn with_backend(backend: Box<dyn VideoDecoder>) -> Self {
        Self {
            backend,
            buf: Vec::new(),
        }
    }

    /// Returns whether a live H.264 decoder backend is attached.
    #[must_use]
    pub fn is_available(&self) -> bool {
        self.backend.encoding().is_some()
    }

    /// Resets the underlying video decoder state.
    pub fn reset(&mut self) {
        self.backend.reset();
    }

    /// Reads an `OpenH264 (50)` / `H.264 (20)` framed rectangle (`u32 len + u32 flags + NALs`)
    /// from `reader` and dispatches the bitstream to the configured [`VideoDecoder`].
    pub async fn decode<R: AsyncRead + Unpin + Send>(
        &mut self,
        reader: &mut R,
        rect: Rect,
        fb: &mut dyn WritableFramebuffer,
    ) -> Result<(), RfbError> {
        rect.validate_bounds(fb.width(), fb.height())?;

        let mut hdr_bytes = [0u8; H264FrameHeader::WIRE_LEN];
        reader.read_exact(&mut hdr_bytes).await?;
        let hdr = H264FrameHeader::from_be_bytes(hdr_bytes);
        if (hdr.flags & (h264_flags::RESET_CONTEXT | h264_flags::RESET_ALL_CONTEXTS)) != 0 {
            self.backend.reset();
        }

        let payload_len =
            usize::try_from(hdr.payload_len).map_err(|_| RfbError::LimitExceeded {
                context: "H264.length",
                actual: usize::MAX,
                limit: MAX_COMPRESSED_RECT_BYTES,
            })?;
        if payload_len > MAX_COMPRESSED_RECT_BYTES {
            return Err(RfbError::LimitExceeded {
                context: "H264.length",
                actual: payload_len,
                limit: MAX_COMPRESSED_RECT_BYTES,
            });
        }

        self.buf.resize(payload_len, 0);
        if payload_len > 0 {
            reader.read_exact(&mut self.buf).await?;
        }
        if payload_len > 0 && count_annex_b_nal_units(&self.buf) == 0 {
            return Err(RfbError::ProtocolViolation(
                "H.264 rectangle payload contains no Annex-B NAL start codes".to_owned(),
            ));
        }

        self.backend.decode_frame(rect, &self.buf, fb)
    }
}
