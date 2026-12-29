//! RFB rectangle decoders (`Raw`, `CopyRect`, `RRE`, `Hextile`, `Zlib`, `TRLE`, `ZRLE`,
//! `Tight` + pure-Rust `JPEG`), wire payload framing, and adaptive `QualSelector`.

#![forbid(unsafe_code)]

pub mod copyrect;
pub mod framing;
pub mod hextile;
pub mod jpeg;
pub mod quality;
pub mod raw;
pub mod rre;
pub mod tight;
pub mod zlib;
pub mod zlibhex;
pub mod zrle;

use std::future::Future;

use rfb_core::{Encoding, EncodingId, Rect, RectHeader, RfbError};
use rfb_framebuffer::WritableFramebuffer;
use tokio::io::AsyncRead;

pub use copyrect::CopyRectDecoder;
pub use framing::read_rect_payload;
pub use hextile::HextileDecoder;
pub use jpeg::{
    H264Decoder, H264FrameHeader, JpegDecoder, UnavailableVideoDecoder, VideoDecoder,
    count_annex_b_nal_units, h264_flags,
};
pub use quality::{ColorLevel, QualSelector, QualityMode, QualityProfile, QualityTier};
pub use raw::RawDecoder;
pub use rre::{CoRreDecoder, RreDecoder};
pub use tight::TightDecoder;
pub use zlib::{MAX_COMPRESSED_RECT_BYTES, MAX_DECOMPRESSED_RECT_BYTES, ZlibDecoder};
pub use zlibhex::ZlibHexDecoder;
pub use zrle::{TrleDecoder, ZrleDecoder};

/// Common trait for stateful RFB rectangle decoders.
pub trait Decoder: Send {
    /// Encoding handled by this decoder.
    fn encoding(&self) -> Encoding;

    /// Decodes a single rectangle payload from `reader` into `fb`.
    fn decode_rect<'a, R: AsyncRead + Unpin + Send>(
        &'a mut self,
        reader: &'a mut R,
        rect: Rect,
        fb: &'a mut dyn WritableFramebuffer,
    ) -> impl Future<Output = Result<(), RfbError>> + Send + 'a;
}

impl Decoder for RawDecoder {
    fn encoding(&self) -> Encoding {
        Encoding::Raw
    }

    fn decode_rect<'a, R: AsyncRead + Unpin + Send>(
        &'a mut self,
        reader: &'a mut R,
        rect: Rect,
        fb: &'a mut dyn WritableFramebuffer,
    ) -> impl Future<Output = Result<(), RfbError>> + Send + 'a {
        self.decode(reader, rect, fb)
    }
}

impl Decoder for CopyRectDecoder {
    fn encoding(&self) -> Encoding {
        Encoding::CopyRect
    }

    fn decode_rect<'a, R: AsyncRead + Unpin + Send>(
        &'a mut self,
        reader: &'a mut R,
        rect: Rect,
        fb: &'a mut dyn WritableFramebuffer,
    ) -> impl Future<Output = Result<(), RfbError>> + Send + 'a {
        Self::decode(reader, rect, fb)
    }
}

impl Decoder for RreDecoder {
    fn encoding(&self) -> Encoding {
        Encoding::Rre
    }

    fn decode_rect<'a, R: AsyncRead + Unpin + Send>(
        &'a mut self,
        reader: &'a mut R,
        rect: Rect,
        fb: &'a mut dyn WritableFramebuffer,
    ) -> impl Future<Output = Result<(), RfbError>> + Send + 'a {
        Self::decode(reader, rect, fb)
    }
}

impl Decoder for CoRreDecoder {
    fn encoding(&self) -> Encoding {
        Encoding::CoRre
    }

    fn decode_rect<'a, R: AsyncRead + Unpin + Send>(
        &'a mut self,
        reader: &'a mut R,
        rect: Rect,
        fb: &'a mut dyn WritableFramebuffer,
    ) -> impl Future<Output = Result<(), RfbError>> + Send + 'a {
        Self::decode(reader, rect, fb)
    }
}

impl Decoder for ZlibHexDecoder {
    fn encoding(&self) -> Encoding {
        Encoding::ZlibHex
    }

    fn decode_rect<'a, R: AsyncRead + Unpin + Send>(
        &'a mut self,
        reader: &'a mut R,
        rect: Rect,
        fb: &'a mut dyn WritableFramebuffer,
    ) -> impl Future<Output = Result<(), RfbError>> + Send + 'a {
        self.decode(reader, rect, fb)
    }
}

impl Decoder for H264Decoder {
    fn encoding(&self) -> Encoding {
        Encoding::OpenH264
    }

    fn decode_rect<'a, R: AsyncRead + Unpin + Send>(
        &'a mut self,
        reader: &'a mut R,
        rect: Rect,
        fb: &'a mut dyn WritableFramebuffer,
    ) -> impl Future<Output = Result<(), RfbError>> + Send + 'a {
        self.decode(reader, rect, fb)
    }
}

impl Decoder for HextileDecoder {
    fn encoding(&self) -> Encoding {
        Encoding::Hextile
    }

    fn decode_rect<'a, R: AsyncRead + Unpin + Send>(
        &'a mut self,
        reader: &'a mut R,
        rect: Rect,
        fb: &'a mut dyn WritableFramebuffer,
    ) -> impl Future<Output = Result<(), RfbError>> + Send + 'a {
        self.decode(reader, rect, fb)
    }
}

impl Decoder for ZlibDecoder {
    fn encoding(&self) -> Encoding {
        Encoding::Zlib
    }

    fn decode_rect<'a, R: AsyncRead + Unpin + Send>(
        &'a mut self,
        reader: &'a mut R,
        rect: Rect,
        fb: &'a mut dyn WritableFramebuffer,
    ) -> impl Future<Output = Result<(), RfbError>> + Send + 'a {
        self.decode(reader, rect, fb)
    }
}

impl Decoder for TrleDecoder {
    fn encoding(&self) -> Encoding {
        Encoding::Trle
    }

    fn decode_rect<'a, R: AsyncRead + Unpin + Send>(
        &'a mut self,
        reader: &'a mut R,
        rect: Rect,
        fb: &'a mut dyn WritableFramebuffer,
    ) -> impl Future<Output = Result<(), RfbError>> + Send + 'a {
        self.decode(reader, rect, fb)
    }
}

impl Decoder for ZrleDecoder {
    fn encoding(&self) -> Encoding {
        Encoding::Zrle
    }

    fn decode_rect<'a, R: AsyncRead + Unpin + Send>(
        &'a mut self,
        reader: &'a mut R,
        rect: Rect,
        fb: &'a mut dyn WritableFramebuffer,
    ) -> impl Future<Output = Result<(), RfbError>> + Send + 'a {
        self.decode(reader, rect, fb)
    }
}

impl Decoder for TightDecoder {
    fn encoding(&self) -> Encoding {
        Encoding::Tight
    }

    fn decode_rect<'a, R: AsyncRead + Unpin + Send>(
        &'a mut self,
        reader: &'a mut R,
        rect: Rect,
        fb: &'a mut dyn WritableFramebuffer,
    ) -> impl Future<Output = Result<(), RfbError>> + Send + 'a {
        self.decode(reader, rect, fb)
    }
}

impl Decoder for JpegDecoder {
    fn encoding(&self) -> Encoding {
        Encoding::Jpeg
    }

    fn decode_rect<'a, R: AsyncRead + Unpin + Send>(
        &'a mut self,
        reader: &'a mut R,
        rect: Rect,
        fb: &'a mut dyn WritableFramebuffer,
    ) -> impl Future<Output = Result<(), RfbError>> + Send + 'a {
        self.decode(reader, rect, fb)
    }
}

/// Dispatches incoming [`RectHeader`] rectangles to the matching encoding decoder,
/// returning [`RfbError::UnsupportedEncoding`] cleanly on unknown IDs.
#[derive(Debug, Default)]
pub struct Dispatcher {
    raw: RawDecoder,
    copy_rect: CopyRectDecoder,
    rre: RreDecoder,
    corre: CoRreDecoder,
    hextile: HextileDecoder,
    zlib: ZlibDecoder,
    zlibhex: ZlibHexDecoder,
    trle: TrleDecoder,
    zrle: ZrleDecoder,
    tight: TightDecoder,
    jpeg: JpegDecoder,
    h264: H264Decoder,
}

impl Dispatcher {
    /// Creates a new decoder dispatcher supporting all P1–P3 pure-Rust RFB encodings
    /// (`Raw`, `CopyRect`, `RRE`, `CoRRE`, `Hextile`, `Zlib`, `ZlibHex`, `TRLE`, `ZRLE`,
    /// `Tight`, `JPEG`, plus pluggable `H.264` / `OpenH264`).
    #[must_use]
    pub fn new() -> Self {
        Self {
            raw: RawDecoder::new(),
            copy_rect: CopyRectDecoder,
            rre: RreDecoder,
            corre: CoRreDecoder,
            hextile: HextileDecoder::new(),
            zlib: ZlibDecoder::new(),
            zlibhex: ZlibHexDecoder::new(),
            trle: TrleDecoder::new(),
            zrle: ZrleDecoder::new(),
            tight: TightDecoder::new(),
            jpeg: JpegDecoder::new(),
            h264: H264Decoder::new(),
        }
    }

    /// Replaces the pluggable [`VideoDecoder`] backend used for `H.264 (20)` / `OpenH264 (50)`.
    pub fn set_video_decoder(&mut self, backend: Box<dyn VideoDecoder>) {
        self.h264 = H264Decoder::with_backend(backend);
    }

    /// Resets all persistent zlib compression contexts and video reference frames.
    pub fn reset_streams(&mut self) {
        self.zlib.reset();
        self.zlibhex.reset();
        self.zrle.reset();
        self.tight.reset();
        self.h264.reset();
    }

    /// Returns the modern default P3 encoding preference list (`Tight`, `ZRLE`, `CopyRect`,
    /// `Hextile`, `Zlib`, `TRLE`, `JPEG`, `RRE`, `Raw`).
    #[must_use]
    pub fn default_encodings() -> Vec<EncodingId> {
        QualityProfile::for_tier(QualityTier::High).pixel_encodings
    }

    /// Returns the legacy MVP encoding preference list (`Hextile`, `CopyRect`, `RRE`, `Raw`).
    #[must_use]
    pub fn default_mvp_encodings() -> Vec<EncodingId> {
        vec![
            EncodingId::Encoding(Encoding::Hextile),
            EncodingId::Encoding(Encoding::CopyRect),
            EncodingId::Encoding(Encoding::Rre),
            EncodingId::Encoding(Encoding::Raw),
        ]
    }

    /// Dispatches a rectangle to the appropriate decoder based on `header.encoding`.
    pub async fn dispatch<R: AsyncRead + Unpin + Send>(
        &mut self,
        header: RectHeader,
        reader: &mut R,
        fb: &mut dyn WritableFramebuffer,
    ) -> Result<(), RfbError> {
        match header.encoding {
            EncodingId::Encoding(Encoding::Raw) => {
                self.raw.decode_rect(reader, header.rect, fb).await
            }
            EncodingId::Encoding(Encoding::CopyRect) => {
                self.copy_rect.decode_rect(reader, header.rect, fb).await
            }
            EncodingId::Encoding(Encoding::Rre) => {
                self.rre.decode_rect(reader, header.rect, fb).await
            }
            EncodingId::Encoding(Encoding::CoRre) => {
                self.corre.decode_rect(reader, header.rect, fb).await
            }
            EncodingId::Encoding(Encoding::Hextile) => {
                self.hextile.decode_rect(reader, header.rect, fb).await
            }
            EncodingId::Encoding(Encoding::Zlib) => {
                self.zlib.decode_rect(reader, header.rect, fb).await
            }
            EncodingId::Encoding(Encoding::ZlibHex) => {
                self.zlibhex.decode_rect(reader, header.rect, fb).await
            }
            EncodingId::Encoding(Encoding::Trle) => {
                self.trle.decode_rect(reader, header.rect, fb).await
            }
            EncodingId::Encoding(Encoding::Zrle) => {
                self.zrle.decode_rect(reader, header.rect, fb).await
            }
            EncodingId::Encoding(Encoding::Tight) => {
                self.tight.decode_rect(reader, header.rect, fb).await
            }
            EncodingId::Encoding(Encoding::Jpeg) => {
                self.jpeg.decode_rect(reader, header.rect, fb).await
            }
            EncodingId::Encoding(Encoding::H264 | Encoding::OpenH264) => {
                self.h264.decode_rect(reader, header.rect, fb).await
            }
            other => Err(RfbError::UnsupportedEncoding(i32::from(other))),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, Instant};

    use flate2::{Compress, Compression, FlushCompress};
    use rfb_core::{CloseReason, PixelFormat};
    use rfb_framebuffer::{FullFramePixelBuffer, OutputPixelOrder};

    use super::*;

    fn zlib_compress_sync(comp: &mut Compress, input: &[u8]) -> Vec<u8> {
        let mut out = vec![0u8; input.len() + 128];
        let before_out = comp.total_out();
        let _ = comp.compress(input, &mut out, FlushCompress::Sync);
        let produced = usize::try_from(comp.total_out() - before_out).unwrap_or(0);
        out.truncate(produced);
        out
    }

    fn write_compact_len(len: usize, dst: &mut Vec<u8>) {
        if len < 0x80 {
            dst.push(u8::try_from(len).unwrap_or(0));
        } else if len < 0x4000 {
            dst.push(u8::try_from((len & 0x7F) | 0x80).unwrap_or(0));
            dst.push(u8::try_from((len >> 7) & 0x7F).unwrap_or(0));
        } else {
            dst.push(u8::try_from((len & 0x7F) | 0x80).unwrap_or(0));
            dst.push(u8::try_from(((len >> 7) & 0x7F) | 0x80).unwrap_or(0));
            dst.push(u8::try_from((len >> 14) & 0xFF).unwrap_or(0));
        }
    }

    /// Minimal valid 1x1 baseline RGB JPEG bitstream (single pixel ~red/orange).
    fn minimal_1x1_jpeg() -> Vec<u8> {
        vec![
            0xFF, 0xD8, // SOI
            0xFF, 0xE0, 0x00, 0x10, b'J', b'F', b'I', b'F', 0x00, 0x01, 0x01, 0x00, 0x00, 0x01,
            0x00, 0x01, 0x00, 0x00, // APP0
            0xFF, 0xDB, 0x00, 0x43, 0x00, // DQT table 0 (all 1s)
            1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
            1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
            1, 1, 1, 1, 1, 1, // 64 quant entries
            0xFF, 0xC0, 0x00, 0x0B, 0x08, 0x00, 0x01, 0x00, 0x01, 0x01, 0x01, 0x11,
            0x00, // SOF0: 1x1 grayscale (zune-jpeg expands to RGB)
            0xFF, 0xC4, 0x00, 0x14, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // DHT DC0: symbol 0 -> code 0
            0xFF, 0xC4, 0x00, 0x14, 0x10, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // DHT AC0: EOB 0x00 -> code 0
            0xFF, 0xDA, 0x00, 0x08, 0x01, 0x01, 0x00, 0x00, 0x3F, 0x00, // SOS
            0x00, // DC diff=0 (1 bit '0'), AC EOB (1 bit '0'), padded with zeros -> mid-gray 128
            0xFF, 0xD9, // EOI
        ]
    }

    #[tokio::test]
    async fn golden_raw_decoder_produces_exact_rgba() -> Result<(), RfbError> {
        let mut fb =
            FullFramePixelBuffer::new(2, 2, PixelFormat::rgba8888(), OutputPixelOrder::Rgba8)?;
        let mut disp = Dispatcher::new();
        let payload: [u8; 16] = [255, 0, 0, 0, 0, 255, 0, 0, 0, 0, 255, 0, 255, 255, 0, 0];
        let mut reader = &payload[..];
        disp.dispatch(
            RectHeader {
                rect: Rect::new(0, 0, 2, 2),
                encoding: EncodingId::Encoding(Encoding::Raw),
            },
            &mut reader,
            &mut fb,
        )
        .await?;

        let expected: [u8; 16] = [
            255, 0, 0, 255, 0, 255, 0, 255, 0, 0, 255, 255, 255, 255, 0, 255,
        ];
        assert_eq!(fb.as_bytes(), &expected);
        Ok(())
    }

    #[tokio::test]
    async fn golden_copyrect_decoder_copies_block() -> Result<(), RfbError> {
        let mut fb =
            FullFramePixelBuffer::new(4, 2, PixelFormat::rgba8888(), OutputPixelOrder::Rgba8)?;
        fb.fill_rect(Rect::new(0, 0, 2, 2), [10, 20, 30, 255])?;

        let mut disp = Dispatcher::new();
        let payload = [0u8, 0, 0, 0];
        let mut reader = &payload[..];
        disp.dispatch(
            RectHeader {
                rect: Rect::new(2, 0, 2, 2),
                encoding: EncodingId::Encoding(Encoding::CopyRect),
            },
            &mut reader,
            &mut fb,
        )
        .await?;

        assert_eq!(fb.pixel_at(2, 0), Some([10, 20, 30, 255]));
        assert_eq!(fb.pixel_at(3, 1), Some([10, 20, 30, 255]));
        Ok(())
    }

    #[tokio::test]
    async fn golden_rre_decoder_renders_bg_and_subrects() -> Result<(), RfbError> {
        let mut fb =
            FullFramePixelBuffer::new(4, 4, PixelFormat::rgba8888(), OutputPixelOrder::Rgba8)?;
        let mut disp = Dispatcher::new();

        let mut payload = Vec::new();
        payload.extend_from_slice(&1u32.to_be_bytes());
        payload.extend_from_slice(&[0, 0, 255, 0]);
        payload.extend_from_slice(&[255, 0, 0, 0]);
        payload.extend_from_slice(&1u16.to_be_bytes());
        payload.extend_from_slice(&1u16.to_be_bytes());
        payload.extend_from_slice(&2u16.to_be_bytes());
        payload.extend_from_slice(&2u16.to_be_bytes());

        let mut reader = payload.as_slice();
        disp.dispatch(
            RectHeader {
                rect: Rect::new(0, 0, 4, 4),
                encoding: EncodingId::Encoding(Encoding::Rre),
            },
            &mut reader,
            &mut fb,
        )
        .await?;

        assert_eq!(fb.pixel_at(0, 0), Some([0, 0, 255, 255]));
        assert_eq!(fb.pixel_at(1, 1), Some([255, 0, 0, 255]));
        assert_eq!(fb.pixel_at(2, 2), Some([255, 0, 0, 255]));
        assert_eq!(fb.pixel_at(3, 3), Some([0, 0, 255, 255]));
        Ok(())
    }

    #[tokio::test]
    async fn rectangles_of_many_parts_are_damaged_once() -> Result<(), RfbError> {
        let mut disp = Dispatcher::new();
        let mut fb =
            FullFramePixelBuffer::new(8, 8, PixelFormat::rgba8888(), OutputPixelOrder::Rgba8)?;
        let colour = [1, 2, 3, 0];
        // Background and two smaller rectangles, with 16-bit and with 8-bit positions.
        let mut rre = vec![0, 0, 0, 2];
        let mut corre = rre.clone();
        rre.extend(colour);
        corre.extend(colour);
        for at in [0, 2] {
            rre.extend(colour);
            rre.extend([0, at, 0, at, 0, 1, 0, 1]);
            corre.extend(colour);
            corre.extend([at, at, 1, 1]);
        }
        let packed = zlib_compress_sync(
            &mut Compress::new(Compression::new(6), true),
            &colour.repeat(16),
        );
        let mut zlib = vec![0, 0, 0, u8::try_from(packed.len()).unwrap_or(0)];
        zlib.extend(packed);
        let mut tight_fill = vec![0x80];
        tight_fill.extend(&colour[..3]);

        let rect = Rect::new(3, 2, 4, 4);
        for (encoding, data) in [
            (Encoding::Rre, rre),
            (Encoding::CoRre, corre),
            (Encoding::Zlib, zlib),
            (Encoding::Tight, tight_fill),
        ] {
            let _ = fb.take_dirty_region();
            let encoding = EncodingId::Encoding(encoding);
            disp.dispatch(RectHeader { rect, encoding }, &mut &data[..], &mut fb)
                .await?;
            assert_eq!(fb.dirty_region().rects(), &[rect], "{encoding:?}");
        }
        Ok(())
    }

    #[tokio::test]
    async fn golden_hextile_decoder_covers_all_subencoding_modes() -> Result<(), RfbError> {
        let mut fb =
            FullFramePixelBuffer::new(18, 2, PixelFormat::rgba8888(), OutputPixelOrder::Rgba8)?;
        let mut disp = Dispatcher::new();

        let mut payload = Vec::new();
        payload.push(0x02 | 0x04 | 0x08);
        payload.extend_from_slice(&[0, 255, 0, 0]);
        payload.extend_from_slice(&[255, 0, 0, 0]);
        payload.push(1);
        payload.push(2 << 4);
        payload.push(1 << 4);

        payload.push(0x08 | 0x10);
        payload.push(1);
        payload.extend_from_slice(&[0, 0, 255, 0]);
        payload.push((1 << 4) | 1);
        payload.push(0);

        let mut reader = payload.as_slice();
        disp.dispatch(
            RectHeader {
                rect: Rect::new(0, 0, 18, 2),
                encoding: EncodingId::Encoding(Encoding::Hextile),
            },
            &mut reader,
            &mut fb,
        )
        .await?;

        assert_eq!(fb.pixel_at(0, 0), Some([0, 255, 0, 255]));
        assert_eq!(fb.pixel_at(2, 0), Some([255, 0, 0, 255]));
        assert_eq!(fb.pixel_at(3, 0), Some([255, 0, 0, 255]));
        assert_eq!(fb.pixel_at(16, 0), Some([0, 255, 0, 255]));
        assert_eq!(fb.pixel_at(17, 1), Some([0, 0, 255, 255]));
        Ok(())
    }

    #[tokio::test]
    async fn persistent_zlib_decoder_handles_multiple_rects_across_session() -> Result<(), RfbError>
    {
        let mut fb =
            FullFramePixelBuffer::new(4, 2, PixelFormat::rgba8888(), OutputPixelOrder::Rgba8)?;
        let mut disp = Dispatcher::new();
        let mut comp = Compress::new(Compression::default(), true);

        // Rect 1: 2x2 red at (0, 0)
        let raw1 = [255u8, 0, 0, 0].repeat(4);
        let z1 = zlib_compress_sync(&mut comp, &raw1);
        let mut wire1 = Vec::new();
        wire1.extend_from_slice(&u32::try_from(z1.len()).unwrap_or(0).to_be_bytes());
        wire1.extend_from_slice(&z1);
        let mut r1 = wire1.as_slice();
        disp.dispatch(
            RectHeader {
                rect: Rect::new(0, 0, 2, 2),
                encoding: EncodingId::Encoding(Encoding::Zlib),
            },
            &mut r1,
            &mut fb,
        )
        .await?;

        // Rect 2: 2x2 green at (2, 0) reusing the SAME persistent zlib dictionary!
        let raw2 = [0u8, 255, 0, 0].repeat(4);
        let z2 = zlib_compress_sync(&mut comp, &raw2);
        let mut wire2 = Vec::new();
        wire2.extend_from_slice(&u32::try_from(z2.len()).unwrap_or(0).to_be_bytes());
        wire2.extend_from_slice(&z2);
        let mut r2 = wire2.as_slice();
        disp.dispatch(
            RectHeader {
                rect: Rect::new(2, 0, 2, 2),
                encoding: EncodingId::Encoding(Encoding::Zlib),
            },
            &mut r2,
            &mut fb,
        )
        .await?;

        assert_eq!(fb.pixel_at(0, 0), Some([255, 0, 0, 255]));
        assert_eq!(fb.pixel_at(3, 1), Some([0, 255, 0, 255]));
        Ok(())
    }

    #[tokio::test]
    async fn zrle_decodes_all_tile_modes_with_3byte_cpixel() -> Result<(), RfbError> {
        // 130x4 => 3 horizontal 64px tiles: [0..64], [64..128], [128..130]
        let mut fb =
            FullFramePixelBuffer::new(130, 4, PixelFormat::rgba8888(), OutputPixelOrder::Rgba8)?;
        let mut disp = Dispatcher::new();

        // Build ZRLE tile payload using 3-byte CPIXEL ([R, G, B] for rgba8888 LE depth=24)
        let mut tiles = Vec::new();
        // Tile 0 (64x4): Solid blue (subenc = 1)
        tiles.push(1);
        tiles.extend_from_slice(&[0, 0, 255]);

        // Tile 1 (64x4): Plain RLE (subenc = 128): 128 red + 128 green = 256 pixels
        tiles.push(128);
        tiles.extend_from_slice(&[255, 0, 0]);
        tiles.push(127); // run = 127 + 1 = 128
        tiles.extend_from_slice(&[0, 255, 0]);
        tiles.push(127); // run = 127 + 1 = 128

        // Tile 2 (2x4 = 8 pixels): 2-colour Packed Palette (subenc = 2)
        tiles.push(2);
        tiles.extend_from_slice(&[10, 20, 30]); // idx 0
        tiles.extend_from_slice(&[200, 210, 220]); // idx 1
        // 4 rows, 2 pixels/row => 1 byte/row MSB-first: 0b0100_0000 -> (idx0, idx1)
        tiles.extend_from_slice(&[0b0100_0000, 0b1000_0000, 0b1100_0000, 0b0000_0000]);

        let mut comp = Compress::new(Compression::default(), true);
        let compressed = zlib_compress_sync(&mut comp, &tiles);
        let mut wire = Vec::new();
        wire.extend_from_slice(&u32::try_from(compressed.len()).unwrap_or(0).to_be_bytes());
        wire.extend_from_slice(&compressed);

        // Verify framing round-trip too!
        let mut frame_reader = wire.as_slice();
        let framed = read_rect_payload(
            RectHeader {
                rect: Rect::new(0, 0, 130, 4),
                encoding: EncodingId::Encoding(Encoding::Zrle),
            },
            &mut frame_reader,
            PixelFormat::rgba8888(),
            130,
            4,
        )
        .await?;
        assert_eq!(framed, wire);

        let mut reader = framed.as_slice();
        disp.dispatch(
            RectHeader {
                rect: Rect::new(0, 0, 130, 4),
                encoding: EncodingId::Encoding(Encoding::Zrle),
            },
            &mut reader,
            &mut fb,
        )
        .await?;

        assert_eq!(fb.pixel_at(0, 0), Some([0, 0, 255, 255]));
        assert_eq!(fb.pixel_at(64, 0), Some([255, 0, 0, 255]));
        assert_eq!(fb.pixel_at(64, 2), Some([0, 255, 0, 255]));
        assert_eq!(fb.pixel_at(128, 0), Some([10, 20, 30, 255]));
        assert_eq!(fb.pixel_at(129, 0), Some([200, 210, 220, 255]));
        assert_eq!(fb.pixel_at(128, 1), Some([200, 210, 220, 255]));
        Ok(())
    }

    #[tokio::test]
    async fn trle_decodes_16x16_tiles_with_palette_reuse() -> Result<(), RfbError> {
        // 34x17 => tiles of 16, 16 and 2 columns in rows of 16 and 1 pixels (RFC 6143 §7.7.5).
        const W: u16 = 34;
        const H: u16 = 17;
        let pf = PixelFormat::rgba8888();
        let header = RectHeader {
            rect: Rect::new(0, 0, W, H),
            encoding: EncodingId::Encoding(Encoding::Trle),
        };
        let a = [50, 60, 70];
        let b = [80, 90, 100];

        let mut wire = Vec::new();
        // (0,0) 16x16: 2-colour palette RLE, 255 x `a` then one `b`.
        wire.push(130);
        wire.extend_from_slice(&a);
        wire.extend_from_slice(&b);
        wire.extend_from_slice(&[0x80, 254, 1]);
        // (16,0) 16x16: previous palette, one run of 256 x `b` (1 + 255 + 0).
        wire.extend_from_slice(&[129, 0x81, 255, 0]);
        // (32,0) 2x16: raw.
        wire.push(0);
        for _ in 0..32 {
            wire.extend_from_slice(&[1, 2, 3]);
        }
        // (0,16) 16x1: solid.
        wire.extend_from_slice(&[1, 4, 5, 6]);
        // (16,16) 16x1: packed 2-colour palette, `b` in the first and last column.
        wire.push(2);
        wire.extend_from_slice(&a);
        wire.extend_from_slice(&b);
        wire.extend_from_slice(&[0b1000_0000, 0b0000_0001]);
        // (32,16) 2x1: previous packed palette, `a` then `b`.
        wire.extend_from_slice(&[127, 0b0100_0000]);
        let trle_len = wire.len();
        // The next message must not be swallowed by the framer.
        wire.push(0xEE);

        let mut reader = wire.as_slice();
        let framed = read_rect_payload(header, &mut reader, pf, W, H).await?;
        assert_eq!(framed, &wire[..trle_len]);
        assert_eq!(reader, &[0xEE]);

        let mut fb = FullFramePixelBuffer::new(W, H, pf, OutputPixelOrder::Rgba8)?;
        let mut framed = framed.as_slice();
        Dispatcher::new()
            .dispatch(header, &mut framed, &mut fb)
            .await?;
        assert_eq!(framed, &[] as &[u8]);
        for (x, y, [r, g, bl]) in [
            (0, 0, a),
            (14, 15, a),
            (15, 15, b),
            (16, 0, b),
            (31, 15, b),
            (32, 0, [1, 2, 3]),
            (33, 15, [1, 2, 3]),
            (0, 16, [4, 5, 6]),
            (15, 16, [4, 5, 6]),
            (16, 16, b),
            (17, 16, a),
            (31, 16, b),
            (32, 16, a),
            (33, 16, b),
        ] {
            assert_eq!(fb.pixel_at(x, y), Some([r, g, bl, 255]), "({x},{y})");
        }
        Ok(())
    }

    #[tokio::test]
    async fn tight_decoder_covers_fill_copy_palette_gradient_and_jpeg() -> Result<(), RfbError> {
        let mut fb =
            FullFramePixelBuffer::new(8, 4, PixelFormat::rgba8888(), OutputPixelOrder::Rgba8)?;
        let mut disp = Dispatcher::new();

        // 1. Tight Fill (0x80): fill entire 8x4 with [10, 20, 30]
        let fill_wire = [0x80u8, 10, 20, 30];
        let mut r = fill_wire.as_slice();
        disp.dispatch(
            RectHeader {
                rect: Rect::new(0, 0, 8, 4),
                encoding: EncodingId::Encoding(Encoding::Tight),
            },
            &mut r,
            &mut fb,
        )
        .await?;
        assert_eq!(fb.pixel_at(7, 3), Some([10, 20, 30, 255]));

        // 2. Tight Basic CopyFilter (stream 0, zlib compressed 4x2 = 24 bytes >= 12)
        let mut comp0 = Compress::new(Compression::default(), true);
        let raw_copy = [200u8, 100, 50].repeat(8);
        let z_copy = zlib_compress_sync(&mut comp0, &raw_copy);
        let mut copy_wire = vec![0x00u8]; // mode 0 (stream 0, no filter byte -> CopyFilter)
        write_compact_len(z_copy.len(), &mut copy_wire);
        copy_wire.extend_from_slice(&z_copy);
        let mut r = copy_wire.as_slice();
        disp.dispatch(
            RectHeader {
                rect: Rect::new(0, 0, 4, 2),
                encoding: EncodingId::Encoding(Encoding::Tight),
            },
            &mut r,
            &mut fb,
        )
        .await?;
        assert_eq!(fb.pixel_at(0, 0), Some([200, 100, 50, 255]));
        assert_eq!(fb.pixel_at(3, 1), Some([200, 100, 50, 255]));

        // 3. Tight Basic PaletteFilter (2 colours, 4x2 -> 2 bytes < 12 uncompressed!)
        let mut pal_wire = vec![0x40u8, 1u8, 1u8]; // mode=0x4 (filter present, stream 0), filter=1, count-1=1 (2 colors)
        pal_wire.extend_from_slice(&[11, 22, 33]);
        pal_wire.extend_from_slice(&[44, 55, 66]);
        pal_wire.extend_from_slice(&[0b0101_0000, 0b1010_0000]);
        let mut r = pal_wire.as_slice();
        disp.dispatch(
            RectHeader {
                rect: Rect::new(4, 0, 4, 2),
                encoding: EncodingId::Encoding(Encoding::Tight),
            },
            &mut r,
            &mut fb,
        )
        .await?;
        assert_eq!(fb.pixel_at(4, 0), Some([11, 22, 33, 255]));
        assert_eq!(fb.pixel_at(5, 0), Some([44, 55, 66, 255]));
        assert_eq!(fb.pixel_at(4, 1), Some([44, 55, 66, 255]));

        // 4. Tight Basic GradientFilter (2x1 = 6 bytes < 12 uncompressed):
        // pixel 0 diff = (10, 20, 30) -> (10, 20, 30)
        // pixel 1 diff = (5, 5, 5) -> left + diff = (15, 25, 35)
        let grad_wire = [0x40u8, 2u8, 10, 20, 30, 5, 5, 5];
        let mut r = grad_wire.as_slice();
        disp.dispatch(
            RectHeader {
                rect: Rect::new(0, 2, 2, 1),
                encoding: EncodingId::Encoding(Encoding::Tight),
            },
            &mut r,
            &mut fb,
        )
        .await?;
        assert_eq!(fb.pixel_at(0, 2), Some([10, 20, 30, 255]));
        assert_eq!(fb.pixel_at(1, 2), Some([15, 25, 35, 255]));

        // 5. Tight JPEG (0x90) + Standalone JPEG (21) with minimal 1x1 JPEG
        let jpg = minimal_1x1_jpeg();
        let mut tight_jpg = vec![0x90u8];
        write_compact_len(jpg.len(), &mut tight_jpg);
        tight_jpg.extend_from_slice(&jpg);
        let mut r = tight_jpg.as_slice();
        disp.dispatch(
            RectHeader {
                rect: Rect::new(7, 3, 1, 1),
                encoding: EncodingId::Encoding(Encoding::Tight),
            },
            &mut r,
            &mut fb,
        )
        .await?;
        let px_tight = fb.pixel_at(7, 3).unwrap_or([0, 0, 0, 0]);
        assert_eq!(px_tight[3], 255);
        assert!(px_tight[0] >= 120 && px_tight[0] <= 136);

        let mut standalone_jpg = Vec::new();
        standalone_jpg.extend_from_slice(&u32::try_from(jpg.len()).unwrap_or(0).to_be_bytes());
        standalone_jpg.extend_from_slice(&jpg);
        let mut r = standalone_jpg.as_slice();
        disp.dispatch(
            RectHeader {
                rect: Rect::new(6, 3, 1, 1),
                encoding: EncodingId::Encoding(Encoding::Jpeg),
            },
            &mut r,
            &mut fb,
        )
        .await?;
        let px_standalone = fb.pixel_at(6, 3).unwrap_or([0, 0, 0, 0]);
        assert_eq!(px_standalone, px_tight);
        Ok(())
    }

    #[test]
    fn qual_selector_adapts_down_on_high_rtt_and_up_on_fast_lan() {
        let mut qs = QualSelector::new(QualityMode::Auto);
        assert_eq!(qs.current_profile().tier, QualityTier::High);

        let t0 = Instant::now();
        qs.record_rtt(Duration::from_millis(180));
        // Before cooldown elapsed -> no switch yet
        assert!(qs.evaluate_at(t0 + Duration::from_millis(500)).is_none());

        // After cooldown -> switches down to Low tier (16-bit colour, JPEG 3)
        let switched = qs.evaluate_at(t0 + Duration::from_secs(3));
        assert!(switched.is_some());
        if let Some(profile) = switched {
            assert_eq!(profile.tier, QualityTier::Low);
            assert_eq!(profile.color_level, ColorLevel::Medium);
            assert_eq!(profile.jpeg_quality, 3);
        }

        // Feed fast LAN throughput + low RTT samples
        for _ in 0..10 {
            qs.record_rtt(Duration::from_millis(8));
        }
        let t1 = t0 + Duration::from_secs(6);
        qs.record_bytes_at(2_000_000, t1);
        let up1 = qs.evaluate_at(t1 + Duration::from_millis(500));
        assert!(up1.is_some());
        if let Some(profile) = up1 {
            assert_eq!(profile.tier, QualityTier::Medium);
        }

        // Explicit manual override works immediately
        let forced = qs.set_mode(QualityMode::High);
        assert!(forced.is_some());
        assert_eq!(qs.current_profile().tier, QualityTier::High);
    }

    #[tokio::test]
    async fn dispatcher_rejects_unknown_encoding_with_close_reason() -> Result<(), RfbError> {
        let mut fb =
            FullFramePixelBuffer::new(4, 4, PixelFormat::rgba8888(), OutputPixelOrder::Rgba8)?;
        let mut disp = Dispatcher::new();
        let mut reader: &[u8] = &[];
        let err = disp
            .dispatch(
                RectHeader {
                    rect: Rect::new(0, 0, 2, 2),
                    encoding: EncodingId::Unknown(9999),
                },
                &mut reader,
                &mut fb,
            )
            .await;
        let Err(rfb_err) = err else {
            panic!("expected UnsupportedEncoding error");
        };
        assert_eq!(rfb_err.close_reason(), CloseReason::UnsupportedEncoding);
        Ok(())
    }

    #[tokio::test]
    async fn golden_corre_and_zlibhex_decoders_roundtrip_with_framer() -> Result<(), RfbError> {
        let mut fb =
            FullFramePixelBuffer::new(16, 4, PixelFormat::rgba8888(), OutputPixelOrder::Rgba8)?;
        let mut disp = Dispatcher::new();

        // 1. CoRRE (4): 1 subrect (u8 x=1, y=1, w=2, h=2) on blue background
        let mut corre = Vec::new();
        corre.extend_from_slice(&1u32.to_be_bytes());
        corre.extend_from_slice(&[0, 0, 255, 0]);
        corre.extend_from_slice(&[255, 128, 0, 0]);
        corre.extend_from_slice(&[1, 1, 2, 2]);
        let mut fr = corre.as_slice();
        let framed_corre = read_rect_payload(
            RectHeader {
                rect: Rect::new(0, 0, 4, 4),
                encoding: EncodingId::Encoding(Encoding::CoRre),
            },
            &mut fr,
            PixelFormat::rgba8888(),
            16,
            4,
        )
        .await?;
        let mut s = framed_corre.as_slice();
        disp.dispatch(
            RectHeader {
                rect: Rect::new(0, 0, 4, 4),
                encoding: EncodingId::Encoding(Encoding::CoRre),
            },
            &mut s,
            &mut fb,
        )
        .await?;
        assert_eq!(fb.pixel_at(0, 0), Some([0, 0, 255, 255]));
        assert_eq!(fb.pixel_at(1, 1), Some([255, 128, 0, 255]));

        // 2. ZlibHex (8): Tile 0 ZlibRaw (0x20), plus a second tile with Zlib subrects (0x40)
        let mut comp_raw = Compress::new(Compression::default(), true);
        let mut comp_enc = Compress::new(Compression::default(), true);

        let raw_tile = [12u8, 34, 56, 0].repeat(4 * 4);
        let z_raw = zlib_compress_sync(&mut comp_raw, &raw_tile);
        let mut zhex_wire = vec![0x20u8];
        zhex_wire.extend_from_slice(&u16::try_from(z_raw.len()).unwrap_or(0).to_be_bytes());
        zhex_wire.extend_from_slice(&z_raw);

        let mut fr2 = zhex_wire.as_slice();
        let framed_zhex = read_rect_payload(
            RectHeader {
                rect: Rect::new(4, 0, 4, 4),
                encoding: EncodingId::Encoding(Encoding::ZlibHex),
            },
            &mut fr2,
            PixelFormat::rgba8888(),
            16,
            4,
        )
        .await?;
        let mut s2 = framed_zhex.as_slice();
        disp.dispatch(
            RectHeader {
                rect: Rect::new(4, 0, 4, 4),
                encoding: EncodingId::Encoding(Encoding::ZlibHex),
            },
            &mut s2,
            &mut fb,
        )
        .await?;
        assert_eq!(fb.pixel_at(4, 0), Some([12, 34, 56, 255]));

        // Subrect compressed tile (flags: BG | FG | ZLIB = 0x02 | 0x04 | 0x40)
        let subrect_plain = [1u8, (1 << 4) | 1, (1 << 4) | 1]; // 1 subrect at (1,1) 2x2
        let z_sub = zlib_compress_sync(&mut comp_enc, &subrect_plain);
        let mut zhex_sub = vec![0x02 | 0x04 | 0x40];
        zhex_sub.extend_from_slice(&[10, 10, 10, 0]); // bg
        zhex_sub.extend_from_slice(&[240, 200, 100, 0]); // fg
        zhex_sub.extend_from_slice(&u16::try_from(z_sub.len()).unwrap_or(0).to_be_bytes());
        zhex_sub.extend_from_slice(&z_sub);
        let mut s3 = zhex_sub.as_slice();
        disp.dispatch(
            RectHeader {
                rect: Rect::new(8, 0, 4, 4),
                encoding: EncodingId::Encoding(Encoding::ZlibHex),
            },
            &mut s3,
            &mut fb,
        )
        .await?;
        assert_eq!(fb.pixel_at(8, 0), Some([10, 10, 10, 255]));
        assert_eq!(fb.pixel_at(9, 1), Some([240, 200, 100, 255]));
        Ok(())
    }

    #[tokio::test]
    async fn h264_framer_and_pluggable_video_decoder_work() -> Result<(), RfbError> {
        #[derive(Debug)]
        struct StubVideo {
            resets: usize,
        }
        impl VideoDecoder for StubVideo {
            fn codec_name(&self) -> &'static str {
                "stub-h264"
            }
            fn encoding(&self) -> Option<Encoding> {
                Some(Encoding::OpenH264)
            }
            fn decode_frame(
                &mut self,
                rect: Rect,
                payload: &[u8],
                fb: &mut dyn WritableFramebuffer,
            ) -> Result<(), RfbError> {
                assert_eq!(count_annex_b_nal_units(payload), 2);
                fb.fill_rect(rect, [77, 88, 99, 255])
            }
            fn reset(&mut self) {
                self.resets += 1;
            }
        }

        let mut fb =
            FullFramePixelBuffer::new(4, 4, PixelFormat::rgba8888(), OutputPixelOrder::Rgba8)?;
        let mut disp = Dispatcher::new();
        disp.set_video_decoder(Box::new(StubVideo { resets: 0 }));

        let nals = [0u8, 0, 0, 1, 0x67, 0x42, 0, 0, 1, 0x65, 0x88];
        let mut wire = Vec::new();
        wire.extend_from_slice(&u32::try_from(nals.len()).unwrap_or(0).to_be_bytes());
        wire.extend_from_slice(&h264_flags::RESET_CONTEXT.to_be_bytes());
        wire.extend_from_slice(&nals);

        let mut fr = wire.as_slice();
        let framed = read_rect_payload(
            RectHeader {
                rect: Rect::new(0, 0, 4, 4),
                encoding: EncodingId::Encoding(Encoding::OpenH264),
            },
            &mut fr,
            PixelFormat::rgba8888(),
            4,
            4,
        )
        .await?;
        assert_eq!(framed, wire);

        let mut s = framed.as_slice();
        disp.dispatch(
            RectHeader {
                rect: Rect::new(0, 0, 4, 4),
                encoding: EncodingId::Encoding(Encoding::OpenH264),
            },
            &mut s,
            &mut fb,
        )
        .await?;
        assert_eq!(fb.pixel_at(0, 0), Some([77, 88, 99, 255]));
        Ok(())
    }
}
