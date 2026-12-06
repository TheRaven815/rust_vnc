//! Remote cursor pseudo-encoding decoders:
//! - `Cursor (-239)` (RFC 6143 §7.8.1 rich pixel cursor + 1-bit transparency mask)
//! - `XCursor (-240)` (2-colour foreground/background cursor + 1-bit transparency mask)
//! - `CursorWithAlpha (-314)` (32-bit premultiplied RGBA cursor with smooth alpha channel)

use rfb_core::{Encoding, PixelFormat, RectHeader, RfbError};
use rfb_framebuffer::{ColorConverter, ColourMap, OutputPixelOrder};
use tokio::io::{AsyncRead, AsyncReadExt};

/// Defensive upper bound on remote cursor width or height (pixels).
pub const MAX_CURSOR_DIM: u16 = 512;

/// Decoded remote mouse cursor bitmap and hotspot in premultiplied RGBA8888 format.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CursorShape {
    /// Cursor width in pixels (`0` means empty/hidden cursor).
    pub width: u16,
    /// Cursor height in pixels (`0` means empty/hidden cursor).
    pub height: u16,
    /// Hotspot X offset from the top-left corner of the cursor bitmap.
    pub hotspot_x: u16,
    /// Hotspot Y offset from the top-left corner of the cursor bitmap.
    pub hotspot_y: u16,
    /// Premultiplied RGBA8888 pixel data (`width * height * 4` bytes).
    pub rgba_premultiplied: Vec<u8>,
}

impl CursorShape {
    /// Creates an empty (hidden) cursor shape.
    #[must_use]
    pub const fn empty(hotspot_x: u16, hotspot_y: u16) -> Self {
        Self {
            width: 0,
            height: 0,
            hotspot_x,
            hotspot_y,
            rgba_premultiplied: Vec::new(),
        }
    }

    /// Returns `true` when the cursor has zero pixels (hidden/empty).
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.width == 0 || self.height == 0 || self.rgba_premultiplied.is_empty()
    }
}

fn validate_cursor_dims(width: u16, height: u16) -> Result<(), RfbError> {
    if width > MAX_CURSOR_DIM {
        return Err(RfbError::LimitExceeded {
            context: "Cursor.width",
            actual: usize::from(width),
            limit: usize::from(MAX_CURSOR_DIM),
        });
    }
    if height > MAX_CURSOR_DIM {
        return Err(RfbError::LimitExceeded {
            context: "Cursor.height",
            actual: usize::from(height),
            limit: usize::from(MAX_CURSOR_DIM),
        });
    }
    Ok(())
}

/// Decodes a `Cursor (-239)` pseudo-rectangle (RFC 6143 §7.8.1).
///
/// Wire format:
/// - `width * height * bytes_per_pixel` bytes in active `pixel_format`
/// - `((width + 7) / 8) * height` bytes MSB-first bitmask (`1` = opaque, `0` = transparent)
pub async fn decode_cursor_rect<R: AsyncRead + Unpin>(
    header: RectHeader,
    reader: &mut R,
    pixel_format: PixelFormat,
    colour_map: &ColourMap,
) -> Result<CursorShape, RfbError> {
    let width = header.rect.width;
    let height = header.rect.height;
    let hotspot_x = header.rect.x;
    let hotspot_y = header.rect.y;
    validate_cursor_dims(width, height)?;

    if width == 0 || height == 0 {
        return Ok(CursorShape::empty(hotspot_x, hotspot_y));
    }

    let w = usize::from(width);
    let h = usize::from(height);
    let bpp = pixel_format.bytes_per_pixel();
    let pixel_bytes_len = w * h * bpp;
    let mask_row_bytes = w.div_ceil(8);
    let mask_bytes_len = mask_row_bytes * h;

    let mut raw_pixels = vec![0u8; pixel_bytes_len];
    reader.read_exact(&mut raw_pixels).await?;

    let mut mask_bytes = vec![0u8; mask_bytes_len];
    reader.read_exact(&mut mask_bytes).await?;

    let converter = ColorConverter::new(pixel_format, OutputPixelOrder::Rgba8);
    let mut rgba = vec![0u8; w * h * 4];

    for y in 0..h {
        let mask_row = &mask_bytes[y * mask_row_bytes..(y + 1) * mask_row_bytes];
        for x in 0..w {
            let mask_bit = (mask_row[x / 8] >> (7 - (x % 8))) & 1;
            if mask_bit == 0 {
                continue;
            }
            let idx = y * w + x;
            let px = converter.convert_pixel(&raw_pixels[idx * bpp..(idx + 1) * bpp], colour_map);
            let out_off = idx * 4;
            rgba[out_off] = px[0];
            rgba[out_off + 1] = px[1];
            rgba[out_off + 2] = px[2];
            rgba[out_off + 3] = 0xFF;
        }
    }

    Ok(CursorShape {
        width,
        height,
        hotspot_x,
        hotspot_y,
        rgba_premultiplied: rgba,
    })
}

/// Decodes an `XCursor (-240)` pseudo-rectangle (2-colour cursor + transparency mask).
///
/// Wire format (when `width > 0 && height > 0`):
/// - `fg_rgb` (3 bytes) + `bg_rgb` (3 bytes)
/// - `bitmap` (`((width + 7) / 8) * height` bytes, MSB-first: `1` = fg, `0` = bg)
/// - `bitmask` (`((width + 7) / 8) * height` bytes, MSB-first: `1` = opaque, `0` = transparent)
pub async fn decode_xcursor_rect<R: AsyncRead + Unpin>(
    header: RectHeader,
    reader: &mut R,
) -> Result<CursorShape, RfbError> {
    let width = header.rect.width;
    let height = header.rect.height;
    let hotspot_x = header.rect.x;
    let hotspot_y = header.rect.y;
    validate_cursor_dims(width, height)?;

    if width == 0 || height == 0 {
        return Ok(CursorShape::empty(hotspot_x, hotspot_y));
    }

    let mut colors = [0u8; 6];
    reader.read_exact(&mut colors).await?;
    let fg = [colors[0], colors[1], colors[2], 0xFF];
    let bg = [colors[3], colors[4], colors[5], 0xFF];

    let w = usize::from(width);
    let h = usize::from(height);
    let row_bytes = w.div_ceil(8);
    let plane_len = row_bytes * h;

    let mut bitmap = vec![0u8; plane_len];
    reader.read_exact(&mut bitmap).await?;
    let mut bitmask = vec![0u8; plane_len];
    reader.read_exact(&mut bitmask).await?;

    let mut rgba = vec![0u8; w * h * 4];
    for y in 0..h {
        let map_row = &bitmap[y * row_bytes..(y + 1) * row_bytes];
        let mask_row = &bitmask[y * row_bytes..(y + 1) * row_bytes];
        for x in 0..w {
            let bit_shift = 7 - (x % 8);
            let mask_bit = (mask_row[x / 8] >> bit_shift) & 1;
            if mask_bit == 0 {
                continue;
            }
            let fg_bit = (map_row[x / 8] >> bit_shift) & 1;
            let px = if fg_bit != 0 { fg } else { bg };
            let out_off = (y * w + x) * 4;
            rgba[out_off..out_off + 4].copy_from_slice(&px);
        }
    }

    Ok(CursorShape {
        width,
        height,
        hotspot_x,
        hotspot_y,
        rgba_premultiplied: rgba,
    })
}

/// Decodes a `CursorWithAlpha (-314)` pseudo-rectangle (32-bit premultiplied RGBA cursor).
///
/// Wire format:
/// - `encoding`: `S32` (big-endian; `0` = Raw)
/// - When `encoding == 0` and `width > 0 && height > 0`: `width * height * 4` premultiplied RGBA bytes.
pub async fn decode_cursor_with_alpha_rect<R: AsyncRead + Unpin>(
    header: RectHeader,
    reader: &mut R,
) -> Result<CursorShape, RfbError> {
    let width = header.rect.width;
    let height = header.rect.height;
    let hotspot_x = header.rect.x;
    let hotspot_y = header.rect.y;
    validate_cursor_dims(width, height)?;

    let mut enc_bytes = [0u8; 4];
    reader.read_exact(&mut enc_bytes).await?;
    let sub_encoding = i32::from_be_bytes(enc_bytes);

    if width == 0 || height == 0 {
        return Ok(CursorShape::empty(hotspot_x, hotspot_y));
    }

    if sub_encoding != Encoding::Raw.to_i32() {
        return Err(RfbError::UnsupportedEncoding(sub_encoding));
    }

    let pixel_len = usize::from(width) * usize::from(height) * 4;
    let mut rgba = vec![0u8; pixel_len];
    reader.read_exact(&mut rgba).await?;

    // Clamp RGB channels to alpha in case a server sends non-premultiplied or noisy values,
    // ensuring valid premultiplied RGBA for GPU blending.
    for px in rgba.as_chunks_mut::<4>().0 {
        let a = px[3];
        if a == 0 {
            px[0] = 0;
            px[1] = 0;
            px[2] = 0;
        } else {
            px[0] = px[0].min(a);
            px[1] = px[1].min(a);
            px[2] = px[2].min(a);
        }
    }

    Ok(CursorShape {
        width,
        height,
        hotspot_x,
        hotspot_y,
        rgba_premultiplied: rgba,
    })
}

#[cfg(test)]
mod tests {
    use rfb_core::{EncodingId, PseudoEncoding, Rect};

    use super::*;

    #[tokio::test]
    async fn decode_cursor_applies_msb_first_bitmask() -> Result<(), RfbError> {
        // 3x2 cursor -> mask row is 1 byte (MSB bits 7, 6, 5 correspond to x=0, 1, 2).
        let header = RectHeader {
            rect: Rect::new(1, 0, 3, 2),
            encoding: EncodingId::Pseudo(PseudoEncoding::Cursor),
        };
        let mut wire = Vec::new();
        // 6 RGBA pixels
        let colors: [[u8; 4]; 6] = [
            [255, 0, 0, 0],     // (0,0) red, masked IN
            [0, 255, 0, 0],     // (1,0) green, masked OUT
            [0, 0, 255, 0],     // (2,0) blue, masked IN
            [10, 20, 30, 0],    // (0,1) masked OUT
            [200, 200, 200, 0], // (1,1) masked IN
            [50, 60, 70, 0],    // (2,1) masked OUT
        ];
        for c in colors {
            wire.extend_from_slice(&c);
        }
        // Row 0 mask: 1010_0000 = 0xA0; Row 1 mask: 0100_0000 = 0x40
        wire.push(0xA0);
        wire.push(0x40);

        let mut reader = wire.as_slice();
        let shape = decode_cursor_rect(
            header,
            &mut reader,
            PixelFormat::rgba8888(),
            &ColourMap::new(),
        )
        .await?;
        assert_eq!(shape.width, 3);
        assert_eq!(shape.height, 2);
        assert_eq!(shape.hotspot_x, 1);
        assert_eq!(shape.hotspot_y, 0);
        assert_eq!(&shape.rgba_premultiplied[0..4], &[255, 0, 0, 255]);
        assert_eq!(&shape.rgba_premultiplied[4..8], &[0, 0, 0, 0]);
        assert_eq!(&shape.rgba_premultiplied[8..12], &[0, 0, 255, 255]);
        assert_eq!(&shape.rgba_premultiplied[12..16], &[0, 0, 0, 0]);
        assert_eq!(&shape.rgba_premultiplied[16..20], &[200, 200, 200, 255]);
        assert_eq!(&shape.rgba_premultiplied[20..24], &[0, 0, 0, 0]);
        Ok(())
    }

    #[tokio::test]
    async fn decode_xcursor_renders_fg_bg_and_transparency() -> Result<(), RfbError> {
        let header = RectHeader {
            rect: Rect::new(0, 0, 2, 1),
            encoding: EncodingId::Pseudo(PseudoEncoding::XCursor),
        };
        // fg = white, bg = black, bitmap = 10 -> x0=fg, x1=bg; mask = 11 -> both visible
        let wire = [255u8, 255, 255, 10, 20, 30, 0x80, 0xC0];
        let mut reader = wire.as_slice();
        let shape = decode_xcursor_rect(header, &mut reader).await?;
        assert_eq!(&shape.rgba_premultiplied[0..4], &[255, 255, 255, 255]);
        assert_eq!(&shape.rgba_premultiplied[4..8], &[10, 20, 30, 255]);
        Ok(())
    }

    #[tokio::test]
    async fn decode_cursor_with_alpha_raw_and_empty() -> Result<(), RfbError> {
        let empty_hdr = RectHeader {
            rect: Rect::new(0, 0, 0, 0),
            encoding: EncodingId::Pseudo(PseudoEncoding::CursorWithAlpha),
        };
        let empty_wire = 0i32.to_be_bytes();
        let mut r_empty = empty_wire.as_slice();
        let empty = decode_cursor_with_alpha_rect(empty_hdr, &mut r_empty).await?;
        assert!(empty.is_empty());

        let hdr = RectHeader {
            rect: Rect::new(2, 3, 2, 1),
            encoding: EncodingId::Pseudo(PseudoEncoding::CursorWithAlpha),
        };
        let mut wire = Vec::new();
        wire.extend_from_slice(&0i32.to_be_bytes());
        wire.extend_from_slice(&[64, 32, 16, 128, 200, 100, 50, 0]);
        let mut reader = wire.as_slice();
        let shape = decode_cursor_with_alpha_rect(hdr, &mut reader).await?;
        assert_eq!(&shape.rgba_premultiplied[0..4], &[64, 32, 16, 128]);
        // Zero alpha pixels are zeroed for clean premultiplied blending.
        assert_eq!(&shape.rgba_premultiplied[4..8], &[0, 0, 0, 0]);
        Ok(())
    }

    #[tokio::test]
    async fn oversized_cursor_is_rejected() {
        let hdr = RectHeader {
            rect: Rect::new(0, 0, MAX_CURSOR_DIM + 1, 16),
            encoding: EncodingId::Pseudo(PseudoEncoding::Cursor),
        };
        let mut reader: &[u8] = &[];
        let err =
            decode_cursor_rect(hdr, &mut reader, PixelFormat::rgba8888(), &ColourMap::new()).await;
        assert!(matches!(err, Err(RfbError::LimitExceeded { .. })));
    }
}
