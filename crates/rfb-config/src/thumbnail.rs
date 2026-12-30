//! Small PNG previews for the address book.

use std::io::Cursor;

use crate::ConfigError;

/// Largest width and height [`decode_rgba_png`] accepts.
const MAX_DIMENSION: u32 = 2048;

/// Downscales an RGBA8 framebuffer (`src_w × src_h`) into a crisp preview thumbnail
/// (at most `max_w × max_h`, preserving aspect ratio) and encodes it as a standard 8-bit RGBA PNG.
pub fn encode_rgba_thumbnail_png(
    src_w: u32,
    src_h: u32,
    rgba: &[u8],
    max_w: u32,
    max_h: u32,
) -> Result<Vec<u8>, ConfigError> {
    if src_w == 0 || src_h == 0 || max_w == 0 || max_h == 0 {
        return Err(ConfigError::InvalidValue {
            key: "thumbnail".to_owned(),
            reason: "dimensions must be non-zero".to_owned(),
        });
    }
    let expected = (src_w as usize)
        .saturating_mul(src_h as usize)
        .saturating_mul(4);
    if rgba.len() < expected {
        return Err(ConfigError::InvalidValue {
            key: "thumbnail".to_owned(),
            reason: format!("RGBA buffer too short: {} < {expected}", rgba.len()),
        });
    }

    let (dst_w, dst_h) = fit_dimensions(src_w, src_h, max_w, max_h);
    let mut scaled = vec![0u8; (dst_w as usize) * (dst_h as usize) * 4];
    for dy in 0..dst_h {
        let sy = ((u64::from(dy) * u64::from(src_h)) / u64::from(dst_h)).min(u64::from(src_h - 1));
        let sy = usize::try_from(sy).unwrap_or(0);
        for dx in 0..dst_w {
            let sx =
                ((u64::from(dx) * u64::from(src_w)) / u64::from(dst_w)).min(u64::from(src_w - 1));
            let sx = usize::try_from(sx).unwrap_or(0);
            let src_off = (sy * (src_w as usize) + sx) * 4;
            let dst_off = ((dy as usize) * (dst_w as usize) + (dx as usize)) * 4;
            scaled[dst_off..dst_off + 4].copy_from_slice(&rgba[src_off..src_off + 4]);
            scaled[dst_off + 3] = 255;
        }
    }

    encode_rgba_png(dst_w, dst_h, &scaled)
}

/// Encodes an 8-bit RGBA image into a standard PNG byte stream.
pub fn encode_rgba_png(width: u32, height: u32, rgba: &[u8]) -> Result<Vec<u8>, ConfigError> {
    let row_bytes = (width as usize).saturating_mul(4);
    let expected = row_bytes.saturating_mul(height as usize);
    if width == 0 || height == 0 || rgba.len() < expected {
        return Err(ConfigError::InvalidValue {
            key: "thumbnail".to_owned(),
            reason: "invalid RGBA dimensions or length".to_owned(),
        });
    }

    let failed = |err: png::EncodingError| ConfigError::InvalidValue {
        key: "thumbnail".to_owned(),
        reason: format!("PNG encoding failed: {err}"),
    };
    let mut out = Vec::new();
    let mut encoder = png::Encoder::new(&mut out, width, height);
    encoder.set_color(png::ColorType::Rgba);
    encoder.set_depth(png::BitDepth::Eight);
    encoder.set_compression(png::Compression::Fast);
    let mut writer = encoder.write_header().map_err(failed)?;
    writer.write_image_data(&rgba[..expected]).map_err(failed)?;
    writer.finish().map_err(failed)?;
    Ok(out)
}

/// Decodes an 8-bit RGBA PNG of at most 2048x2048 pixels, such as one made by
/// [`encode_rgba_thumbnail_png`], into `(width, height, rgba_bytes)`.
pub fn decode_rgba_png(bytes: &[u8]) -> Result<(u32, u32, Vec<u8>), ConfigError> {
    let invalid = |reason: String| ConfigError::InvalidValue {
        key: "thumbnail".to_owned(),
        reason,
    };
    let mut reader = png::Decoder::new(Cursor::new(bytes))
        .read_info()
        .map_err(|err| invalid(format!("invalid PNG: {err}")))?;
    let info = reader.info();
    let (width, height) = (info.width, info.height);
    if width > MAX_DIMENSION || height > MAX_DIMENSION {
        return Err(invalid(format!("PNG is too large: {width}x{height}")));
    }
    if info.color_type != png::ColorType::Rgba || info.bit_depth != png::BitDepth::Eight {
        return Err(invalid("PNG is not 8-bit RGBA".to_owned()));
    }
    let mut rgba = vec![0; width as usize * height as usize * 4];
    reader
        .next_frame(&mut rgba)
        .map_err(|err| invalid(format!("invalid PNG: {err}")))?;
    Ok((width, height, rgba))
}

fn fit_dimensions(src_w: u32, src_h: u32, max_w: u32, max_h: u32) -> (u32, u32) {
    if src_w <= max_w && src_h <= max_h {
        return (src_w, src_h);
    }
    let scale_w = f64::from(max_w) / f64::from(src_w);
    let scale_h = f64::from(max_h) / f64::from(src_h);
    let scale = scale_w.min(scale_h);
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    let w = ((f64::from(src_w) * scale).round() as u32).clamp(1, max_w);
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    let h = ((f64::from(src_h) * scale).round() as u32).clamp(1, max_h);
    (w, h)
}
