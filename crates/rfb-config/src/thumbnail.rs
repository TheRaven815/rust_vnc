//! Pure-Rust RGBA PNG thumbnail encoder/decoder (`zlib-rs`) for SQLite address book previews.

use std::io::{Read, Write};

use flate2::Compression;
use flate2::read::ZlibDecoder;
use flate2::write::ZlibEncoder;

use crate::ConfigError;

const PNG_SIGNATURE: [u8; 8] = [0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A];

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

    let mut raw_scanlines = Vec::with_capacity((row_bytes + 1) * (height as usize));
    for y in 0..(height as usize) {
        raw_scanlines.push(0u8); // Filter type 0 (None)
        let start = y * row_bytes;
        raw_scanlines.extend_from_slice(&rgba[start..start + row_bytes]);
    }

    let mut encoder = ZlibEncoder::new(Vec::new(), Compression::fast());
    encoder.write_all(&raw_scanlines)?;
    let idat = encoder.finish()?;

    let mut out = Vec::with_capacity(64 + idat.len());
    out.extend_from_slice(&PNG_SIGNATURE);

    let mut ihdr = [0u8; 13];
    ihdr[0..4].copy_from_slice(&width.to_be_bytes());
    ihdr[4..8].copy_from_slice(&height.to_be_bytes());
    ihdr[8] = 8; // bit depth
    ihdr[9] = 6; // color type RGBA
    ihdr[10] = 0; // compression deflate
    ihdr[11] = 0; // filter adaptive
    ihdr[12] = 0; // interlace none
    write_png_chunk(&mut out, *b"IHDR", &ihdr);
    write_png_chunk(&mut out, *b"IDAT", &idat);
    write_png_chunk(&mut out, *b"IEND", &[]);
    Ok(out)
}

/// Decodes a standard non-interlaced 8-bit RGBA PNG (such as thumbnails produced by
/// [`encode_rgba_thumbnail_png`]) into `(width, height, rgba_bytes)`.
pub fn decode_rgba_png(bytes: &[u8]) -> Result<(u32, u32, Vec<u8>), ConfigError> {
    if bytes.len() < 33 || bytes[0..8] != PNG_SIGNATURE {
        return Err(ConfigError::InvalidValue {
            key: "thumbnail".to_owned(),
            reason: "invalid PNG signature".to_owned(),
        });
    }

    let mut pos = 8usize;
    let mut width = 0u32;
    let mut height = 0u32;
    let mut idat_all = Vec::new();

    while pos + 12 <= bytes.len() {
        let len = u32::from_be_bytes([bytes[pos], bytes[pos + 1], bytes[pos + 2], bytes[pos + 3]])
            as usize;
        let kind = &bytes[pos + 4..pos + 8];
        let data_start = pos + 8;
        let Some(data_end) = data_start.checked_add(len) else {
            break;
        };
        if data_end + 4 > bytes.len() {
            break;
        }
        let chunk = &bytes[data_start..data_end];
        match kind {
            b"IHDR" if chunk.len() == 13 => {
                width = u32::from_be_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
                height = u32::from_be_bytes([chunk[4], chunk[5], chunk[6], chunk[7]]);
                if chunk[8] != 8 || chunk[9] != 6 || chunk[12] != 0 {
                    return Err(ConfigError::InvalidValue {
                        key: "thumbnail".to_owned(),
                        reason: "unsupported PNG format (expected 8-bit RGBA)".to_owned(),
                    });
                }
            }
            b"IDAT" => {
                if idat_all.len().saturating_add(chunk.len()) > 8 * 1024 * 1024 {
                    return Err(ConfigError::InvalidValue {
                        key: "thumbnail".to_owned(),
                        reason: "PNG IDAT exceeds 8 MiB limit".to_owned(),
                    });
                }
                idat_all.extend_from_slice(chunk);
            }
            b"IEND" => break,
            _ => {}
        }
        pos = data_end + 4;
    }

    if width == 0 || height == 0 || width > 2048 || height > 2048 {
        return Err(ConfigError::InvalidValue {
            key: "thumbnail".to_owned(),
            reason: "invalid PNG thumbnail dimensions".to_owned(),
        });
    }

    let row_bytes = (width as usize) * 4;
    let expected_raw = (row_bytes + 1) * (height as usize);
    let mut inflated = Vec::with_capacity(expected_raw);
    let mut dec = ZlibDecoder::new(idat_all.as_slice()).take((expected_raw + 1) as u64);
    dec.read_to_end(&mut inflated)?;
    if inflated.len() < expected_raw {
        return Err(ConfigError::InvalidValue {
            key: "thumbnail".to_owned(),
            reason: "truncated PNG scanline stream".to_owned(),
        });
    }

    let mut rgba = Vec::with_capacity(row_bytes * (height as usize));
    for y in 0..(height as usize) {
        let row_start = y * (row_bytes + 1);
        let filter = inflated[row_start];
        if filter != 0 {
            return Err(ConfigError::InvalidValue {
                key: "thumbnail".to_owned(),
                reason: format!("unsupported PNG scanline filter {filter}"),
            });
        }
        rgba.extend_from_slice(&inflated[row_start + 1..row_start + 1 + row_bytes]);
    }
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

fn write_png_chunk(out: &mut Vec<u8>, chunk_type: [u8; 4], data: &[u8]) {
    let len = u32::try_from(data.len()).unwrap_or(0);
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(&chunk_type);
    out.extend_from_slice(data);
    let crc = crc32_chunk(chunk_type, data);
    out.extend_from_slice(&crc.to_be_bytes());
}

fn crc32_chunk(chunk_type: [u8; 4], data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &b in chunk_type.iter().chain(data.iter()) {
        crc ^= u32::from(b);
        for _ in 0..8 {
            let mask = 0u32.wrapping_sub(crc & 1);
            crc = (crc >> 1) ^ (0xEDB8_8320u32 & mask);
        }
    }
    !crc
}
