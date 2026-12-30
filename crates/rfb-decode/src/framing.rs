//! Async wire-level rectangle payload framer.
//!
//! Reads the exact encoded byte payload of any supported RFB rectangle without running
//! zlib decompression, JPEG decoding, or pixel format conversion on the async network task.

use rfb_core::{Encoding, EncodingId, PixelFormat, Rect, RectHeader, RfbError};
use tokio::io::{AsyncRead, AsyncReadExt};

use crate::hextile::{
    SUBENCODING_ANY_SUBRECTS, SUBENCODING_BG_SPECIFIED, SUBENCODING_FG_SPECIFIED, SUBENCODING_RAW,
    SUBENCODING_SUBRECTS_COLOURED,
};
use crate::rre::SubrectLayout;
use crate::tight::read_tight_rect_bytes;
use crate::wire::read_u32_limited;
use crate::zlib::{MAX_COMPRESSED_RECT_BYTES, MAX_DECOMPRESSED_RECT_BYTES};
use crate::zlibhex::{SUBENCODING_ZLIB, SUBENCODING_ZLIB_RAW};
use crate::zrle::{CpixelLayout, read_trle_rect_bytes};

/// Reads the complete wire payload for `header` from `reader` into a newly allocated `Vec<u8>`.
///
/// The returned buffer can be passed directly to [`crate::Dispatcher::dispatch`] on a dedicated
/// CPU decoder thread via `let mut slice: &[u8] = &payload;`.
pub async fn read_rect_payload<R: AsyncRead + Unpin + Send>(
    header: RectHeader,
    reader: &mut R,
    pf: PixelFormat,
    fb_width: u16,
    fb_height: u16,
) -> Result<Vec<u8>, RfbError> {
    header.rect.validate_bounds(fb_width, fb_height)?;
    let rect = header.rect;

    match header.encoding {
        EncodingId::Encoding(Encoding::Raw) => {
            let len = rect.pixel_count().checked_mul(pf.bytes_per_pixel()).ok_or(
                RfbError::LimitExceeded {
                    context: "Raw.rect_bytes",
                    actual: usize::MAX,
                    limit: MAX_DECOMPRESSED_RECT_BYTES,
                },
            )?;
            if len > MAX_DECOMPRESSED_RECT_BYTES {
                return Err(RfbError::LimitExceeded {
                    context: "Raw.rect_bytes",
                    actual: len,
                    limit: MAX_DECOMPRESSED_RECT_BYTES,
                });
            }
            let mut out = vec![0u8; len];
            if len > 0 {
                reader.read_exact(&mut out).await?;
            }
            Ok(out)
        }
        EncodingId::Encoding(Encoding::CopyRect) => {
            let mut out = vec![0u8; 4];
            reader.read_exact(&mut out).await?;
            Ok(out)
        }
        EncodingId::Encoding(Encoding::Rre) => read_rre_bytes(reader, pf, SubrectLayout::Rre).await,
        EncodingId::Encoding(Encoding::CoRre) => {
            read_rre_bytes(reader, pf, SubrectLayout::CoRre).await
        }
        EncodingId::Encoding(Encoding::Hextile) => {
            read_hextile_bytes(reader, rect, pf, false).await
        }
        EncodingId::Encoding(Encoding::ZlibHex) => read_hextile_bytes(reader, rect, pf, true).await,
        EncodingId::Encoding(Encoding::Zlib | Encoding::Zrle | Encoding::Jpeg) => {
            read_u32_length_prefixed(reader).await
        }
        EncodingId::Encoding(Encoding::OpenH264) => {
            let len =
                read_u32_limited(reader, "OpenH264.length", MAX_COMPRESSED_RECT_BYTES).await?;
            // The flags follow the length.
            read_counted(reader, len, 4 + len).await
        }
        EncodingId::Encoding(Encoding::Trle) => {
            let mut out = Vec::new();
            if !rect.is_empty() {
                let cpixel_len = CpixelLayout::from_pixel_format(pf).byte_len();
                read_trle_rect_bytes(reader, rect, cpixel_len, &mut out).await?;
            }
            Ok(out)
        }
        EncodingId::Encoding(Encoding::Tight) => {
            let mut out = Vec::new();
            read_tight_rect_bytes(reader, rect, pf, &mut out).await?;
            Ok(out)
        }
        other => Err(RfbError::UnsupportedEncoding(i32::from(other))),
    }
}

async fn read_u32_length_prefixed<R: AsyncRead + Unpin + Send>(
    reader: &mut R,
) -> Result<Vec<u8>, RfbError> {
    let len = read_u32_limited(reader, "Rect.compressed_length", MAX_COMPRESSED_RECT_BYTES).await?;
    read_counted(reader, len, len).await
}

async fn read_rre_bytes<R: AsyncRead + Unpin + Send>(
    reader: &mut R,
    pf: PixelFormat,
    layout: SubrectLayout,
) -> Result<Vec<u8>, RfbError> {
    let count = layout.read_count(reader).await?;
    let bpp = pf.bytes_per_pixel();
    read_counted(reader, count, bpp + count * (bpp + layout.geometry_len())).await
}

/// Returns `count` as it is sent on the wire, followed by the next `len` bytes.
async fn read_counted<R: AsyncRead + Unpin + Send>(
    reader: &mut R,
    count: usize,
    len: usize,
) -> Result<Vec<u8>, RfbError> {
    let mut out = Vec::with_capacity(4 + len);
    out.extend_from_slice(&u32::try_from(count).unwrap_or(u32::MAX).to_be_bytes());
    append_exact(reader, len, &mut out).await?;
    Ok(out)
}

async fn read_hextile_bytes<R: AsyncRead + Unpin + Send>(
    reader: &mut R,
    rect: Rect,
    pf: PixelFormat,
    allow_zlibhex: bool,
) -> Result<Vec<u8>, RfbError> {
    let mut out = Vec::new();
    if rect.is_empty() {
        return Ok(out);
    }

    let bpp = pf.bytes_per_pixel();
    let mut ty: u16 = 0;
    while ty < rect.height {
        let th = usize::from((rect.height - ty).min(16));
        let mut tx: u16 = 0;
        while tx < rect.width {
            let tw = usize::from((rect.width - tx).min(16));
            let mut flags_buf = [0u8; 1];
            reader.read_exact(&mut flags_buf).await?;
            let flags = flags_buf[0];
            out.push(flags);

            if allow_zlibhex && (flags & SUBENCODING_ZLIB_RAW) != 0 {
                let mut len_be = [0u8; 2];
                reader.read_exact(&mut len_be).await?;
                out.extend_from_slice(&len_be);
                let comp_len = usize::from(u16::from_be_bytes(len_be));
                append_exact(reader, comp_len, &mut out).await?;
            } else if (flags & SUBENCODING_RAW) != 0 {
                append_exact(reader, tw * th * bpp, &mut out).await?;
            } else {
                if (flags & SUBENCODING_BG_SPECIFIED) != 0 {
                    append_exact(reader, bpp, &mut out).await?;
                }
                if (flags & SUBENCODING_FG_SPECIFIED) != 0 {
                    append_exact(reader, bpp, &mut out).await?;
                }
                if allow_zlibhex && (flags & SUBENCODING_ZLIB) != 0 {
                    let mut len_be = [0u8; 2];
                    reader.read_exact(&mut len_be).await?;
                    out.extend_from_slice(&len_be);
                    let comp_len = usize::from(u16::from_be_bytes(len_be));
                    append_exact(reader, comp_len, &mut out).await?;
                } else if (flags & SUBENCODING_ANY_SUBRECTS) != 0 {
                    let mut count = [0u8; 1];
                    reader.read_exact(&mut count).await?;
                    out.push(count[0]);
                    let per_subrect = if (flags & SUBENCODING_SUBRECTS_COLOURED) != 0 {
                        bpp + 2
                    } else {
                        2
                    };
                    append_exact(reader, usize::from(count[0]) * per_subrect, &mut out).await?;
                }
            }
            tx = tx.saturating_add(16);
        }
        ty = ty.saturating_add(16);
    }
    Ok(out)
}

async fn append_exact<R: AsyncRead + Unpin + Send>(
    reader: &mut R,
    len: usize,
    out: &mut Vec<u8>,
) -> Result<(), RfbError> {
    if len == 0 {
        return Ok(());
    }
    let old_len = out.len();
    let new_len = old_len.saturating_add(len);
    if new_len > MAX_DECOMPRESSED_RECT_BYTES {
        return Err(RfbError::LimitExceeded {
            context: "Rect.encoded_bytes",
            actual: new_len,
            limit: MAX_DECOMPRESSED_RECT_BYTES,
        });
    }
    out.resize(new_len, 0);
    reader.read_exact(&mut out[old_len..]).await?;
    Ok(())
}
