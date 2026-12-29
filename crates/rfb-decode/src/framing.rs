//! Async wire-level rectangle payload framer (`P3.3.2` pipeline support).
//!
//! Reads the exact encoded byte payload of any supported RFB rectangle without running
//! zlib decompression, JPEG decoding, or pixel format conversion on the async network task.

use rfb_core::{Encoding, EncodingId, PixelFormat, Rect, RectHeader, RfbError};
use tokio::io::{AsyncRead, AsyncReadExt};

use crate::jpeg::H264FrameHeader;
use crate::rre::MAX_RRE_SUBRECTS;
use crate::tight::read_tight_rect_bytes;
use crate::zlib::{MAX_COMPRESSED_RECT_BYTES, MAX_DECOMPRESSED_RECT_BYTES};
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
        EncodingId::Encoding(Encoding::Rre) => read_rre_bytes(reader, pf, false).await,
        EncodingId::Encoding(Encoding::CoRre) => read_rre_bytes(reader, pf, true).await,
        EncodingId::Encoding(Encoding::Hextile) => {
            read_hextile_bytes(reader, rect, pf, false).await
        }
        EncodingId::Encoding(Encoding::ZlibHex) => read_hextile_bytes(reader, rect, pf, true).await,
        EncodingId::Encoding(Encoding::Zlib | Encoding::Zrle | Encoding::Jpeg) => {
            read_u32_length_prefixed(reader).await
        }
        EncodingId::Encoding(Encoding::H264 | Encoding::OpenH264) => {
            read_h264_rect_bytes(reader).await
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
    let mut len_bytes = [0u8; 4];
    reader.read_exact(&mut len_bytes).await?;
    let payload_len =
        usize::try_from(u32::from_be_bytes(len_bytes)).map_err(|_| RfbError::LimitExceeded {
            context: "Rect.compressed_length",
            actual: usize::MAX,
            limit: MAX_COMPRESSED_RECT_BYTES,
        })?;
    if payload_len > MAX_COMPRESSED_RECT_BYTES {
        return Err(RfbError::LimitExceeded {
            context: "Rect.compressed_length",
            actual: payload_len,
            limit: MAX_COMPRESSED_RECT_BYTES,
        });
    }
    let mut out = Vec::with_capacity(4 + payload_len);
    out.extend_from_slice(&len_bytes);
    out.resize(4 + payload_len, 0);
    if payload_len > 0 {
        reader.read_exact(&mut out[4..]).await?;
    }
    Ok(out)
}

async fn read_h264_rect_bytes<R: AsyncRead + Unpin + Send>(
    reader: &mut R,
) -> Result<Vec<u8>, RfbError> {
    let mut hdr_bytes = [0u8; H264FrameHeader::WIRE_LEN];
    reader.read_exact(&mut hdr_bytes).await?;
    let hdr = H264FrameHeader::from_be_bytes(hdr_bytes);
    let payload_len = usize::try_from(hdr.payload_len).map_err(|_| RfbError::LimitExceeded {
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
    let mut out = Vec::with_capacity(H264FrameHeader::WIRE_LEN + payload_len);
    out.extend_from_slice(&hdr_bytes);
    out.resize(H264FrameHeader::WIRE_LEN + payload_len, 0);
    if payload_len > 0 {
        reader
            .read_exact(&mut out[H264FrameHeader::WIRE_LEN..])
            .await?;
    }
    Ok(out)
}

async fn read_rre_bytes<R: AsyncRead + Unpin + Send>(
    reader: &mut R,
    pf: PixelFormat,
    compact: bool,
) -> Result<Vec<u8>, RfbError> {
    let bpp = pf.bytes_per_pixel();
    let mut hdr = [0u8; 4];
    reader.read_exact(&mut hdr).await?;
    let num_subrects =
        usize::try_from(u32::from_be_bytes(hdr)).map_err(|_| RfbError::LimitExceeded {
            context: if compact {
                "CoRRE.subrects"
            } else {
                "RRE.subrects"
            },
            actual: usize::MAX,
            limit: MAX_RRE_SUBRECTS,
        })?;
    if num_subrects > MAX_RRE_SUBRECTS {
        return Err(RfbError::LimitExceeded {
            context: if compact {
                "CoRRE.subrects"
            } else {
                "RRE.subrects"
            },
            actual: num_subrects,
            limit: MAX_RRE_SUBRECTS,
        });
    }
    let subrect_geom_bytes = if compact { 4 } else { 8 };
    let body_len = num_subrects
        .checked_mul(bpp + subrect_geom_bytes)
        .and_then(|n| n.checked_add(bpp))
        .ok_or(RfbError::LimitExceeded {
            context: if compact { "CoRRE.bytes" } else { "RRE.bytes" },
            actual: usize::MAX,
            limit: MAX_DECOMPRESSED_RECT_BYTES,
        })?;
    if body_len > MAX_DECOMPRESSED_RECT_BYTES {
        return Err(RfbError::LimitExceeded {
            context: if compact { "CoRRE.bytes" } else { "RRE.bytes" },
            actual: body_len,
            limit: MAX_DECOMPRESSED_RECT_BYTES,
        });
    }
    let mut out = Vec::with_capacity(4 + body_len);
    out.extend_from_slice(&hdr);
    out.resize(4 + body_len, 0);
    reader.read_exact(&mut out[4..]).await?;
    Ok(out)
}

async fn read_hextile_bytes<R: AsyncRead + Unpin + Send>(
    reader: &mut R,
    rect: Rect,
    pf: PixelFormat,
    allow_zlibhex: bool,
) -> Result<Vec<u8>, RfbError> {
    const SUB_RAW: u8 = 1 << 0;
    const SUB_BG: u8 = 1 << 1;
    const SUB_FG: u8 = 1 << 2;
    const SUB_ANY: u8 = 1 << 3;
    const SUB_COLOURED: u8 = 1 << 4;
    const SUB_ZLIB_RAW: u8 = 1 << 5;
    const SUB_ZLIB: u8 = 1 << 6;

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

            if allow_zlibhex && (flags & SUB_ZLIB_RAW) != 0 {
                let mut len_be = [0u8; 2];
                reader.read_exact(&mut len_be).await?;
                out.extend_from_slice(&len_be);
                let comp_len = usize::from(u16::from_be_bytes(len_be));
                append_exact(reader, comp_len, &mut out).await?;
            } else if (flags & SUB_RAW) != 0 {
                append_exact(reader, tw * th * bpp, &mut out).await?;
            } else {
                if (flags & SUB_BG) != 0 {
                    append_exact(reader, bpp, &mut out).await?;
                }
                if (flags & SUB_FG) != 0 {
                    append_exact(reader, bpp, &mut out).await?;
                }
                if allow_zlibhex && (flags & SUB_ZLIB) != 0 {
                    let mut len_be = [0u8; 2];
                    reader.read_exact(&mut len_be).await?;
                    out.extend_from_slice(&len_be);
                    let comp_len = usize::from(u16::from_be_bytes(len_be));
                    append_exact(reader, comp_len, &mut out).await?;
                } else if (flags & SUB_ANY) != 0 {
                    let mut count = [0u8; 1];
                    reader.read_exact(&mut count).await?;
                    out.push(count[0]);
                    let per_subrect = if (flags & SUB_COLOURED) != 0 {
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
            context: "Hextile.rect_bytes",
            actual: new_len,
            limit: MAX_DECOMPRESSED_RECT_BYTES,
        });
    }
    out.resize(new_len, 0);
    reader.read_exact(&mut out[old_len..]).await?;
    Ok(())
}
