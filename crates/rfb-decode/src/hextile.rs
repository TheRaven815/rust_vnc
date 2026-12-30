//! RFC 6143 §7.7.4 `Hextile (5)` 16x16 tiled decoder.

use rfb_core::{Rect, RfbError};
use rfb_framebuffer::WritableFramebuffer;
use tokio::io::{AsyncRead, AsyncReadExt};

use crate::rre::fill_subrect;

/// Hextile subencoding bitflags (RFC 6143 §7.7.4).
pub(crate) const SUBENCODING_RAW: u8 = 1 << 0;
pub(crate) const SUBENCODING_BG_SPECIFIED: u8 = 1 << 1;
pub(crate) const SUBENCODING_FG_SPECIFIED: u8 = 1 << 2;
pub(crate) const SUBENCODING_ANY_SUBRECTS: u8 = 1 << 3;
pub(crate) const SUBENCODING_SUBRECTS_COLOURED: u8 = 1 << 4;

/// Maximum bytes for a single raw 16x16 tile at 32bpp (`16 * 16 * 4 = 1024`).
pub(crate) const MAX_TILE_RAW_BYTES: usize = 16 * 16 * 4;

/// Position and size of a subrectangle inside its tile, packed into 4 bits each.
pub(crate) fn unpack_geometry([xy, wh]: [u8; 2]) -> Rect {
    Rect::new(
        u16::from(xy >> 4),
        u16::from(xy & 0x0F),
        u16::from(wh >> 4) + 1,
        u16::from(wh & 0x0F) + 1,
    )
}

/// Decodes `Hextile (5)` rectangles partitioned into 16x16 tiles.
#[derive(Debug)]
pub struct HextileDecoder {
    tile_buf: [u8; MAX_TILE_RAW_BYTES],
}

impl Default for HextileDecoder {
    fn default() -> Self {
        Self::new()
    }
}

impl HextileDecoder {
    /// Creates a new `Hextile` decoder with a reusable 1 KiB tile buffer.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            tile_buf: [0u8; MAX_TILE_RAW_BYTES],
        }
    }

    /// Reads and decodes a `Hextile (5)` rectangle from `reader` into `fb`.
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

        let bpp = fb.converter().src_bpp();
        let mut bg = [0u8, 0, 0, 0xFF];
        let mut fg = [0u8, 0, 0, 0xFF];
        let mut px_buf = [0u8; 4];

        let mut ty: u16 = 0;
        while ty < rect.height {
            let th = (rect.height - ty).min(16);
            let mut tx: u16 = 0;
            while tx < rect.width {
                let tw = (rect.width - tx).min(16);
                let tile_rect = Rect::new(rect.x + tx, rect.y + ty, tw, th);

                let mut subenc = [0u8; 1];
                reader.read_exact(&mut subenc).await?;
                let flags = subenc[0];

                if (flags & SUBENCODING_RAW) != 0 {
                    let raw_len = usize::from(tw) * usize::from(th) * bpp;
                    reader.read_exact(&mut self.tile_buf[..raw_len]).await?;
                    fb.write_raw_rect(tile_rect, &self.tile_buf[..raw_len])?;
                } else {
                    if (flags & SUBENCODING_BG_SPECIFIED) != 0 {
                        reader.read_exact(&mut px_buf[..bpp]).await?;
                        bg = fb
                            .converter()
                            .convert_pixel(&px_buf[..bpp], fb.colour_map());
                    }
                    fb.fill_rect(tile_rect, bg)?;

                    if (flags & SUBENCODING_FG_SPECIFIED) != 0 {
                        reader.read_exact(&mut px_buf[..bpp]).await?;
                        fg = fb
                            .converter()
                            .convert_pixel(&px_buf[..bpp], fb.colour_map());
                    }

                    if (flags & SUBENCODING_ANY_SUBRECTS) != 0 {
                        let mut count_byte = [0u8; 1];
                        reader.read_exact(&mut count_byte).await?;
                        let subrect_count = usize::from(count_byte[0]);
                        let coloured = (flags & SUBENCODING_SUBRECTS_COLOURED) != 0;

                        for _ in 0..subrect_count {
                            let color = if coloured {
                                reader.read_exact(&mut px_buf[..bpp]).await?;
                                fb.converter()
                                    .convert_pixel(&px_buf[..bpp], fb.colour_map())
                            } else {
                                fg
                            };

                            let mut xywh = [0u8; 2];
                            reader.read_exact(&mut xywh).await?;
                            fill_subrect(fb, tile_rect, unpack_geometry(xywh), color)?;
                        }
                    }
                }

                tx += 16;
            }
            ty += 16;
        }

        fb.mark_dirty(rect);
        Ok(())
    }
}
