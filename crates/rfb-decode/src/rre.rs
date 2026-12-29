//! RFC 6143 §7.7.3 `RRE (2)` (Rise-and-Run-length Encoding) decoder.

use rfb_core::{Rect, RfbError};
use rfb_framebuffer::WritableFramebuffer;
use tokio::io::{AsyncRead, AsyncReadExt};

/// Defensive upper bound on RRE/CoRRE subrectangle count per rectangle (shared with framer).
pub(crate) const MAX_RRE_SUBRECTS: usize = 1_000_000;

/// Decodes `RRE (2)` rectangles: background fill followed by `N` solid-colour subrectangles.
#[derive(Debug, Default, Clone, Copy)]
pub struct RreDecoder;

impl RreDecoder {
    /// Reads an `RRE` rectangle from `reader` and renders it into `fb`.
    pub async fn decode<R: AsyncRead + Unpin + Send>(
        reader: &mut R,
        rect: Rect,
        fb: &mut dyn WritableFramebuffer,
    ) -> Result<(), RfbError> {
        rect.validate_bounds(fb.width(), fb.height())?;

        let mut count_bytes = [0u8; 4];
        reader.read_exact(&mut count_bytes).await?;
        let subrect_count = usize::try_from(u32::from_be_bytes(count_bytes)).map_err(|_| {
            RfbError::LimitExceeded {
                context: "RRE.number_of_subrectangles",
                actual: usize::MAX,
                limit: MAX_RRE_SUBRECTS,
            }
        })?;
        if subrect_count > MAX_RRE_SUBRECTS {
            return Err(RfbError::LimitExceeded {
                context: "RRE.number_of_subrectangles",
                actual: subrect_count,
                limit: MAX_RRE_SUBRECTS,
            });
        }

        let bpp = fb.converter().src_bpp();
        let mut px_buf = [0u8; 4];
        reader.read_exact(&mut px_buf[..bpp]).await?;
        let bg = fb
            .converter()
            .convert_pixel(&px_buf[..bpp], fb.colour_map());
        fb.fill_rect(rect, bg)?;

        let mut hdr = [0u8; 8];
        for _ in 0..subrect_count {
            reader.read_exact(&mut px_buf[..bpp]).await?;
            reader.read_exact(&mut hdr).await?;

            let color = fb
                .converter()
                .convert_pixel(&px_buf[..bpp], fb.colour_map());
            let sx = u16::from_be_bytes([hdr[0], hdr[1]]);
            let sy = u16::from_be_bytes([hdr[2], hdr[3]]);
            let sw = u16::from_be_bytes([hdr[4], hdr[5]]);
            let sh = u16::from_be_bytes([hdr[6], hdr[7]]);

            // Validate subrect lies inside the parent rectangle without u16 overflow.
            if u32::from(sx) + u32::from(sw) > u32::from(rect.width)
                || u32::from(sy) + u32::from(sh) > u32::from(rect.height)
            {
                return Err(RfbError::RectOutOfBounds {
                    x: rect.x.saturating_add(sx),
                    y: rect.y.saturating_add(sy),
                    width: sw,
                    height: sh,
                    fb_width: fb.width(),
                    fb_height: fb.height(),
                });
            }

            let sub = Rect::new(rect.x + sx, rect.y + sy, sw, sh);
            fb.fill_rect(sub, color)?;
        }

        fb.mark_dirty(rect);
        Ok(())
    }
}

/// Decodes `CoRRE (4)` (Compact RRE) rectangles: identical to `RRE (2)` except subrectangle
/// coordinates `(x, y, w, h)` are encoded as 1-byte `u8` values instead of `u16`.
#[derive(Debug, Default, Clone, Copy)]
pub struct CoRreDecoder;

impl CoRreDecoder {
    /// Reads a `CoRRE (4)` rectangle from `reader` and renders it into `fb`.
    pub async fn decode<R: AsyncRead + Unpin + Send>(
        reader: &mut R,
        rect: Rect,
        fb: &mut dyn WritableFramebuffer,
    ) -> Result<(), RfbError> {
        rect.validate_bounds(fb.width(), fb.height())?;

        let mut count_bytes = [0u8; 4];
        reader.read_exact(&mut count_bytes).await?;
        let subrect_count = usize::try_from(u32::from_be_bytes(count_bytes)).map_err(|_| {
            RfbError::LimitExceeded {
                context: "CoRRE.number_of_subrectangles",
                actual: usize::MAX,
                limit: MAX_RRE_SUBRECTS,
            }
        })?;
        if subrect_count > MAX_RRE_SUBRECTS {
            return Err(RfbError::LimitExceeded {
                context: "CoRRE.number_of_subrectangles",
                actual: subrect_count,
                limit: MAX_RRE_SUBRECTS,
            });
        }

        let bpp = fb.converter().src_bpp();
        let mut px_buf = [0u8; 4];
        reader.read_exact(&mut px_buf[..bpp]).await?;
        let bg = fb
            .converter()
            .convert_pixel(&px_buf[..bpp], fb.colour_map());
        fb.fill_rect(rect, bg)?;

        let mut hdr = [0u8; 4];
        for _ in 0..subrect_count {
            reader.read_exact(&mut px_buf[..bpp]).await?;
            reader.read_exact(&mut hdr).await?;

            let color = fb
                .converter()
                .convert_pixel(&px_buf[..bpp], fb.colour_map());
            let sx = u16::from(hdr[0]);
            let sy = u16::from(hdr[1]);
            let sw = u16::from(hdr[2]);
            let sh = u16::from(hdr[3]);

            if u32::from(sx) + u32::from(sw) > u32::from(rect.width)
                || u32::from(sy) + u32::from(sh) > u32::from(rect.height)
            {
                return Err(RfbError::RectOutOfBounds {
                    x: rect.x.saturating_add(sx),
                    y: rect.y.saturating_add(sy),
                    width: sw,
                    height: sh,
                    fb_width: fb.width(),
                    fb_height: fb.height(),
                });
            }

            let sub = Rect::new(rect.x + sx, rect.y + sy, sw, sh);
            fb.fill_rect(sub, color)?;
        }

        fb.mark_dirty(rect);
        Ok(())
    }
}
