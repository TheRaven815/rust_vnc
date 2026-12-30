//! RFC 6143 §7.7.3 `RRE (2)` and `CoRRE (4)` (Rise-and-Run-length Encoding) decoders.

use rfb_core::{Rect, RfbError};
use rfb_framebuffer::WritableFramebuffer;
use tokio::io::{AsyncRead, AsyncReadExt};

use crate::wire::read_u32_limited;

/// Upper bound on the number of subrectangles in one rectangle.
const MAX_RRE_SUBRECTS: usize = 1_000_000;

/// How the position and size of a subrectangle are written: `u16` values in `RRE`, `u8` values in
/// `CoRRE`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SubrectLayout {
    Rre,
    CoRre,
}

impl SubrectLayout {
    /// Bytes of the position and size of one subrectangle.
    pub(crate) const fn geometry_len(self) -> usize {
        match self {
            Self::Rre => 8,
            Self::CoRre => 4,
        }
    }

    /// Reads the number of subrectangles.
    pub(crate) async fn read_count<R: AsyncRead + Unpin + Send>(
        self,
        reader: &mut R,
    ) -> Result<usize, RfbError> {
        let context = match self {
            Self::Rre => "RRE.subrects",
            Self::CoRre => "CoRRE.subrects",
        };
        read_u32_limited(reader, context, MAX_RRE_SUBRECTS).await
    }

    fn parse(self, raw: [u8; 8]) -> Rect {
        match self {
            Self::Rre => Rect::new(
                u16::from_be_bytes([raw[0], raw[1]]),
                u16::from_be_bytes([raw[2], raw[3]]),
                u16::from_be_bytes([raw[4], raw[5]]),
                u16::from_be_bytes([raw[6], raw[7]]),
            ),
            Self::CoRre => Rect::new(raw[0].into(), raw[1].into(), raw[2].into(), raw[3].into()),
        }
    }

    /// Fills the background, then draws the solid-colour subrectangles.
    async fn decode<R: AsyncRead + Unpin + Send>(
        self,
        reader: &mut R,
        rect: Rect,
        fb: &mut dyn WritableFramebuffer,
    ) -> Result<(), RfbError> {
        rect.validate_bounds(fb.width(), fb.height())?;
        let count = self.read_count(reader).await?;

        let bpp = fb.converter().src_bpp();
        let mut px_buf = [0u8; 4];
        reader.read_exact(&mut px_buf[..bpp]).await?;
        let bg = fb
            .converter()
            .convert_pixel(&px_buf[..bpp], fb.colour_map());
        fb.fill_rect(rect, bg)?;

        let mut raw = [0u8; 8];
        for _ in 0..count {
            reader.read_exact(&mut px_buf[..bpp]).await?;
            reader.read_exact(&mut raw[..self.geometry_len()]).await?;
            let color = fb
                .converter()
                .convert_pixel(&px_buf[..bpp], fb.colour_map());
            fill_subrect(fb, rect, self.parse(raw), color)?;
        }

        fb.mark_dirty(rect);
        Ok(())
    }
}

/// Fills `sub`, whose position is relative to `parent`, and refuses one that leaves it.
pub(crate) fn fill_subrect(
    fb: &mut dyn WritableFramebuffer,
    parent: Rect,
    sub: Rect,
    color: [u8; 4],
) -> Result<(), RfbError> {
    if u32::from(sub.x) + u32::from(sub.width) > u32::from(parent.width)
        || u32::from(sub.y) + u32::from(sub.height) > u32::from(parent.height)
    {
        return Err(RfbError::RectOutOfBounds {
            x: parent.x.saturating_add(sub.x),
            y: parent.y.saturating_add(sub.y),
            width: sub.width,
            height: sub.height,
            fb_width: fb.width(),
            fb_height: fb.height(),
        });
    }
    let target = Rect::new(parent.x + sub.x, parent.y + sub.y, sub.width, sub.height);
    fb.fill_rect(target, color)
}

/// Decodes `RRE (2)` rectangles: background fill followed by solid-colour subrectangles.
#[derive(Debug, Default, Clone, Copy)]
pub struct RreDecoder;

impl RreDecoder {
    /// Reads an `RRE` rectangle from `reader` and renders it into `fb`.
    pub async fn decode<R: AsyncRead + Unpin + Send>(
        reader: &mut R,
        rect: Rect,
        fb: &mut dyn WritableFramebuffer,
    ) -> Result<(), RfbError> {
        SubrectLayout::Rre.decode(reader, rect, fb).await
    }
}

/// Decodes `CoRRE (4)` (Compact RRE) rectangles: `RRE (2)` with 1-byte subrectangle coordinates.
#[derive(Debug, Default, Clone, Copy)]
pub struct CoRreDecoder;

impl CoRreDecoder {
    /// Reads a `CoRRE (4)` rectangle from `reader` and renders it into `fb`.
    pub async fn decode<R: AsyncRead + Unpin + Send>(
        reader: &mut R,
        rect: Rect,
        fb: &mut dyn WritableFramebuffer,
    ) -> Result<(), RfbError> {
        SubrectLayout::CoRre.decode(reader, rect, fb).await
    }
}
