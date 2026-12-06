//! RFC 6143 §7.7.1 `Raw (0)` decoder with streaming row-by-row conversion.

use rfb_core::{Rect, RfbError};
use rfb_framebuffer::WritableFramebuffer;
use tokio::io::{AsyncRead, AsyncReadExt};

/// Decodes `Raw (0)` rectangles directly into the framebuffer row-by-row to avoid large
/// intermediate allocations even for 4K full-screen updates.
#[derive(Debug, Default)]
pub struct RawDecoder {
    raw_row_buf: Vec<u8>,
    converted_row_buf: Vec<u8>,
}

impl RawDecoder {
    /// Creates a new `Raw` decoder.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            raw_row_buf: Vec::new(),
            converted_row_buf: Vec::new(),
        }
    }

    /// Streams raw pixel rows from `reader` and writes them into `fb` within `rect`.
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

        let src_bpp = fb.converter().src_bpp();
        let raw_row_len = usize::from(rect.width) * src_bpp;
        let out_row_len = usize::from(rect.width) * 4;

        self.raw_row_buf.resize(raw_row_len, 0);
        self.converted_row_buf.resize(out_row_len, 0);

        for dy in 0..rect.height {
            reader.read_exact(&mut self.raw_row_buf).await?;
            fb.converter().convert_row(
                &self.raw_row_buf,
                &mut self.converted_row_buf,
                fb.colour_map(),
            );
            fb.write_converted_row(rect.x, rect.y + dy, &self.converted_row_buf)?;
        }

        fb.mark_dirty(rect);
        Ok(())
    }
}
