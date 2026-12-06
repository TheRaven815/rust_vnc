//! RFC 6143 §7.7.2 `CopyRect (1)` decoder.

use rfb_core::{Rect, RfbError};
use rfb_framebuffer::WritableFramebuffer;
use tokio::io::{AsyncRead, AsyncReadExt};

/// Decodes `CopyRect (1)` rectangles (`src_x: u16`, `src_y: u16`) using overlap-safe framebuffer copy.
#[derive(Debug, Default, Clone, Copy)]
pub struct CopyRectDecoder;

impl CopyRectDecoder {
    /// Reads `(src_x, src_y)` from `reader`, validates both source and destination bounds,
    /// and copies the region inside `fb`.
    pub async fn decode<R: AsyncRead + Unpin + Send>(
        reader: &mut R,
        rect: Rect,
        fb: &mut dyn WritableFramebuffer,
    ) -> Result<(), RfbError> {
        let mut coords = [0u8; 4];
        reader.read_exact(&mut coords).await?;
        let src_x = u16::from_be_bytes([coords[0], coords[1]]);
        let src_y = u16::from_be_bytes([coords[2], coords[3]]);

        fb.copy_rect(src_x, src_y, rect.x, rect.y, rect.width, rect.height)
    }
}
