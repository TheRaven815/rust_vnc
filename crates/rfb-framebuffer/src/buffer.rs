//! `WritableFramebuffer` trait and bounds-safe 32-bit `FullFramePixelBuffer`.

use rfb_core::{ColourMapEntry, PixelFormat, Rect, RfbError, protocol::MAX_FRAMEBUFFER_DIM};

use crate::color::{ColorConverter, ColourMap, OutputPixelOrder};
use crate::region::Region;

/// Target framebuffer interface consumed by RFB decoders (`rfb-decode`).
///
/// Decoders draw one rectangle from the server in many small steps. The functions that write
/// pixels therefore do not track damage; call [`Self::mark_dirty`] once for the whole rectangle.
/// Only [`Self::copy_rect`], which is always a complete rectangle, does that itself.
pub trait WritableFramebuffer: Send {
    /// Current framebuffer width in pixels.
    fn width(&self) -> u16;

    /// Current framebuffer height in pixels.
    fn height(&self) -> u16;

    /// Target 32-bit output byte order.
    fn output_order(&self) -> OutputPixelOrder;

    /// Active colour converter (server wire format -> 32-bit output).
    fn converter(&self) -> &ColorConverter;

    /// Active colour palette for indexed pixel formats.
    fn colour_map(&self) -> &ColourMap;

    /// Writes a single row of already-converted 32-bit pixels at `(x, y)`.
    fn write_converted_row(&mut self, x: u16, y: u16, pixels: &[u8]) -> Result<(), RfbError>;

    /// Converts and writes a contiguous raw rectangle of server wire pixels into `rect`.
    fn write_raw_rect(&mut self, rect: Rect, raw_pixels: &[u8]) -> Result<(), RfbError>;

    /// Fills `rect` with a single already-converted 32-bit pixel (`[c0, c1, c2, 0xFF]`).
    fn fill_rect(&mut self, rect: Rect, pixel: [u8; 4]) -> Result<(), RfbError>;

    /// Copies a rectangle of `(width, height)` from `(src_x, src_y)` to `(dst_x, dst_y)`
    /// using overlap-safe `memmove` semantics, and marks the destination as damaged.
    fn copy_rect(
        &mut self,
        src_x: u16,
        src_y: u16,
        dst_x: u16,
        dst_y: u16,
        width: u16,
        height: u16,
    ) -> Result<(), RfbError>;

    /// Marks `rect` as damaged so the renderer uploads only changed regions to the GPU.
    fn mark_dirty(&mut self, rect: Rect);
}

/// CPU-side 32-bit pixel buffer directly uploadable to `wgpu::Texture`.
#[derive(Debug, Clone)]
pub struct FullFramePixelBuffer {
    width: u16,
    height: u16,
    pixels: Vec<u8>,
    converter: ColorConverter,
    colour_map: ColourMap,
    dirty: Region,
}

impl FullFramePixelBuffer {
    /// Allocates a new black opaque framebuffer of `(width, height)`.
    pub fn new(
        width: u16,
        height: u16,
        src_format: PixelFormat,
        output_order: OutputPixelOrder,
    ) -> Result<Self, RfbError> {
        validate_dimensions(width, height)?;
        let byte_len = usize::from(width) * usize::from(height) * 4;
        let mut pixels = vec![0u8; byte_len];
        // Initialize alpha channel to opaque 0xFF.
        for px in pixels.as_chunks_mut::<4>().0 {
            px[3] = 0xFF;
        }
        let mut dirty = Region::new();
        dirty.add_rect(Rect::new(0, 0, width, height));
        Ok(Self {
            width,
            height,
            pixels,
            converter: ColorConverter::new(src_format, output_order),
            colour_map: ColourMap::new(),
            dirty,
        })
    }

    /// Resizes the framebuffer (for `DesktopSize` / `ExtendedDesktopSize`) and marks it all dirty.
    pub fn resize(&mut self, width: u16, height: u16) -> Result<(), RfbError> {
        validate_dimensions(width, height)?;
        let byte_len = usize::from(width) * usize::from(height) * 4;
        self.width = width;
        self.height = height;
        self.pixels.clear();
        self.pixels.resize(byte_len, 0);
        for px in self.pixels.as_chunks_mut::<4>().0 {
            px[3] = 0xFF;
        }
        self.dirty.clear();
        self.dirty.add_rect(Rect::new(0, 0, width, height));
        Ok(())
    }

    /// Updates the server wire pixel format (e.g. after sending `SetPixelFormat`).
    pub fn set_source_format(&mut self, src_format: PixelFormat) {
        let order = self.converter.dst_order();
        self.converter = ColorConverter::new(src_format, order);
    }

    /// Updates the indexed colour map from a `SetColourMapEntries` server message.
    pub fn update_colour_map(&mut self, first_colour: u16, colours: &[ColourMapEntry]) {
        self.colour_map.set_entries(first_colour, colours);
    }

    /// Returns the raw 32-bit pixel slice (`width * height * 4` bytes, row-major).
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.pixels
    }

    /// Returns bytes per row (`width * 4`).
    #[must_use]
    pub const fn stride_bytes(&self) -> usize {
        (self.width as usize) * 4
    }

    /// Returns a pixel `[c0, c1, c2, a]` at `(x, y)`, if in bounds.
    #[must_use]
    pub fn pixel_at(&self, x: u16, y: u16) -> Option<[u8; 4]> {
        if x >= self.width || y >= self.height {
            return None;
        }
        let off = (usize::from(y) * usize::from(self.width) + usize::from(x)) * 4;
        Some([
            self.pixels[off],
            self.pixels[off + 1],
            self.pixels[off + 2],
            self.pixels[off + 3],
        ])
    }

    /// Inspects the accumulated dirty [`Region`] without clearing it.
    #[must_use]
    pub const fn dirty_region(&self) -> &Region {
        &self.dirty
    }

    /// Takes and clears the accumulated dirty [`Region`].
    #[must_use]
    pub fn take_dirty_region(&mut self) -> Region {
        self.dirty.take()
    }
}

impl WritableFramebuffer for FullFramePixelBuffer {
    fn width(&self) -> u16 {
        self.width
    }

    fn height(&self) -> u16 {
        self.height
    }

    fn output_order(&self) -> OutputPixelOrder {
        self.converter.dst_order()
    }

    fn converter(&self) -> &ColorConverter {
        &self.converter
    }

    fn colour_map(&self) -> &ColourMap {
        &self.colour_map
    }

    fn write_converted_row(&mut self, x: u16, y: u16, pixels: &[u8]) -> Result<(), RfbError> {
        if !pixels.len().is_multiple_of(4) {
            return Err(RfbError::ProtocolViolation(
                "converted row byte length must be a multiple of 4".to_owned(),
            ));
        }
        let row_width = u16::try_from(pixels.len() / 4).map_err(|_| RfbError::LimitExceeded {
            context: "framebuffer.row_width",
            actual: pixels.len() / 4,
            limit: usize::from(u16::MAX),
        })?;
        let rect = Rect::new(x, y, row_width, 1);
        rect.validate_bounds(self.width, self.height)?;
        if row_width == 0 {
            return Ok(());
        }
        let start = (usize::from(y) * usize::from(self.width) + usize::from(x)) * 4;
        self.pixels[start..start + pixels.len()].copy_from_slice(pixels);
        Ok(())
    }

    fn write_raw_rect(&mut self, rect: Rect, raw_pixels: &[u8]) -> Result<(), RfbError> {
        rect.validate_bounds(self.width, self.height)?;
        if rect.is_empty() {
            return Ok(());
        }
        let src_bpp = self.converter.src_bpp();
        let expected_len = rect.pixel_count() * src_bpp;
        if raw_pixels.len() != expected_len {
            return Err(RfbError::ProtocolViolation(format!(
                "raw rect byte length mismatch: expected {expected_len}, got {}",
                raw_pixels.len()
            )));
        }
        let src_row_bytes = usize::from(rect.width) * src_bpp;
        let dst_row_bytes = usize::from(rect.width) * 4;
        let stride = self.stride_bytes();

        for row in 0..usize::from(rect.height) {
            let src_start = row * src_row_bytes;
            let src_slice = &raw_pixels[src_start..src_start + src_row_bytes];
            let dst_start = (usize::from(rect.y) + row) * stride + usize::from(rect.x) * 4;
            let dst_slice = &mut self.pixels[dst_start..dst_start + dst_row_bytes];
            self.converter
                .convert_row(src_slice, dst_slice, &self.colour_map);
        }
        Ok(())
    }

    fn fill_rect(&mut self, rect: Rect, pixel: [u8; 4]) -> Result<(), RfbError> {
        rect.validate_bounds(self.width, self.height)?;
        if rect.is_empty() {
            return Ok(());
        }
        let stride = self.stride_bytes();
        let row_bytes = usize::from(rect.width) * 4;
        let first_start = usize::from(rect.y) * stride + usize::from(rect.x) * 4;

        // Fill first row once, then copy to subsequent rows.
        for chunk in self.pixels[first_start..first_start + row_bytes]
            .as_chunks_mut::<4>()
            .0
        {
            chunk.copy_from_slice(&pixel);
        }
        for row in 1..usize::from(rect.height) {
            let dst_start = (usize::from(rect.y) + row) * stride + usize::from(rect.x) * 4;
            self.pixels
                .copy_within(first_start..first_start + row_bytes, dst_start);
        }
        Ok(())
    }

    fn copy_rect(
        &mut self,
        src_x: u16,
        src_y: u16,
        dst_x: u16,
        dst_y: u16,
        width: u16,
        height: u16,
    ) -> Result<(), RfbError> {
        let src_rect = Rect::new(src_x, src_y, width, height);
        let dst_rect = Rect::new(dst_x, dst_y, width, height);
        src_rect.validate_bounds(self.width, self.height)?;
        dst_rect.validate_bounds(self.width, self.height)?;

        if width == 0 || height == 0 || (src_x == dst_x && src_y == dst_y) {
            return Ok(());
        }

        let stride = self.stride_bytes();
        let row_bytes = usize::from(width) * 4;
        let rows = usize::from(height);

        // If moving downwards (dst_y > src_y), iterate bottom-to-top to preserve overlapping rows.
        // Within each row, `slice::copy_within` implements overlap-safe memmove semantics.
        if dst_y > src_y {
            for row in (0..rows).rev() {
                let s = (usize::from(src_y) + row) * stride + usize::from(src_x) * 4;
                let d = (usize::from(dst_y) + row) * stride + usize::from(dst_x) * 4;
                self.pixels.copy_within(s..s + row_bytes, d);
            }
        } else {
            for row in 0..rows {
                let s = (usize::from(src_y) + row) * stride + usize::from(src_x) * 4;
                let d = (usize::from(dst_y) + row) * stride + usize::from(dst_x) * 4;
                self.pixels.copy_within(s..s + row_bytes, d);
            }
        }

        self.dirty.add_rect(dst_rect);
        Ok(())
    }

    fn mark_dirty(&mut self, rect: Rect) {
        self.dirty.add_rect(rect);
    }
}

fn validate_dimensions(width: u16, height: u16) -> Result<(), RfbError> {
    if width == 0 || height == 0 || width > MAX_FRAMEBUFFER_DIM || height > MAX_FRAMEBUFFER_DIM {
        return Err(RfbError::ProtocolViolation(format!(
            "invalid framebuffer dimensions: {width}x{height}"
        )));
    }
    Ok(())
}
