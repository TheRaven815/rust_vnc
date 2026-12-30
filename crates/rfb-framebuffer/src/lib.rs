//! Framebuffer storage, colour conversion, and dirty-region tracking.

#![forbid(unsafe_code)]

pub mod buffer;
pub mod color;
pub mod nv12;
pub mod region;

pub use buffer::{FullFramePixelBuffer, WritableFramebuffer};
pub use color::{ColorConverter, ColourMap, OutputPixelOrder, expand_3byte_row};
pub use nv12::{Nv12Picture, write_nv12};
pub use region::Region;

#[cfg(test)]
mod tests {
    use rfb_core::{ColourMapEntry, PixelFormat, Rect, RfbError};

    use super::*;

    #[test]
    fn copy_rect_handles_overlapping_regions_in_all_directions() -> Result<(), RfbError> {
        let mut fb =
            FullFramePixelBuffer::new(4, 4, PixelFormat::rgba8888(), OutputPixelOrder::Rgba8)?;
        // Fill each pixel (x, y) with unique colour [x, y, x+y, 255].
        for y in 0u16..4 {
            for x in 0u16..4 {
                let x_u8 = u8::try_from(x).unwrap_or(0);
                let y_u8 = u8::try_from(y).unwrap_or(0);
                fb.fill_rect(Rect::new(x, y, 1, 1), [x_u8, y_u8, x_u8 + y_u8, 255])?;
            }
        }
        let _ = fb.take_dirty_region();

        // Copy 3x3 from (0,0) -> (1,1) (overlapping down-right).
        fb.copy_rect(0, 0, 1, 1, 3, 3)?;
        assert_eq!(fb.pixel_at(1, 1), Some([0, 0, 0, 255]));
        assert_eq!(fb.pixel_at(2, 2), Some([1, 1, 2, 255]));
        assert_eq!(fb.pixel_at(3, 3), Some([2, 2, 4, 255]));
        assert_eq!(fb.dirty_region().rects(), &[Rect::new(1, 1, 3, 3)]);

        // Copy 3x3 from (1,1) -> (0,0) (overlapping up-left).
        fb.copy_rect(1, 1, 0, 0, 3, 3)?;
        assert_eq!(fb.pixel_at(0, 0), Some([0, 0, 0, 255]));
        assert_eq!(fb.pixel_at(2, 2), Some([2, 2, 4, 255]));
        Ok(())
    }

    #[test]
    fn color_converter_supports_rgb565_big_endian_and_indexed_palette() -> Result<(), RfbError> {
        // 16-bit RGB565 pure red (0xF800) little-endian -> RGBA [255, 0, 0, 255]
        let conv565 = ColorConverter::new(PixelFormat::rgb565(), OutputPixelOrder::Rgba8);
        let cmap = ColourMap::new();
        assert_eq!(
            conv565.convert_pixel(&0xF800u16.to_le_bytes(), &cmap),
            [255, 0, 0, 255]
        );
        assert_eq!(
            conv565.convert_pixel(&0x07E0u16.to_le_bytes(), &cmap),
            [0, 255, 0, 255]
        );
        assert_eq!(
            conv565.convert_pixel(&0x001Fu16.to_le_bytes(), &cmap),
            [0, 0, 255, 255]
        );

        // Indexed 8-bit colour map
        let pf_idx = PixelFormat {
            bits_per_pixel: 8,
            depth: 8,
            big_endian: false,
            true_colour: false,
            red_max: 0,
            green_max: 0,
            blue_max: 0,
            red_shift: 0,
            green_shift: 0,
            blue_shift: 0,
        };
        let mut fb = FullFramePixelBuffer::new(2, 1, pf_idx, OutputPixelOrder::Bgra8)?;
        fb.update_colour_map(
            10,
            &[ColourMapEntry {
                red: 0xAB00,
                green: 0xCD00,
                blue: 0xEF00,
            }],
        );
        fb.write_raw_rect(Rect::new(0, 0, 2, 1), &[10, 10])?;
        // BGRA order: [B=0xEF, G=0xCD, R=0xAB, A=0xFF]
        assert_eq!(fb.pixel_at(0, 0), Some([0xEF, 0xCD, 0xAB, 0xFF]));
        assert_eq!(fb.pixel_at(1, 0), Some([0xEF, 0xCD, 0xAB, 0xFF]));
        Ok(())
    }

    #[test]
    fn drawing_steps_leave_damage_tracking_to_the_decoder() -> Result<(), RfbError> {
        let pf = PixelFormat::rgba8888();
        let mut fb = FullFramePixelBuffer::new(4, 4, pf, OutputPixelOrder::Rgba8)?;
        let _ = fb.take_dirty_region();
        fb.fill_rect(Rect::new(0, 0, 2, 2), [1, 2, 3, 255])?;
        fb.write_raw_rect(Rect::new(0, 0, 1, 1), &[1, 2, 3, 0])?;
        fb.write_converted_row(0, 0, &[1, 2, 3, 255])?;
        assert!(fb.dirty_region().is_empty());
        fb.mark_dirty(Rect::new(0, 0, 2, 2));
        assert_eq!(fb.take_dirty_region().rects(), &[Rect::new(0, 0, 2, 2)]);
        Ok(())
    }

    #[test]
    fn three_byte_rows_are_expanded_in_any_channel_order() {
        let rgb = [1, 2, 3, 4, 5, 6];
        let mut out = [0; 8];
        OutputPixelOrder::Rgba8.pack_rgb_row(&rgb, &mut out);
        assert_eq!(out, [1, 2, 3, 255, 4, 5, 6, 255]);
        OutputPixelOrder::Bgra8.pack_rgb_row(&rgb, &mut out);
        assert_eq!(out, [3, 2, 1, 255, 6, 5, 4, 255]);
        expand_3byte_row(&rgb, &mut out, [1, 2, 0]);
        assert_eq!(out, [2, 3, 1, 255, 5, 6, 4, 255]);
    }

    #[test]
    fn region_coalesces_contained_rects_and_tracks_bounding_box() {
        let mut reg = Region::new();
        assert!(reg.is_empty());
        reg.add_rect(Rect::new(10, 10, 20, 20));
        reg.add_rect(Rect::new(12, 12, 5, 5)); // Contained -> skipped
        assert_eq!(reg.rects().len(), 1);
        reg.add_rect(Rect::new(50, 40, 10, 10));
        assert_eq!(reg.rects().len(), 2);
        assert_eq!(reg.bounding_box(), Some(Rect::new(10, 10, 50, 40)));
    }
}
