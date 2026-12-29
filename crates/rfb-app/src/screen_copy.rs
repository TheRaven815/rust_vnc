//! Copies the changed parts of the shared screen for the upload to a GPU texture.

use rfb_client::SharedFramebuffer;
use rfb_core::Rect;

/// Pixels to upload. The buffers are kept, so that the screen stays locked only while its
/// changed pixels are copied and no memory is allocated for every frame.
#[derive(Debug, Default)]
pub struct ScreenCopy {
    /// Size of the screen.
    pub size: (u16, u16),
    /// State of the screen that was copied, for the next [`Self::read`].
    pub generation: u64,
    areas: Vec<Rect>,
    pixels: Vec<u8>,
}

impl ScreenCopy {
    /// Reads what changed since `known`, the size and generation that were uploaded last.
    /// Everything is read without `known` and after the size changed.
    /// Returns `false` if the screen cannot be read or is empty.
    pub fn read(&mut self, screen: &SharedFramebuffer, known: Option<((u16, u16), u64)>) -> bool {
        self.areas.clear();
        self.pixels.clear();
        let since = known.map_or(0, |(_, generation)| generation);
        screen
            .sync_since(
                since,
                |width, height, _order, pixels, changed, generation| {
                    self.size = (width, height);
                    self.generation = generation;
                    if width == 0 || height == 0 {
                        return false;
                    }
                    let all = Rect::new(0, 0, width, height);
                    match changed {
                        Some(region) if known.is_some_and(|(size, _)| size == self.size) => {
                            self.areas.extend(region.rects().iter().filter(|r| {
                                r.right() <= u32::from(width) && r.bottom() <= u32::from(height)
                            }));
                            // Rectangles may overlap; never copy more than the whole screen.
                            if self.areas.iter().map(|r| area(*r)).sum::<usize>() > area(all) {
                                self.areas.clear();
                                self.areas.push(all);
                            }
                        }
                        _ => self.areas.push(all),
                    }
                    let stride = usize::from(width) * 4;
                    for area in &self.areas {
                        let row = usize::from(area.width) * 4;
                        let start = usize::from(area.y) * stride + usize::from(area.x) * 4;
                        for line in 0..usize::from(area.height) {
                            let from = start + line * stride;
                            self.pixels.extend_from_slice(&pixels[from..from + row]);
                        }
                    }
                    true
                },
            )
            .unwrap_or(false)
    }

    /// The areas to upload with their tightly packed pixels.
    pub fn areas(&self) -> impl Iterator<Item = (Rect, &[u8])> {
        let mut rest = self.pixels.as_slice();
        self.areas.iter().map(move |&rect| {
            let (pixels, after) = rest.split_at(area(rect) * 4);
            rest = after;
            (rect, pixels)
        })
    }
}

fn area(rect: Rect) -> usize {
    usize::from(rect.width) * usize::from(rect.height)
}

#[cfg(test)]
mod tests {
    use rfb_core::{PixelFormat, RfbError};
    use rfb_framebuffer::{FullFramePixelBuffer, OutputPixelOrder, WritableFramebuffer};

    use super::*;

    #[test]
    fn only_changed_areas_are_copied_into_the_same_buffer() -> Result<(), RfbError> {
        let order = OutputPixelOrder::Rgba8;
        let screen = SharedFramebuffer::new(8, 6, order);
        let mut source = FullFramePixelBuffer::new(8, 6, PixelFormat::rgba8888(), order)?;
        let _ = source.take_dirty_region();
        let mut copy = ScreenCopy::default();

        assert!(copy.read(&screen, None));
        assert_eq!(copy.areas().count(), 1);
        assert_eq!(copy.pixels.len(), 8 * 6 * 4);
        let buffer = copy.pixels.as_ptr();

        assert!(copy.read(&screen, Some((copy.size, copy.generation))));
        assert_eq!(copy.areas().count(), 0);

        let changed = [
            (Rect::new(1, 2, 2, 3), [1, 2, 3, 255]),
            (Rect::new(6, 0, 2, 1), [7, 8, 9, 255]),
        ];
        for (rect, color) in changed {
            source.fill_rect(rect, color)?;
            source.mark_dirty(rect);
        }
        let damage = source.take_dirty_region();
        screen.publish_dirty(&source, &damage);
        assert!(copy.read(&screen, Some((copy.size, copy.generation))));
        let read: Vec<_> = copy.areas().collect();
        assert_eq!(read.len(), changed.len());
        for ((rect, pixels), (expected, color)) in read.into_iter().zip(changed) {
            assert_eq!(rect, expected);
            assert_eq!(pixels, color.repeat(area(expected)));
        }
        assert_eq!(copy.pixels.as_ptr(), buffer, "no new allocation");

        // A texture of another size needs everything.
        assert!(copy.read(&screen, Some(((4, 4), copy.generation))));
        assert_eq!(
            copy.areas().map(|(r, _)| r).collect::<Vec<_>>(),
            [Rect::new(0, 0, 8, 6)]
        );
        Ok(())
    }
}
