//! Reusable buffers for captured frames.

use std::sync::Arc;

use rfb_core::Rect;

/// A frame buffer and the areas where it is older than the latest frame.
struct Buffer {
    pixels: Arc<Vec<u8>>,
    outdated: Vec<Rect>,
}

/// Frames are handed out while viewers may still be reading older ones. Instead of copying the
/// whole screen for each, a buffer nobody uses anymore gets only what changed since it was
/// filled.
#[derive(Default)]
pub(super) struct FramePool {
    buffers: Vec<Buffer>,
}

impl FramePool {
    /// A slow viewer can keep this many frames in use at once without extra memory being freed.
    const MAX_FREE: usize = 3;
    /// With more outdated areas than this, copying everything is as fast.
    const MAX_OUTDATED: usize = 64;

    /// Returns the frame that follows from the last one by changing `changed`. `copy` writes the
    /// current pixels of an area to a buffer of `len` bytes. All areas are parts of `full`.
    pub(super) fn next(
        &mut self,
        len: usize,
        full: Rect,
        changed: &[Rect],
        copy: impl Fn(Rect, &mut [u8]),
    ) -> Arc<Vec<u8>> {
        if self.buffers.iter().any(|b| b.pixels.len() != len) {
            self.buffers.clear();
        }
        for buffer in &mut self.buffers {
            buffer.outdated.extend_from_slice(changed);
            if buffer.outdated.len() > Self::MAX_OUTDATED || buffer.outdated.contains(&full) {
                buffer.outdated = vec![full];
            }
        }
        // The buffer with the least work comes last.
        let area = |b: &Buffer| b.outdated.iter().map(Rect::pixel_count).sum::<usize>();
        self.buffers.sort_by_key(|b| std::cmp::Reverse(area(b)));
        let mut buffer = self
            .buffers
            .iter()
            .rposition(|b| Arc::strong_count(&b.pixels) == 1)
            .map_or_else(
                || Buffer {
                    pixels: Arc::new(vec![0; len]),
                    outdated: vec![full],
                },
                |index| self.buffers.remove(index),
            );
        // Nobody else has this buffer, so this never copies it.
        let pixels = Arc::make_mut(&mut buffer.pixels);
        for area in buffer.outdated.drain(..) {
            copy(area, pixels);
        }
        let frame = Arc::clone(&buffer.pixels);
        self.buffers.push(buffer);
        if self.buffers.len() > Self::MAX_FREE {
            self.buffers.remove(0);
        }
        frame
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;

    #[test]
    fn frames_stay_correct_while_older_ones_are_in_use() {
        let full = Rect::new(0, 0, 16, 1);
        let mut screen = [0u8; 16];
        let mut pool = FramePool::default();
        let copied = Cell::new(0);
        let mut held = Vec::new();
        for step in 1..200u8 {
            let at = usize::from(step.wrapping_mul(37) % 16);
            screen[at] = step;
            let changed = [Rect::new(u16::from(step.wrapping_mul(37) % 16), 0, 1, 1)];
            copied.set(0);
            let frame = pool.next(16, full, &changed, |area, out| {
                let range = usize::from(area.x)..usize::from(area.x + area.width);
                copied.set(copied.get() + range.len());
                out[range.clone()].copy_from_slice(&screen[range]);
            });
            assert_eq!(*frame, screen, "step {step}");
            held.push((frame, screen));
            // At times viewers hold several frames, at times only the latest.
            let keep = if step % 50 < 10 { 5 } else { 1 };
            held.drain(..held.len().saturating_sub(keep));
            assert!(held.iter().all(|(frame, was)| **frame == *was));
            if (20..50).contains(&step) {
                assert!(copied.get() <= 2, "step {step} copied {}", copied.get());
            }
        }
        assert!(pool.buffers.len() <= FramePool::MAX_FREE);
        let resized = pool.next(4, Rect::new(0, 0, 4, 1), &[], |_, out| out.fill(7));
        assert_eq!(*resized, [7; 4]);
    }
}
