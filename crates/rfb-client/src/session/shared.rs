//! Remote picture that the session writes and any number of windows read.

use std::collections::VecDeque;
use std::sync::Mutex;

use rfb_core::Rect;
use rfb_framebuffer::{FullFramePixelBuffer, OutputPixelOrder, Region, WritableFramebuffer};

/// Number of recent per-generation dirty regions retained so multiple GPU windows viewing
/// the same session can independently upload incremental patches without starving one another.
pub(super) const DIRTY_HISTORY_LIMIT: usize = 64;

#[derive(Debug)]
pub(super) struct DirtyHistoryEntry {
    pub(super) generation: u64,
    region: Region,
}

#[inline]
const fn next_generation(current: u64) -> u64 {
    let next = current.wrapping_add(1);
    if next == 0 { 1 } else { next }
}

/// Thread-safe front buffer shared between the dedicated CPU decoder thread and the GPU UI.
///
/// Lock hold times are strictly bounded to fast in-memory copies (never held across `.await`).
#[derive(Debug)]
pub struct SharedFramebuffer {
    inner: Mutex<SharedFramebufferState>,
}

#[derive(Debug)]
pub(super) struct SharedFramebufferState {
    pub(super) width: u16,
    pub(super) height: u16,
    order: OutputPixelOrder,
    pixels: Vec<u8>,
    pub(super) dirty: Region,
    history: VecDeque<DirtyHistoryEntry>,
    pub(super) generation: u64,
}

impl SharedFramebuffer {
    /// Creates a new shared front buffer sized `(width, height)`.
    #[must_use]
    pub fn new(width: u16, height: u16, order: OutputPixelOrder) -> Self {
        let len = usize::from(width) * usize::from(height) * 4;
        let mut pixels = vec![0u8; len];
        for px in pixels.as_chunks_mut::<4>().0 {
            px[3] = 0xFF;
        }
        let mut dirty = Region::new();
        dirty.add_rect(Rect::new(0, 0, width, height));
        Self {
            inner: Mutex::new(SharedFramebufferState {
                width,
                height,
                order,
                pixels,
                dirty,
                history: VecDeque::with_capacity(DIRTY_HISTORY_LIMIT),
                generation: 1,
            }),
        }
    }

    /// Copies only the rectangles in `dirty` from `src` into the shared buffer and advances
    /// the frame generation counter.
    pub fn publish_dirty(&self, src: &FullFramePixelBuffer, dirty: &Region) {
        if dirty.is_empty() {
            return;
        }
        let Ok(mut guard) = self.inner.lock() else {
            return;
        };

        let resized = guard.width != src.width() || guard.height != src.height();
        if resized {
            guard.width = src.width();
            guard.height = src.height();
            guard.order = src.output_order();
            guard.pixels.clear();
            guard.pixels.extend_from_slice(src.as_bytes());
            guard.dirty.clear();
            guard
                .dirty
                .add_rect(Rect::new(0, 0, src.width(), src.height()));
            guard.history.clear();
            guard.generation = next_generation(guard.generation);
            return;
        }

        let stride = src.stride_bytes();
        let src_bytes = src.as_bytes();
        let mut entry_region = Region::new();
        for &rect in dirty.rects() {
            let row_bytes = usize::from(rect.width) * 4;
            for row in 0..usize::from(rect.height) {
                let off = (usize::from(rect.y) + row) * stride + usize::from(rect.x) * 4;
                let end = off + row_bytes;
                if end <= src_bytes.len() && end <= guard.pixels.len() {
                    guard.pixels[off..end].copy_from_slice(&src_bytes[off..end]);
                }
            }
            guard.dirty.add_rect(rect);
            entry_region.add_rect(rect);
        }
        guard.generation = next_generation(guard.generation);
        let generation = guard.generation;
        if guard.history.len() >= DIRTY_HISTORY_LIMIT {
            guard.history.pop_front();
        }
        guard.history.push_back(DirtyHistoryEntry {
            generation,
            region: entry_region,
        });
    }

    /// Visits the framebuffer for a consumer whose GPU texture is up to date through
    /// `since_generation` (pass `0` for an initial full upload).
    ///
    /// Invokes `f(width, height, order, pixels, dirty_opt, current_generation)` while holding
    /// the buffer lock without clearing dirty state for other windows:
    /// - `Some(region)` with `region.is_empty()` means nothing changed since `since_generation`.
    /// - `Some(region)` with rectangles means only those rectangles changed since `since_generation`.
    /// - `None` means a full-frame upload is required (first sync, resize, or history overflow).
    pub fn sync_since<R>(
        &self,
        since_generation: u64,
        f: impl FnOnce(u16, u16, OutputPixelOrder, &[u8], Option<&Region>, u64) -> R,
    ) -> Option<R> {
        let guard = self.inner.lock().ok()?;
        let cur_gen = guard.generation;
        if since_generation == cur_gen {
            let empty = Region::new();
            return Some(f(
                guard.width,
                guard.height,
                guard.order,
                &guard.pixels,
                Some(&empty),
                cur_gen,
            ));
        }

        if since_generation != 0
            && let Some(pos) = guard
                .history
                .iter()
                .position(|entry| entry.generation == next_generation(since_generation))
        {
            if pos + 1 == guard.history.len() {
                let single = &guard.history[pos].region;
                return Some(f(
                    guard.width,
                    guard.height,
                    guard.order,
                    &guard.pixels,
                    Some(single),
                    cur_gen,
                ));
            }
            let mut merged = Region::new();
            for entry in guard.history.iter().skip(pos) {
                for &rect in entry.region.rects() {
                    merged.add_rect(rect);
                }
            }
            return Some(f(
                guard.width,
                guard.height,
                guard.order,
                &guard.pixels,
                Some(&merged),
                cur_gen,
            ));
        }

        Some(f(
            guard.width,
            guard.height,
            guard.order,
            &guard.pixels,
            None,
            cur_gen,
        ))
    }

    /// Returns a cloned RGBA8 snapshot `(width, height, rgba_bytes)` for thumbnail generation
    /// or background screen recording without holding the lock during I/O.
    #[must_use]
    pub fn snapshot_rgba(&self) -> Option<(u16, u16, Vec<u8>)> {
        let guard = self.inner.lock().ok()?;
        let mut rgba = guard.pixels.clone();
        if guard.order == OutputPixelOrder::Bgra8 {
            for px in rgba.as_chunks_mut::<4>().0 {
                px.swap(0, 2);
            }
        }
        Some((guard.width, guard.height, rgba))
    }

    /// Reads a snapshot of a single pixel at `(x, y)` (primarily for tests and diagnostics).
    #[must_use]
    pub fn pixel_at(&self, x: u16, y: u16) -> Option<[u8; 4]> {
        let guard = self.inner.lock().ok()?;
        if x >= guard.width || y >= guard.height {
            return None;
        }
        let off = (usize::from(y) * usize::from(guard.width) + usize::from(x)) * 4;
        Some([
            guard.pixels[off],
            guard.pixels[off + 1],
            guard.pixels[off + 2],
            guard.pixels[off + 3],
        ])
    }

    /// Returns current `(width, height, generation)`.
    #[must_use]
    pub fn dimensions_and_generation(&self) -> (u16, u16, u64) {
        self.inner
            .lock()
            .map_or((0, 0, 0), |g| (g.width, g.height, g.generation))
    }
}
