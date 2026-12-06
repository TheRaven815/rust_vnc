//! Dirty rectangle (`Region`) damage tracker for minimal GPU uploads and partial redraws.

use rfb_core::Rect;

/// Maximum number of individual dirty rectangles kept before coalescing into a bounding box.
const MAX_TRACKED_RECTS: usize = 64;

/// Tracks damaged (dirty) screen regions accumulated since the last frame upload.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Region {
    rects: Vec<Rect>,
    bounds: Option<Rect>,
}

impl Region {
    /// Creates an empty dirty region.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            rects: Vec::new(),
            bounds: None,
        }
    }

    /// Returns `true` when no dirty pixels have been recorded.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.rects.is_empty()
    }

    /// Returns the list of damaged rectangles.
    #[must_use]
    pub fn rects(&self) -> &[Rect] {
        &self.rects
    }

    /// Returns the tight bounding box enclosing all damaged rectangles, if non-empty.
    #[must_use]
    pub const fn bounding_box(&self) -> Option<Rect> {
        self.bounds
    }

    /// Records a newly damaged rectangle, coalescing contained/duplicate rectangles and
    /// collapsing to the bounding box if the list grows beyond [`MAX_TRACKED_RECTS`].
    pub fn add_rect(&mut self, rect: Rect) {
        if rect.is_empty() {
            return;
        }

        // Update running bounding box.
        self.bounds = Some(match self.bounds {
            None => rect,
            Some(existing) => union_rect(existing, rect),
        });

        // Skip if already completely covered by an existing rectangle.
        if self.rects.iter().any(|r| rect_contains(*r, rect)) {
            return;
        }

        // Drop any existing rectangles completely covered by the incoming one.
        self.rects.retain(|r| !rect_contains(rect, *r));

        if self.rects.len() >= MAX_TRACKED_RECTS {
            if let Some(bb) = self.bounds {
                self.rects.clear();
                self.rects.push(bb);
            }
        } else {
            self.rects.push(rect);
        }
    }

    /// Merges all rectangles from another [`Region`] into `self`.
    pub fn union_with(&mut self, other: &Self) {
        for &r in &other.rects {
            self.add_rect(r);
        }
    }

    /// Resets the region to empty.
    pub fn clear(&mut self) {
        self.rects.clear();
        self.bounds = None;
    }

    /// Takes ownership of the current dirty region and leaves `self` empty.
    #[must_use]
    pub fn take(&mut self) -> Self {
        std::mem::take(self)
    }
}

fn rect_contains(outer: Rect, inner: Rect) -> bool {
    outer.x <= inner.x
        && outer.y <= inner.y
        && outer.right() >= inner.right()
        && outer.bottom() >= inner.bottom()
}

fn union_rect(a: Rect, b: Rect) -> Rect {
    let x = a.x.min(b.x);
    let y = a.y.min(b.y);
    let right = a.right().max(b.right());
    let bottom = a.bottom().max(b.bottom());
    let width = u16::try_from(right - u32::from(x)).unwrap_or(u16::MAX);
    let height = u16::try_from(bottom - u32::from(y)).unwrap_or(u16::MAX);
    Rect::new(x, y, width, height)
}
