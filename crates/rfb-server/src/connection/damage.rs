//! What a viewer's picture is missing compared to the latest captured frame.

use rfb_core::Rect;

use crate::capture::CapturedFrame;
use crate::encoder::{MoveRect, push_merged};

/// More separate areas than this are combined into coarser ones.
const MAX_RECTS: usize = 256;

/// Areas a viewer has not received yet, collected over any number of captured frames.
#[derive(Debug)]
pub(super) struct Damage {
    width: u16,
    height: u16,
    /// Moves to apply before `rects`. Only kept while they are relative to what the viewer shows.
    moves: Vec<MoveRect>,
    rects: Vec<Rect>,
    /// Up to four areas that were left out of an update because the viewer did not ask for them.
    left_out: Vec<Rect>,
}

impl Damage {
    /// Starts with a viewer that has not received anything.
    pub(super) fn new(width: u16, height: u16) -> Self {
        Self {
            width,
            height,
            moves: Vec::new(),
            rects: vec![Rect::new(0, 0, width, height)],
            left_out: Vec::new(),
        }
    }

    const fn screen(&self) -> Rect {
        Rect::new(0, 0, self.width, self.height)
    }

    /// Adds the changes of `frame`. Unless it directly `follows` the previous one, its details
    /// do not describe everything that changed since then.
    pub(super) fn add_frame(&mut self, frame: &CapturedFrame, follows: bool) {
        if !follows || (frame.width, frame.height) != (self.width, self.height) {
            *self = Self::new(frame.width, frame.height);
            return;
        }
        if self.moves.is_empty() && self.rects.is_empty() && self.left_out.is_empty() {
            self.moves.clone_from(&frame.move_rects);
            self.add(&frame.dirty_rects);
        } else {
            // The viewer does not show the picture the new moves start from.
            self.moves_to_rects();
            let moved: Vec<Rect> = frame.move_rects.iter().map(|mv| mv.dst).collect();
            self.add(&[moved.as_slice(), &frame.dirty_rects].concat());
        }
    }

    /// Adds areas that need new pixels.
    pub(super) fn add(&mut self, rects: &[Rect]) {
        let screen = self.screen();
        if self.rects.contains(&screen) {
            return;
        }
        let accumulated = !self.rects.is_empty();
        self.rects
            .extend(rects.iter().filter_map(|&r| intersect(r, screen)));
        if self.rects.contains(&screen) {
            self.moves.clear();
            self.left_out.clear();
            self.rects = vec![screen];
        } else if accumulated || self.rects.len() > MAX_RECTS {
            // Send areas that changed several times only once.
            self.rects = combine(&self.rects, self.width, self.height);
        }
    }

    /// Removes and returns what is missing inside `area`. Moves come first.
    pub(super) fn take(&mut self, area: Rect) -> (Vec<MoveRect>, Vec<Rect>) {
        let screen = self.screen();
        if self.left_out.is_empty() && intersect(area, screen) == Some(screen) {
            return (
                std::mem::take(&mut self.moves),
                std::mem::take(&mut self.rects),
            );
        }
        self.moves_to_rects();
        let mut missing = std::mem::take(&mut self.rects);
        let has_left_out = !self.left_out.is_empty();
        missing.append(&mut self.left_out);
        self.leave_out(&missing, area);
        let clip = |rects: Vec<Rect>| -> Vec<Rect> {
            let inside = rects.into_iter().filter_map(|r| intersect(r, area));
            inside.collect()
        };
        let mut inside = clip(missing);
        if has_left_out && inside.len() > 1 {
            // Send areas that overlap only once.
            inside = clip(combine(&inside, self.width, self.height));
        }
        (Vec::new(), inside)
    }

    /// Remembers everything above, below, left and right of `area`, each as one rectangle.
    fn leave_out(&mut self, rects: &[Rect], area: Rect) {
        let sides = sides(area, self.screen());
        self.left_out = sides
            .into_iter()
            .flatten()
            .filter_map(|side| {
                rects
                    .iter()
                    .filter_map(|&r| intersect(r, side))
                    .reduce(bounds)
            })
            .collect();
    }

    fn moves_to_rects(&mut self) {
        let moved: Vec<Rect> = self.moves.drain(..).map(|mv| mv.dst).collect();
        if !moved.is_empty() {
            self.add(&moved);
        }
    }
}

/// Builds a rectangle from its edges, or returns `None` when it is empty.
fn from_edges(left: u32, top: u32, right: u32, bottom: u32) -> Option<Rect> {
    let side = |v: u32| u16::try_from(v).unwrap_or(u16::MAX);
    (left < right && top < bottom).then(|| {
        Rect::new(
            side(left),
            side(top),
            side(right - left),
            side(bottom - top),
        )
    })
}

pub(super) fn intersect(a: Rect, b: Rect) -> Option<Rect> {
    from_edges(
        a.x.max(b.x).into(),
        a.y.max(b.y).into(),
        a.right().min(b.right()),
        a.bottom().min(b.bottom()),
    )
}

/// The smallest rectangle that contains both.
pub(super) fn bounds(a: Rect, b: Rect) -> Rect {
    from_edges(
        a.x.min(b.x).into(),
        a.y.min(b.y).into(),
        a.right().max(b.right()),
        a.bottom().max(b.bottom()),
    )
    .unwrap_or(a)
}

/// Splits the part of `screen` outside `area` into its top, bottom, left and right.
fn sides(area: Rect, screen: Rect) -> [Option<Rect>; 4] {
    let Some(area) = intersect(area, screen) else {
        return [Some(screen), None, None, None];
    };
    let (left, top) = (u32::from(area.x), u32::from(area.y));
    [
        from_edges(0, 0, screen.right(), top),
        from_edges(0, area.bottom(), screen.right(), screen.bottom()),
        from_edges(0, top, left, area.bottom()),
        from_edges(area.right(), top, screen.right(), area.bottom()),
    ]
}

/// Covers `rects`, which lie inside `width x height`, with rectangles that do not overlap.
fn combine(rects: &[Rect], width: u16, height: u16) -> Vec<Rect> {
    let fine = cover(rects, width, height, 16);
    if fine.len() <= MAX_RECTS {
        fine
    } else {
        cover(rects, width, height, 64)
    }
}

/// Like [`combine`], with edges at multiples of `cell`.
fn cover(rects: &[Rect], width: u16, height: u16, cell: u16) -> Vec<Rect> {
    let columns = usize::from(width.div_ceil(cell));
    let mut used = vec![false; columns * usize::from(height.div_ceil(cell))];
    let cells = |from: u16, to: u32| {
        usize::from(from / cell)..usize::try_from(to.div_ceil(cell.into())).unwrap_or(0)
    };
    for rect in rects.iter().filter(|r| !r.is_empty()) {
        for row in cells(rect.y, rect.bottom()) {
            used[row * columns..][cells(rect.x, rect.right())].fill(true);
        }
    }

    let mut out = Vec::new();
    for (row, y) in used
        .chunks(columns.max(1))
        .zip((0..height).step_by(cell.into()))
    {
        let mut x = 0;
        for run in row.chunk_by(|a, b| a == b) {
            let end = x + run.len() * usize::from(cell);
            if run[0] {
                let edge = |v: usize| u16::try_from(v).map_or(width, |v| v.min(width));
                let rect = Rect::new(edge(x), y, edge(end) - edge(x), (height - y).min(cell));
                push_merged(&mut out, rect);
            }
            x = end;
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{ScreenCapturer, SyntheticCapturer};

    const AREA: Rect = Rect::new(64, 32, 64, 32);

    fn frame(moves: &[MoveRect], dirty: &[Rect]) -> Option<CapturedFrame> {
        let mut frame = SyntheticCapturer::new(256, 128)
            .capture_frame(true)
            .ok()??;
        frame.move_rects = moves.to_vec();
        frame.dirty_rects = dirty.to_vec();
        Some(frame)
    }

    fn covers(rects: &[Rect], x: u16, y: u16) -> usize {
        let pixel = Rect::new(x, y, 1, 1);
        rects
            .iter()
            .filter(|&&r| intersect(r, pixel).is_some())
            .count()
    }

    #[test]
    fn moves_are_only_used_by_a_viewer_that_saw_the_previous_frame() -> Result<(), &'static str> {
        let screen = Rect::new(0, 0, 256, 128);
        let mv = MoveRect {
            src_x: 0,
            src_y: 0,
            dst: Rect::new(32, 32, 32, 32),
        };
        let dirty = Rect::new(3, 5, 7, 9);
        let frame = frame(&[mv], &[dirty]).ok_or("frame")?;

        let mut damage = Damage::new(256, 128);
        damage.add_frame(&frame, true);
        assert_eq!(damage.take(screen), (vec![], vec![screen]), "first update");
        damage.add_frame(&frame, true);
        assert_eq!(damage.take(screen), (vec![mv], vec![dirty]));
        assert_eq!(damage.take(screen), (vec![], vec![]));

        damage.add_frame(&frame, true);
        damage.add_frame(&frame, true);
        let (moves, rects) = damage.take(screen);
        assert_eq!(moves, []);
        assert_eq!((covers(&rects, 4, 6), covers(&rects, 40, 40)), (1, 1));
        assert_eq!(covers(&rects, 100, 100), 0);

        damage.add_frame(&frame, false);
        assert_eq!(damage.take(screen), (vec![], vec![screen]), "missed frames");
        Ok(())
    }

    #[test]
    fn only_the_requested_area_is_sent_and_the_rest_is_kept() {
        let mut damage = Damage::new(256, 128);
        assert_eq!(damage.take(AREA), (vec![], vec![AREA]));
        assert_eq!(damage.take(AREA), (vec![], vec![]), "sent already");
        let (_, rest) = damage.take(Rect::new(0, 0, u16::MAX, u16::MAX));
        for y in 0..128 {
            for x in 0..256 {
                let inside = intersect(AREA, Rect::new(x, y, 1, 1)).is_some();
                assert_eq!(covers(&rest, x, y), usize::from(!inside), "{x},{y}");
            }
        }
        assert_eq!(damage.take(Rect::new(0, 0, 0, 0)), (vec![], vec![]));
    }

    #[test]
    fn many_overlapping_changes_stay_a_short_list() {
        let screen = Rect::new(0, 0, 1000, 700);
        let mut damage = Damage::new(1000, 700);
        damage.take(screen);
        let dots: Vec<Rect> = (0..690)
            .step_by(20)
            .flat_map(|y| (0..990).step_by(33).map(move |x| Rect::new(x, y, 9, 9)))
            .collect();
        damage.add(&dots);
        damage.add(&dots);
        let (_, rects) = damage.take(screen);
        assert!(rects.len() <= MAX_RECTS);
        assert!(rects.iter().all(|r| intersect(*r, screen) == Some(*r)));
        assert!(dots.iter().all(|r| covers(&rects, r.x, r.y) == 1));
    }
}
