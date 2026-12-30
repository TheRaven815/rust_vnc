//! Calculations with rectangles.

use rfb_core::Rect;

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

pub(crate) fn intersect(a: Rect, b: Rect) -> Option<Rect> {
    from_edges(
        a.x.max(b.x).into(),
        a.y.max(b.y).into(),
        a.right().min(b.right()),
        a.bottom().min(b.bottom()),
    )
}

/// The smallest rectangle that contains both.
pub(crate) fn bounds(a: Rect, b: Rect) -> Rect {
    from_edges(
        a.x.min(b.x).into(),
        a.y.min(b.y).into(),
        a.right().max(b.right()),
        a.bottom().max(b.bottom()),
    )
    .unwrap_or(a)
}

/// Splits the part of `rect` outside `area` into its top, bottom, left and right.
pub(crate) fn outside(rect: Rect, area: Rect) -> impl Iterator<Item = Rect> {
    let (left, top) = (u32::from(rect.x), u32::from(rect.y));
    let sides = match intersect(area, rect) {
        Some(area) => [
            from_edges(left, top, rect.right(), area.y.into()),
            from_edges(left, area.bottom(), rect.right(), rect.bottom()),
            from_edges(left, area.y.into(), area.x.into(), area.bottom()),
            from_edges(area.right(), area.y.into(), rect.right(), area.bottom()),
        ],
        None => [Some(rect), None, None, None],
    };
    sides.into_iter().flatten()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_outside_has_every_other_pixel_once() {
        let rect = Rect::new(3, 4, 9, 8);
        for area in [
            Rect::new(5, 6, 3, 2),
            Rect::new(0, 0, 6, 20),
            Rect::new(8, 9, 30, 30),
            Rect::new(0, 0, 30, 30),
            Rect::new(20, 20, 5, 5),
        ] {
            let parts: Vec<Rect> = outside(rect, area).collect();
            for y in 0..16 {
                for x in 0..16 {
                    let pixel = Rect::new(x, y, 1, 1);
                    let inside = |r: Rect| intersect(r, pixel).is_some();
                    let expected = usize::from(inside(rect) && !inside(area));
                    let count = parts.iter().filter(|&&r| inside(r)).count();
                    assert_eq!(count, expected, "{area:?} at {x},{y}");
                }
            }
        }
    }
}
