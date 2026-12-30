//! All monitors side by side as one picture.

use std::sync::Arc;
use std::time::{Duration, Instant};

use rfb_core::Rect;
use rfb_framebuffer::OutputPixelOrder;

use super::pool::FramePool;
use super::{CapturedCursor, CapturedFrame, MonitorInfo, ScreenCapturer};
use crate::encoder::{JpegTiles, MoveRect};
use crate::error::ServerError;
use crate::input::ScreenArea;

type Layout = Box<dyn FnMut() -> Vec<MonitorInfo> + Send>;
type Open<C> = Box<dyn FnMut(usize) -> Result<C, ServerError> + Send>;

/// One monitor and its place in the picture.
struct Part<C> {
    capturer: C,
    area: ScreenArea,
    place: Rect,
    image: Option<Arc<Vec<u8>>>,
}

/// Puts the pictures of one capturer per monitor together. Places without a monitor stay black.
pub(super) struct Combined<C> {
    layout: Layout,
    open: Open<C>,
    monitors: Vec<MonitorInfo>,
    checked_at: Instant,
    parts: Vec<Part<C>>,
    area: ScreenArea,
    screens: Arc<[Rect]>,
    frames: FramePool,
    latest: Option<Arc<Vec<u8>>>,
}

impl<C: ScreenCapturer> Combined<C> {
    /// How soon a monitor that was added or moved is noticed.
    const LAYOUT_CHECK: Duration = Duration::from_secs(1);

    /// `layout` lists the monitors and `open` captures the one at an index of that list.
    pub(super) fn new(layout: Layout, open: Open<C>) -> Result<Self, ServerError> {
        let mut combined = Self {
            layout,
            open,
            monitors: Vec::new(),
            checked_at: Instant::now(),
            parts: Vec::new(),
            area: ScreenArea {
                x: 0,
                y: 0,
                width: 0,
                height: 0,
            },
            screens: Arc::default(),
            frames: FramePool::default(),
            latest: None,
        };
        let monitors = (combined.layout)();
        combined.arrange(monitors)?;
        Ok(combined)
    }

    pub(super) const fn area(&self) -> ScreenArea {
        self.area
    }

    pub(super) fn first(&self) -> Option<&C> {
        self.parts.first().map(|part| &part.capturer)
    }

    pub(super) fn take_cursor_shape(&mut self) -> Option<CapturedCursor> {
        self.parts
            .iter_mut()
            .filter_map(|part| part.capturer.take_cursor_shape())
            .last()
    }

    fn arrange(&mut self, monitors: Vec<MonitorInfo>) -> Result<(), ServerError> {
        // The old capturers must let go of the monitors first.
        self.parts.clear();
        self.latest = None;
        self.checked_at = Instant::now();
        self.area = bounds(&monitors)?;
        let mut screens = Vec::with_capacity(monitors.len());
        for (index, monitor) in monitors.iter().enumerate() {
            let offset = |at: i32, start: i32| u16::try_from(at - start).unwrap_or(0);
            let place = Rect::new(
                offset(monitor.x, self.area.x),
                offset(monitor.y, self.area.y),
                monitor.width,
                monitor.height,
            );
            screens.push(place);
            self.parts.push(Part {
                capturer: (self.open)(index)?,
                area: ScreenArea {
                    x: monitor.x,
                    y: monitor.y,
                    width: monitor.width,
                    height: monitor.height,
                },
                place,
                image: None,
            });
        }
        self.screens = if screens.len() > 1 {
            screens.into()
        } else {
            Arc::default()
        };
        self.monitors = monitors;
        Ok(())
    }

    /// Like [`ScreenCapturer::capture_frame`].
    pub(super) fn capture(
        &mut self,
        force_full: bool,
    ) -> Result<Option<CapturedFrame>, ServerError> {
        if self.checked_at.elapsed() >= Self::LAYOUT_CHECK {
            self.checked_at = Instant::now();
            let monitors = (self.layout)();
            if monitors != self.monitors {
                self.arrange(monitors)?;
            }
        }
        let mut force_full = force_full;
        for _ in 0..2 {
            if let Some(frame) = self.collect(force_full)? {
                return Ok(frame);
            }
            let monitors = (self.layout)();
            self.arrange(monitors)?;
            force_full = true;
        }
        Err(ServerError::Capture("the monitors are changing".to_owned()))
    }

    /// Returns `None` when a monitor no longer is where it was.
    #[allow(clippy::option_option)]
    fn collect(&mut self, force_full: bool) -> Result<Option<Option<CapturedFrame>>, ServerError> {
        let mut order = OutputPixelOrder::Bgra8;
        let (mut moves, mut dirty) = (Vec::new(), Vec::new());
        let mut failed = Vec::new();
        for part in &mut self.parts {
            let whole = force_full || part.image.is_none();
            let frame = match part.capturer.capture_frame(whole) {
                Ok(Some(frame)) => frame,
                Ok(None) => continue,
                Err(err) => {
                    failed.push(err);
                    continue;
                }
            };
            if frame.area() != part.area {
                return Ok(None);
            }
            let (dx, dy) = (part.place.x, part.place.y);
            let shift = |r: Rect| Rect::new(r.x + dx, r.y + dy, r.width, r.height);
            moves.extend(frame.move_rects.iter().map(|mv| MoveRect {
                src_x: mv.src_x + dx,
                src_y: mv.src_y + dy,
                dst: shift(mv.dst),
            }));
            dirty.extend(frame.dirty_rects.iter().copied().map(shift));
            order = frame.order;
            part.image = Some(frame.pixels);
        }
        // The others stay visible while one of them cannot be captured.
        if failed.len() == self.parts.len()
            && let Some(err) = failed.pop()
        {
            return Err(err);
        }
        if self.parts.iter().all(|part| part.image.is_none())
            || (moves.is_empty() && dirty.is_empty() && !force_full)
        {
            return Ok(Some(None));
        }

        let full = Rect::new(0, 0, self.area.width, self.area.height);
        if self.latest.is_none() || force_full {
            moves.clear();
            dirty = vec![full];
        }
        let changed: Vec<Rect> = moves
            .iter()
            .map(|mv| mv.dst)
            .chain(dirty.iter().copied())
            .collect();
        let (stride, parts) = (usize::from(full.width) * 4, &self.parts);
        let pixels = self
            .frames
            .next(full.pixel_count() * 4, full, &changed, |area, out| {
                for part in parts {
                    if let Some(image) = &part.image {
                        copy_part(image, part.place, area, out, stride);
                    }
                }
            });
        self.latest = Some(Arc::clone(&pixels));
        Ok(Some(Some(CapturedFrame {
            width: self.area.width,
            height: self.area.height,
            origin: (self.area.x, self.area.y),
            screens: Arc::clone(&self.screens),
            order,
            pixels,
            move_rects: moves,
            dirty_rects: dirty,
            jpeg_tiles: JpegTiles::default(),
        })))
    }
}

/// The smallest area with all monitors in it.
fn bounds(monitors: &[MonitorInfo]) -> Result<ScreenArea, ServerError> {
    let ends = |start: i32, len: u16| start.saturating_add(i32::from(len));
    let left = monitors.iter().map(|m| m.x).min();
    let top = monitors.iter().map(|m| m.y).min();
    let right = monitors.iter().map(|m| ends(m.x, m.width)).max();
    let bottom = monitors.iter().map(|m| ends(m.y, m.height)).max();
    let (Some(x), Some(y), Some(right), Some(bottom)) = (left, top, right, bottom) else {
        return Err(ServerError::Capture("no monitor found".to_owned()));
    };
    let side = |start: i32, end: i32| {
        u16::try_from(end.saturating_sub(start)).map_err(|_| {
            ServerError::Capture("the monitors are too large to share together".to_owned())
        })
    };
    Ok(ScreenArea {
        x,
        y,
        width: side(x, right)?,
        height: side(y, bottom)?,
    })
}

/// Copies what `image`, which belongs at `place`, shows of `area` to `out` with rows of `stride`
/// bytes.
fn copy_part(image: &[u8], place: Rect, area: Rect, out: &mut [u8], stride: usize) {
    let left = usize::from(area.x.max(place.x));
    let right = area.right().min(place.right()) as usize;
    let top = usize::from(area.y.max(place.y));
    let bottom = area.bottom().min(place.bottom()) as usize;
    let Some(len) = right.checked_sub(left).map(|columns| columns * 4) else {
        return;
    };
    let (x, y) = (usize::from(place.x), usize::from(place.y));
    for row in top..bottom {
        let from = ((row - y) * usize::from(place.width) + left - x) * 4;
        out[row * stride + left * 4..][..len].copy_from_slice(&image[from..][..len]);
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{Mutex, PoisonError};

    use super::*;
    use crate::capture::{CaptureBackendKind, SharedScreens};

    /// What the monitors show: place and one colour each.
    type Desk = Arc<Mutex<Vec<(MonitorInfo, u8)>>>;

    struct OneColour {
        desk: Desk,
        index: usize,
        shown: Option<u8>,
    }

    impl ScreenCapturer for OneColour {
        fn backend_kind(&self) -> CaptureBackendKind {
            CaptureBackendKind::Synthetic
        }
        fn dimensions(&self) -> (u16, u16) {
            (0, 0)
        }
        fn pixel_order(&self) -> OutputPixelOrder {
            OutputPixelOrder::Bgra8
        }
        fn monitors(&self) -> Vec<MonitorInfo> {
            Vec::new()
        }
        fn select_screens(&mut self, _screens: SharedScreens) -> Result<(), ServerError> {
            Ok(())
        }
        fn capture_frame(&mut self, full: bool) -> Result<Option<CapturedFrame>, ServerError> {
            let desk = self.desk.lock().unwrap_or_else(PoisonError::into_inner);
            let (monitor, colour) = desk
                .get(self.index)
                .ok_or_else(|| ServerError::Capture("unplugged".to_owned()))?;
            if self.shown.replace(*colour) == Some(*colour) && !full {
                return Ok(None);
            }
            let whole = Rect::new(0, 0, monitor.width, monitor.height);
            Ok(Some(CapturedFrame {
                width: monitor.width,
                height: monitor.height,
                origin: (monitor.x, monitor.y),
                screens: Arc::default(),
                order: OutputPixelOrder::Bgra8,
                pixels: Arc::new(vec![*colour; whole.pixel_count() * 4]),
                move_rects: Vec::new(),
                dirty_rects: vec![whole],
                jpeg_tiles: JpegTiles::default(),
            }))
        }
    }

    fn monitor(x: i32, y: i32, width: u16, height: u16) -> MonitorInfo {
        MonitorInfo {
            id: 1,
            name: String::new(),
            x,
            y,
            width,
            height,
            primary: x == 0 && y == 0,
        }
    }

    fn combine(desk: &Desk) -> Result<Combined<OneColour>, ServerError> {
        let (list, open) = (Arc::clone(desk), Arc::clone(desk));
        Combined::new(
            Box::new(move || {
                let desk = list.lock().unwrap_or_else(PoisonError::into_inner);
                desk.iter().map(|(monitor, _)| monitor.clone()).collect()
            }),
            Box::new(move |index| {
                Ok(OneColour {
                    desk: Arc::clone(&open),
                    index,
                    shown: None,
                })
            }),
        )
    }

    /// First byte of every pixel, row by row.
    fn rows(frame: &CapturedFrame) -> Vec<Vec<u8>> {
        frame
            .pixels
            .chunks(usize::from(frame.width) * 4)
            .map(|row| row.iter().step_by(4).copied().collect())
            .collect()
    }

    #[test]
    fn monitors_keep_their_places_and_only_changes_are_reported() -> Result<(), ServerError> {
        // The second monitor is left of the main one and starts one row lower.
        let desk = Desk::new(Mutex::new(vec![
            (monitor(0, 0, 3, 2), 1),
            (monitor(-2, 1, 2, 2), 2),
        ]));
        let set = |index: usize, colour| {
            desk.lock().unwrap_or_else(PoisonError::into_inner)[index].1 = colour;
        };
        let mut all = combine(&desk)?;
        let missing = || ServerError::Capture("no frame".to_owned());

        let first = all.capture(true)?.ok_or_else(missing)?;
        assert_eq!((first.origin, first.width, first.height), ((-2, 0), 5, 3));
        assert_eq!(
            rows(&first),
            [[0, 0, 1, 1, 1], [2, 2, 1, 1, 1], [2, 2, 0, 0, 0]]
        );
        let places = [Rect::new(2, 0, 3, 2), Rect::new(0, 1, 2, 2)];
        assert_eq!(*first.screens, places);
        assert_eq!(first.dirty_rects, [Rect::new(0, 0, 5, 3)]);

        assert!(all.capture(false)?.is_none(), "nothing changed");
        set(1, 7);
        let second = all.capture(false)?.ok_or_else(missing)?;
        assert_eq!(second.dirty_rects, [places[1]]);
        assert_eq!(
            rows(&second),
            [[0, 0, 1, 1, 1], [7, 7, 1, 1, 1], [7, 7, 0, 0, 0]]
        );
        assert_eq!(rows(&first)[1][0], 2, "older frames do not change");
        Ok(())
    }

    #[test]
    fn a_moved_or_unplugged_monitor_changes_the_picture() -> Result<(), ServerError> {
        let desk = Desk::new(Mutex::new(vec![
            (monitor(0, 0, 2, 1), 1),
            (monitor(2, 0, 2, 1), 2),
        ]));
        let change = |to: Vec<(MonitorInfo, u8)>| {
            *desk.lock().unwrap_or_else(PoisonError::into_inner) = to;
        };
        let mut all = combine(&desk)?;
        let missing = || ServerError::Capture("no frame".to_owned());
        assert_eq!(all.capture(true)?.ok_or_else(missing)?.width, 4);

        change(vec![(monitor(0, 0, 2, 1), 1), (monitor(0, 1, 2, 1), 3)]);
        let below = all.capture(false)?.ok_or_else(missing)?;
        assert_eq!(rows(&below), [[1, 1], [3, 3]]);

        change(vec![(monitor(0, 0, 2, 1), 1)]);
        all.checked_at -= Combined::<OneColour>::LAYOUT_CHECK;
        let alone = all.capture(false)?.ok_or_else(missing)?;
        assert_eq!(rows(&alone), [[1, 1]]);
        assert!(alone.screens.is_empty());

        change(Vec::new());
        assert!(all.capture(false).is_err());
        Ok(())
    }
}
