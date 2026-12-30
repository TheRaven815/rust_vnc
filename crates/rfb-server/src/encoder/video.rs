//! `Open H.264 (50)` for the part of the screen that shows a video or keeps moving otherwise.
//!
//! H.264 needs far less data than separate pictures, but it blurs small text. So it is only used
//! for an area that keeps changing, and that area is sent again with the normal encodings as soon
//! as it comes to rest.

use std::collections::VecDeque;
use std::fmt;
use std::str::FromStr;
use std::time::{Duration, Instant};

use bytes::BufMut;
use rfb_core::{Encoding, Rect};
use rfb_framebuffer::write_nv12;
use rfb_platform::video::{EncoderKind, EncoderSettings, VideoEncoder, VideoError};

use super::write_header;
use crate::capture::CapturedFrame;
use crate::geometry::{bounds, intersect, outside};

/// Smaller changes are quick to send in any encoding.
const MIN_PIXELS: usize = 100_000;
/// Hardware encoders do not take narrower pictures.
const MIN_SIDE: u16 = 160;
/// Hardware encoders do not take larger pictures.
const MAX_SIDE: u16 = 4096;
/// Large changes in a row, over at least [`MIN_SPAN`], that make a video.
const MIN_CHANGES: usize = 5;
const MIN_SPAN: Duration = Duration::from_millis(400);
/// Older changes do not count.
const MAX_AGE: Duration = Duration::from_secs(2);
/// An area that was sent as video is sent sharp after this time without a new picture.
const SHARPEN_AFTER: Duration = Duration::from_millis(500);
/// Shortest time between two streams for different areas.
const KEEP_AREA: Duration = Duration::from_secs(3);

const RESET_CONTEXT: u32 = 1;
const RESET_ALL_CONTEXTS: u32 = 2;

/// Whether videos are sent as H.264 to viewers that support it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum VideoEncoding {
    /// If the graphics hardware can compress it (Windows).
    #[default]
    Hardware,
    /// Compressed by the processor (Windows).
    Software,
    /// Never.
    Off,
}

impl FromStr for VideoEncoding {
    type Err = String;

    fn from_str(raw: &str) -> Result<Self, Self::Err> {
        match raw.to_ascii_lowercase().as_str() {
            "hardware" => Ok(Self::Hardware),
            "software" => Ok(Self::Software),
            "off" => Ok(Self::Off),
            _ => Err("expected hardware, software or off".to_owned()),
        }
    }
}

/// A captured frame that changed a large part of the screen.
#[derive(Debug, Clone, Copy)]
struct Change {
    at: Instant,
    bounds: Rect,
    pixels: usize,
}

/// Finds videos in the captured frames. Frames count even if they are not sent, because on a slow
/// connection only a few are.
#[derive(Debug, Default)]
pub(crate) struct Motion {
    screen: (u16, u16),
    recent: VecDeque<Change>,
}

impl Motion {
    /// Notes what `frame` changed.
    pub(crate) fn add_frame(&mut self, now: Instant, frame: &CapturedFrame) {
        let moved = frame.move_rects.iter().map(|mv| mv.dst);
        let changed: Vec<Rect> = moved.chain(frame.dirty_rects.iter().copied()).collect();
        self.add(now, (frame.width, frame.height), &changed);
    }

    fn add(&mut self, now: Instant, screen: (u16, u16), changed: &[Rect]) {
        if self.screen != screen {
            self.screen = screen;
            self.recent.clear();
        }
        self.forget_old(now);
        let pixels: usize = changed.iter().map(Rect::pixel_count).sum();
        // Something small far away, such as the clock, is not a part of the video.
        let large = changed.iter().filter(|r| r.pixel_count() * 32 >= pixels);
        if pixels >= MIN_PIXELS
            && let Some(bounds) = large.copied().reduce(bounds)
        {
            self.recent.push_back(Change {
                at: now,
                bounds,
                pixels: pixels.min(bounds.pixel_count()),
            });
        }
    }

    fn forget_old(&mut self, now: Instant) {
        while let Some(change) = self.recent.front()
            && now.duration_since(change.at) > MAX_AGE
        {
            self.recent.pop_front();
        }
    }

    /// Starts from the beginning after a video ended.
    pub(crate) fn clear(&mut self) {
        self.recent.clear();
    }

    /// The area that kept changing recently.
    pub(crate) fn area(&mut self, now: Instant) -> Option<Rect> {
        self.forget_old(now);
        let recent = &self.recent;
        let (first, last) = (recent.front()?, recent.back()?);
        if recent.len() < MIN_CHANGES || last.at.duration_since(first.at) < MIN_SPAN {
            return None;
        }
        let area = recent.iter().map(|change| change.bounds).reduce(bounds)?;
        // Codecs work with blocks of 16 pixels and need an even size.
        let align = |from: u16, to: u32, size: u16| {
            let from = from / 16 * 16;
            let to = to.next_multiple_of(16).min(u32::from(size / 2 * 2));
            let len = u16::try_from(to.saturating_sub(from.into())).unwrap_or(0);
            (from, len)
        };
        let (x, width) = align(area.x, area.right(), self.screen.0);
        let (y, height) = align(area.y, area.bottom(), self.screen.1);
        let area = Rect::new(x, y, width, height);
        let pixels: usize = recent.iter().map(|change| change.pixels).sum();
        let sides = MIN_SIDE..=MAX_SIDE;
        (sides.contains(&width)
            && sides.contains(&height)
            && pixels / recent.len() * 3 >= area.pixel_count())
        .then_some(area)
    }
}

struct Stream {
    area: Rect,
    quality: u8,
    encoder: VideoEncoder,
    started: Instant,
    /// The viewer has the beginning.
    running: bool,
}

/// Video state of one viewer.
pub(super) struct Video {
    /// `None` when switched off or broken.
    kind: Option<EncoderKind>,
    /// The viewer supports H.264.
    pub(super) offered: bool,
    /// The viewer asked for the whole screen, so any part of it can be sent.
    pub(super) whole_screen: bool,
    /// From [`Motion::area`].
    pub(super) moving: Option<Rect>,
    screen: (u16, u16),
    stream: Option<Stream>,
    /// Area that the viewer shows as video, and when it got the last picture.
    blurred: Option<(Rect, Instant)>,
    picture: Vec<u8>,
}

impl fmt::Debug for Video {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Video")
            .field("kind", &self.kind)
            .field("offered", &self.offered)
            .field("area", &self.stream.as_ref().map(|stream| stream.area))
            .finish_non_exhaustive()
    }
}

impl Video {
    pub(super) fn new(encoding: VideoEncoding) -> Self {
        Self {
            kind: match encoding {
                VideoEncoding::Hardware => Some(EncoderKind::Hardware),
                VideoEncoding::Software => Some(EncoderKind::Software),
                VideoEncoding::Off => None,
            },
            offered: false,
            whole_screen: false,
            moving: None,
            screen: (0, 0),
            stream: None,
            blurred: None,
            picture: Vec::new(),
        }
    }

    /// When the area that was sent as video has to be sent again with sharp pixels.
    pub(super) fn sharpen_at(&self) -> Option<Instant> {
        self.blurred.map(|(_, last)| last + SHARPEN_AFTER)
    }

    /// Ends the video and returns the area to send again.
    pub(super) fn sharpen(&mut self) -> Option<Rect> {
        self.stream = None;
        self.blurred.take().map(|(area, _)| area)
    }

    /// Whether the viewer shows pixels that are not exactly what was captured. Moving them would
    /// leave them somewhere else.
    pub(super) const fn has_blurred(&self) -> bool {
        self.blurred.is_some()
    }

    /// Sends the moving part of the screen as video if there is one. Removes from `dirty` what
    /// does not have to be sent otherwise. Returns whether a rectangle was appended to `out`.
    pub(super) fn append(
        &mut self,
        frame: &CapturedFrame,
        dirty: &mut Vec<Rect>,
        quality: Option<u8>,
        out: &mut Vec<u8>,
    ) -> bool {
        let now = Instant::now();
        let Some(area) = self.area(now, (frame.width, frame.height), dirty, quality) else {
            return false;
        };
        match self.append_picture(frame, area, out) {
            Ok(()) => {
                self.blurred = Some((area, now));
                *dirty = dirty.iter().flat_map(|&r| outside(r, area)).collect();
                true
            }
            Err(err) => {
                self.give_up(&err);
                false
            }
        }
    }

    fn give_up(&mut self, err: &VideoError) {
        tracing::info!(target: "RfbServer", %err, "Sending videos without H.264");
        self.kind = None;
        self.stream = None;
    }

    /// Decides which area to send as video now.
    fn area(
        &mut self,
        now: Instant,
        screen: (u16, u16),
        dirty: &mut Vec<Rect>,
        quality: Option<u8>,
    ) -> Option<Rect> {
        if self.screen != screen {
            // The viewer gets everything again.
            self.screen = screen;
            self.sharpen();
        }
        // Without a JPEG quality the viewer wants exact pixels.
        let (Some(kind), Some(quality), true, true) =
            (self.kind, quality, self.offered, self.whole_screen)
        else {
            self.stream = None;
            return None;
        };

        if let Some(area) = self.moving
            && self.needs_stream(now, area, quality)
        {
            // The new stream does not cover this any more.
            dirty.extend(self.blurred.take().map(|(area, _)| area));
            self.stream = None;
            let encoder = VideoEncoder::start(EncoderSettings {
                width: area.width,
                height: area.height,
                bitrate: bitrate(area, quality),
                kind,
            });
            match encoder {
                Ok(encoder) => {
                    self.stream = Some(Stream {
                        area,
                        quality,
                        encoder,
                        started: now,
                        running: false,
                    });
                }
                Err(err) => self.give_up(&err),
            }
        }

        let stream = self.stream.as_mut()?;
        let area = stream.area;
        match stream.encoder.is_ready() {
            Ok(true) => {}
            Ok(false) => return None,
            Err(err) => {
                self.give_up(&err);
                return None;
            }
        }
        // A blinking cursor must not keep the area from becoming sharp.
        let changed: usize = dirty
            .iter()
            .filter_map(|&r| intersect(r, area))
            .map(|r| r.pixel_count())
            .sum();
        (changed >= area.pixel_count() / 8).then_some(area)
    }

    /// Whether a new stream has to start for `area`.
    fn needs_stream(&self, now: Instant, area: Rect, quality: u8) -> bool {
        self.stream.as_ref().is_none_or(|stream| {
            let covered = intersect(area, stream.area) == Some(area)
                && area.pixel_count() * 3 >= stream.area.pixel_count();
            now.duration_since(stream.started) >= KEEP_AREA
                && (!covered || stream.quality != quality)
        })
    }

    fn append_picture(
        &mut self,
        frame: &CapturedFrame,
        area: Rect,
        out: &mut Vec<u8>,
    ) -> Result<(), VideoError> {
        let Some(stream) = &mut self.stream else {
            return Ok(());
        };
        let stride = usize::from(frame.width) * 4;
        let start = usize::from(area.y) * stride + usize::from(area.x) * 4;
        write_nv12(
            frame.pixels.get(start..).unwrap_or_default(),
            stride,
            (area.width.into(), area.height.into()),
            frame.order,
            &mut self.picture,
        );
        let encoded = stream.encoder.encode(std::mem::take(&mut self.picture))?;
        self.picture = encoded.buffer;

        write_header(area, Encoding::OpenH264, out);
        out.put_u32(u32::try_from(encoded.data.len()).unwrap_or(0));
        out.put_u32(if stream.running {
            0
        } else {
            RESET_CONTEXT | RESET_ALL_CONTEXTS
        });
        out.extend_from_slice(&encoded.data);
        stream.running = true;
        Ok(())
    }
}

/// Bits per second for `area` with a JPEG quality level of the viewer (`0..=9`): about 3 Mbit/s
/// for level 3, 8 for level 6 and 14 for level 8 with 1920x1080.
fn bitrate(area: Rect, quality: u8) -> u32 {
    /// Thousandths of a bit for every pixel of a picture.
    const BITS: [u64; 10] = [20, 27, 36, 49, 66, 90, 121, 163, 221, 298];
    const PICTURES_PER_SECOND: u64 = 30;
    let pixels = u64::try_from(area.pixel_count()).unwrap_or(u64::MAX);
    let bits = pixels * PICTURES_PER_SECOND * BITS[usize::from(quality.min(9))] / 1000;
    u32::try_from(bits).unwrap_or(u32::MAX).max(300_000)
}

#[cfg(test)]
mod tests {
    use super::*;

    const SCREEN: (u16, u16) = (1920, 1081);

    /// The area of a video after one change every 40 ms.
    fn area(changes: &[&[Rect]]) -> Option<Rect> {
        let mut motion = Motion::default();
        let mut now = Instant::now();
        for changed in changes {
            now += Duration::from_millis(40);
            motion.add(now, SCREEN, changed);
        }
        let area = motion.area(now);
        assert_eq!(motion.area(now + MAX_AGE * 2), None, "too long ago");
        area
    }

    #[test]
    fn only_an_area_that_keeps_changing_is_a_video() {
        let player: &[Rect] = &[Rect::new(105, 90, 800, 450)];
        assert_eq!(area(&[player; 12]), Some(Rect::new(96, 80, 816, 464)));
        assert_eq!(area(&[player; 8]), None, "not yet long enough");
        let mut pause = vec![&[][..]; 30];
        (pause[0], pause[29]) = (player, player);
        assert_eq!(area(&pause), None, "too few pictures");
        let (left, right) = (Rect::new(0, 0, 400, 300), Rect::new(1500, 700, 400, 300));
        assert_eq!(area(&[&[left][..], &[right]].repeat(6)), None, "all over");
        // The whole screen, whose last row does not belong to a pair.
        let whole: &[Rect] = &[Rect::new(0, 0, SCREEN.0, SCREEN.1)];
        assert_eq!(area(&[whole; 12]), Some(Rect::new(0, 0, 1920, 1080)));
    }

    #[test]
    fn small_changes_elsewhere_do_not_enlarge_the_video() {
        let clock = Rect::new(1800, 1040, 100, 20);
        let player = Rect::new(160, 160, 640, 360);
        assert_eq!(
            area(&[&[player, clock][..], &[clock]].repeat(12)),
            Some(Rect::new(160, 160, 640, 368))
        );
    }

    #[test]
    fn viewers_without_support_never_start_an_encoder() {
        for (offered, whole_screen, quality, encoding) in [
            (false, true, Some(8), VideoEncoding::Hardware),
            (true, false, Some(8), VideoEncoding::Hardware),
            (true, true, None, VideoEncoding::Hardware),
            (true, true, Some(8), VideoEncoding::Off),
        ] {
            let mut video = Video::new(encoding);
            (video.offered, video.whole_screen) = (offered, whole_screen);
            let area = Rect::new(0, 0, 1280, 720);
            video.moving = Some(area);
            let mut dirty = vec![area];
            assert_eq!(
                video.area(Instant::now(), SCREEN, &mut dirty, quality),
                None
            );
            assert_eq!(dirty, [area]);
            assert!(video.stream.is_none());
        }
    }

    #[test]
    fn bitrates_grow_with_quality_and_size() {
        let hd = Rect::new(0, 0, 1920, 1080);
        let rates: Vec<_> = (0..=12).map(|quality| bitrate(hd, quality)).collect();
        assert!(rates.is_sorted());
        assert_eq!((rates[8] + 500_000) / 1_000_000, 14);
        assert_eq!(bitrate(Rect::new(0, 0, 160, 160), 0), 300_000);
    }
}
