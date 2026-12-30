//! Pure-Rust RFB server encoders (`CopyRect`, `Raw`, `Hextile`, `ZRLE`, `Tight`), `Open H.264`
//! with an encoder of the system for moving pictures, and
//! 64x64 tile-based frame diffing.
//!
//! Every client owns an independent [`ClientEncoderState`] tracking its negotiated `PixelFormat`,
//! encoding priority, persistent `flate2::Compress` streams (`ZRLE` and `Tight`), compression
//! level, `ContinuousUpdates`, and pseudo-encoding capabilities.

mod hextile;
mod palette;
mod pixels;
mod tight;
mod video;
mod zrle;

use std::time::Instant;

use bytes::BufMut;
use flate2::{Compress, Compression, FlushCompress};
use rfb_core::{
    Encoding, EncodingId, PixelFormat, PseudoEncoding, Rect, RectHeader, RfbError, ServerMessage,
    fence_flags,
};
use rfb_framebuffer::OutputPixelOrder;

use crate::capture::{CapturedCursor, CapturedFrame};
use crate::geometry::intersect;
use palette::Palette;
use pixels::{FrameView, Layout, Packer};
pub use tight::JpegTiles;
use tight::TightEncoder;
pub(crate) use video::Motion;
use video::Video;
pub use video::VideoEncoding;

/// Hardware/OS screen region move reported by DXGI Desktop Duplication (maps to RFB `CopyRect`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MoveRect {
    /// Source top-left X in framebuffer coordinates.
    pub src_x: u16,
    /// Source top-left Y in framebuffer coordinates.
    pub src_y: u16,
    /// Destination rectangle in framebuffer coordinates.
    pub dst: Rect,
}

/// 64x64 tile-grid frame differ producing merged dirty [`Rect`]s for full-frame capture backends.
#[derive(Debug, Default)]
pub struct TileDiffer {
    width: u16,
    height: u16,
    prev: Vec<u8>,
}

impl TileDiffer {
    /// Creates an empty [`TileDiffer`].
    #[must_use]
    pub const fn new() -> Self {
        Self {
            width: 0,
            height: 0,
            prev: Vec::new(),
        }
    }

    /// Resets cached reference frame (forcing next diff to mark the whole screen dirty).
    pub fn reset(&mut self) {
        self.width = 0;
        self.height = 0;
        self.prev.clear();
    }

    /// Compares `current` (`width * height * 4` bytes) against the previous frame and returns
    /// merged 64x64 dirty rectangles. Updates the internal reference buffer.
    #[must_use]
    pub fn diff(&mut self, width: u16, height: u16, current: &[u8]) -> Vec<Rect> {
        const TILE: u16 = 64;
        let expected = usize::from(width) * usize::from(height) * 4;
        if current.len() < expected || width == 0 || height == 0 {
            return Vec::new();
        }
        let frame = &current[..expected];

        if self.width != width || self.height != height || self.prev.len() != expected {
            self.width = width;
            self.height = height;
            self.prev.clear();
            self.prev.extend_from_slice(frame);
            return vec![Rect::new(0, 0, width, height)];
        }

        let stride = usize::from(width) * 4;
        let mut dirty = Vec::new();

        let mut ty: u16 = 0;
        while ty < height {
            let th = (height - ty).min(TILE);
            let mut run_start_x: Option<u16> = None;
            let mut tx: u16 = 0;

            while tx < width {
                let tw = (width - tx).min(TILE);
                let row_bytes = usize::from(tw) * 4;
                let mut changed = false;

                for dy in 0..usize::from(th) {
                    let off = (usize::from(ty) + dy) * stride + usize::from(tx) * 4;
                    if frame[off..off + row_bytes] != self.prev[off..off + row_bytes] {
                        changed = true;
                        break;
                    }
                }

                if changed {
                    for dy in 0..usize::from(th) {
                        let off = (usize::from(ty) + dy) * stride + usize::from(tx) * 4;
                        self.prev[off..off + row_bytes]
                            .copy_from_slice(&frame[off..off + row_bytes]);
                    }
                    if run_start_x.is_none() {
                        run_start_x = Some(tx);
                    }
                } else if let Some(sx) = run_start_x.take() {
                    push_merged(&mut dirty, Rect::new(sx, ty, tx - sx, th));
                }

                tx = tx.saturating_add(TILE);
            }
            if let Some(sx) = run_start_x.take() {
                push_merged(&mut dirty, Rect::new(sx, ty, width - sx, th));
            }
            ty = ty.saturating_add(TILE);
        }

        dirty
    }
}

/// Adds `rect`, extending the rectangle right above it if both have the same columns.
pub(crate) fn push_merged(rects: &mut Vec<Rect>, rect: Rect) {
    let above = rects
        .iter_mut()
        .rev()
        .take(64)
        .find(|r| (r.x, r.width) == (rect.x, rect.width) && r.bottom() == u32::from(rect.y));
    match above {
        Some(above) => above.height += rect.height,
        None => rects.push(rect),
    }
}

/// Per-client negotiated capabilities, pixel format, and persistent compression streams.
#[allow(clippy::struct_excessive_bools)]
pub struct ClientEncoderState {
    /// Active wire `PixelFormat` requested by the viewer.
    pub pixel_format: PixelFormat,
    /// Ordered list of pixel encodings supported by the viewer.
    pub preferred_encodings: Vec<Encoding>,
    /// Negotiated Tight/Zlib compression level (`0..=9`).
    pub compress_level: u8,
    /// Tight JPEG quality level (`0..=9`). Without one the viewer only gets lossless pixels.
    pub jpeg_quality: Option<u8>,
    /// Viewer supports `CopyRect (1)`.
    pub supports_copyrect: bool,
    /// Viewer supports `LastRect (-224)`.
    pub supports_last_rect: bool,
    /// Viewer supports `DesktopName (-307)`.
    pub supports_desktop_name: bool,
    /// Viewer supports `DesktopSize (-223)`.
    pub supports_desktop_size: bool,
    /// Viewer supports `ExtendedDesktopSize (-308)`.
    pub supports_extended_desktop_size: bool,
    /// Viewer supports `Fence (-312)`.
    pub supports_fence: bool,
    /// Viewer supports `ContinuousUpdates (-313)`.
    pub supports_continuous_updates: bool,
    /// Viewer supports `QEMU Extended Key Event (-258)`.
    pub supports_qemu_extended_keys: bool,
    /// Viewer supports `ExtendedMouseButtons (-316)`.
    pub supports_extended_mouse_buttons: bool,
    /// Viewer supports `CursorWithAlpha (-314)`.
    pub supports_cursor_with_alpha: bool,
    /// Viewer supports rich `Cursor (-239)`.
    pub supports_cursor: bool,
    /// Viewer supports `ExtendedClipboard`.
    pub supports_extended_clipboard: bool,
    /// Viewer supports `XVP (-309)`.
    pub supports_xvp: bool,
    /// Viewer supports `TextChat (-239 / 11)`.
    pub supports_text_chat: bool,
    /// Viewer supports `FileTransfer (7)`.
    pub supports_file_transfer: bool,
    /// `ServerFence` support message already sent.
    fence_announced: bool,
    /// `EndOfContinuousUpdates` support message already sent.
    continuous_updates_announced: bool,
    /// `QemuExtendedKeyEvent` pseudo-rectangle already sent.
    qemu_extended_keys_announced: bool,
    /// `ExtendedMouseButtons` pseudo-rectangle already sent.
    extended_mouse_buttons_announced: bool,
    /// `DesktopName` pseudo-rectangle already sent.
    desktop_name_announced: bool,
    pixels: PixelEncoder,
    video: Video,
}

impl std::fmt::Debug for ClientEncoderState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ClientEncoderState")
            .field("pixel_format", &self.pixel_format)
            .field("preferred_encodings", &self.preferred_encodings)
            .field("compress_level", &self.compress_level)
            .field("jpeg_quality", &self.jpeg_quality)
            .finish_non_exhaustive()
    }
}

impl ClientEncoderState {
    /// Creates a new per-client encoder initialized with `initial_pf`.
    #[must_use]
    pub fn new(initial_pf: PixelFormat) -> Self {
        Self {
            pixel_format: initial_pf,
            preferred_encodings: vec![Encoding::Raw],
            compress_level: 2,
            jpeg_quality: None,
            supports_copyrect: false,
            supports_last_rect: false,
            supports_desktop_name: false,
            supports_desktop_size: false,
            supports_extended_desktop_size: false,
            supports_fence: false,
            supports_continuous_updates: false,
            supports_qemu_extended_keys: false,
            supports_extended_mouse_buttons: false,
            supports_cursor_with_alpha: false,
            supports_cursor: false,
            supports_extended_clipboard: false,
            supports_xvp: false,
            supports_text_chat: false,
            supports_file_transfer: false,
            fence_announced: false,
            continuous_updates_announced: false,
            qemu_extended_keys_announced: false,
            extended_mouse_buttons_announced: false,
            desktop_name_announced: false,
            pixels: PixelEncoder::new(initial_pf, Compression::new(2)),
            video: Video::new(VideoEncoding::Off),
        }
    }

    /// Sends moving pictures as H.264 to viewers that support it.
    #[must_use]
    pub fn with_video(mut self, encoding: VideoEncoding) -> Self {
        self.video = Video::new(encoding);
        self
    }

    /// Prepares the next update: whether the viewer wants the `whole_screen`, and which part of it
    /// shows a video.
    pub(crate) const fn set_video_area(&mut self, whole_screen: bool, moving: Option<Rect>) {
        self.video.whole_screen = whole_screen;
        self.video.moving = moving;
    }

    /// When [`Self::sharpen`] has to be called, unless there is another update before.
    pub(crate) fn sharpen_at(&self) -> Option<Instant> {
        self.video.sharpen_at()
    }

    /// Ends a video that does not move any more. Returns the area whose pixels have to be sent
    /// again, because videos are blurred.
    pub(crate) fn sharpen(&mut self) -> Option<Rect> {
        self.video.sharpen()
    }

    /// Applies a viewer's `SetEncodings` list, updating preferred codecs, compression levels,
    /// and negotiated pseudo-encoding capabilities.
    pub fn apply_set_encodings(&mut self, list: &[EncodingId]) {
        self.preferred_encodings.clear();
        self.supports_copyrect = false;
        self.jpeg_quality = None;
        self.video.offered = false;

        for &id in list {
            match id {
                EncodingId::Encoding(Encoding::CopyRect) => {
                    self.supports_copyrect = true;
                }
                EncodingId::Encoding(Encoding::OpenH264) => self.video.offered = true,
                EncodingId::Encoding(enc) => {
                    if matches!(
                        enc,
                        Encoding::Tight | Encoding::Zrle | Encoding::Hextile | Encoding::Raw
                    ) && !self.preferred_encodings.contains(&enc)
                    {
                        self.preferred_encodings.push(enc);
                    }
                }
                EncodingId::Pseudo(PseudoEncoding::LastRect) => self.supports_last_rect = true,
                EncodingId::Pseudo(PseudoEncoding::DesktopName) => {
                    self.supports_desktop_name = true;
                }
                EncodingId::Pseudo(PseudoEncoding::DesktopSize) => {
                    self.supports_desktop_size = true;
                }
                EncodingId::Pseudo(PseudoEncoding::ExtendedDesktopSize) => {
                    self.supports_extended_desktop_size = true;
                }
                EncodingId::Pseudo(PseudoEncoding::Fence) => self.supports_fence = true,
                EncodingId::Pseudo(PseudoEncoding::ContinuousUpdates) => {
                    self.supports_continuous_updates = true;
                }
                EncodingId::Pseudo(PseudoEncoding::QemuExtendedKeyEvent) => {
                    self.supports_qemu_extended_keys = true;
                }
                EncodingId::Pseudo(PseudoEncoding::ExtendedMouseButtons) => {
                    self.supports_extended_mouse_buttons = true;
                }
                EncodingId::Pseudo(PseudoEncoding::CursorWithAlpha) => {
                    self.supports_cursor_with_alpha = true;
                }
                EncodingId::Pseudo(PseudoEncoding::Cursor) => {
                    self.supports_cursor = true;
                }
                EncodingId::Pseudo(PseudoEncoding::ExtendedClipboard) => {
                    self.supports_extended_clipboard = true;
                }
                EncodingId::Pseudo(PseudoEncoding::Xvp) => self.supports_xvp = true,
                EncodingId::Pseudo(PseudoEncoding::TextChat) => self.supports_text_chat = true,
                EncodingId::Pseudo(PseudoEncoding::FileTransfer) => {
                    self.supports_file_transfer = true;
                }
                EncodingId::Pseudo(other) => {
                    let raw = other.to_i32();
                    if (-256..=-247).contains(&raw) {
                        let clamped = u8::try_from(raw + 256).unwrap_or(2);
                        if clamped != self.compress_level {
                            self.compress_level = clamped;
                            self.pixels.set_level(Compression::new(u32::from(clamped)));
                        }
                    } else if (-32..=-23).contains(&raw) {
                        self.jpeg_quality = u8::try_from(raw + 32).ok();
                    }
                }
                EncodingId::Unknown(_) => {}
            }
        }

        if self.preferred_encodings.is_empty() {
            self.preferred_encodings.push(Encoding::Raw);
        }
    }

    /// Appends the messages that tell the viewer `Fence` and `ContinuousUpdates` are supported.
    ///
    /// The protocol requires them once, right after the first `SetEncodings` that requests each
    /// extension. Until then the viewer may not use it.
    pub fn announce_extensions(&mut self, out: &mut Vec<u8>) -> Result<(), RfbError> {
        if self.supports_fence && !self.fence_announced {
            self.fence_announced = true;
            ServerMessage::ServerFence {
                flags: fence_flags::REQUEST,
                payload: vec![0],
            }
            .encode(out)?;
        }
        if self.supports_continuous_updates && !self.continuous_updates_announced {
            self.continuous_updates_announced = true;
            ServerMessage::EndOfContinuousUpdates.encode(out)?;
        }
        Ok(())
    }

    /// Returns `true` when the server has acknowledged `ExtendedMouseButtons (-316)` and should
    /// therefore parse bit 7 of `PointerEvent.button_mask` as an extra button byte.
    #[must_use]
    pub const fn extended_mouse_buttons_active(&self) -> bool {
        self.extended_mouse_buttons_announced
    }

    /// Whether the next update carries something even if no pixels changed.
    pub(crate) const fn has_announcements(&self) -> bool {
        (self.supports_desktop_name && !self.desktop_name_announced)
            || (self.supports_qemu_extended_keys && !self.qemu_extended_keys_announced)
            || (self.supports_extended_mouse_buttons && !self.extended_mouse_buttons_announced)
    }

    /// Appends a `DesktopName (-307)` pseudo-rectangle payload into a `FramebufferUpdate` body
    /// once when the viewer supports it. Returns `true` if appended.
    fn maybe_append_desktop_name(&mut self, name: &str, out: &mut Vec<u8>) -> bool {
        if !self.supports_desktop_name || self.desktop_name_announced {
            return false;
        }
        self.desktop_name_announced = true;
        let bytes = name.as_bytes();
        let len = bytes.len().min(rfb_core::protocol::MAX_DESKTOP_NAME_LEN);
        let len_u32 = u32::try_from(len).unwrap_or(0);
        write_pseudo_header(Rect::new(0, 0, 0, 0), PseudoEncoding::DesktopName, out);
        out.put_u32(len_u32);
        out.extend_from_slice(&bytes[..len]);
        true
    }

    /// Appends a `CursorWithAlpha (-314)` or `Cursor (-239)` pseudo-rectangle payload into a
    /// `FramebufferUpdate` body if the viewer advertised cursor pseudo-encoding support.
    fn append_cursor_rect(&self, cursor: &CapturedCursor, out: &mut Vec<u8>) -> bool {
        let pixel_count = usize::from(cursor.width) * usize::from(cursor.height);
        if cursor.rgba_premultiplied.len() < pixel_count * 4 {
            return false;
        }
        let rect = Rect::new(
            cursor.hotspot_x,
            cursor.hotspot_y,
            cursor.width,
            cursor.height,
        );
        if self.supports_cursor_with_alpha {
            write_pseudo_header(rect, PseudoEncoding::CursorWithAlpha, out);
            out.put_i32(Encoding::Raw.to_i32());
            out.extend_from_slice(&cursor.rgba_premultiplied[..pixel_count * 4]);
            return true;
        }
        if self.supports_cursor {
            write_pseudo_header(rect, PseudoEncoding::Cursor, out);
            let packer = Packer::new(self.pixel_format, OutputPixelOrder::Rgba8);
            let values: Vec<u32> = cursor.rgba_premultiplied[..pixel_count * 4]
                .as_chunks::<4>()
                .0
                .iter()
                .map(|&[r, g, b, a]| {
                    let restore = |channel: u8| match a {
                        0 => 0,
                        _ => u8::try_from(u16::from(channel) * 255 / u16::from(a)).unwrap_or(255),
                    };
                    packer.pack([restore(r), restore(g), restore(b)])
                })
                .collect();
            Layout::pixel(self.pixel_format).write(&values, out);
            let row_bytes = usize::from(cursor.width).div_ceil(8);
            let mut bitmask = vec![0u8; row_bytes * usize::from(cursor.height)];
            for y in 0..usize::from(cursor.height) {
                for x in 0..usize::from(cursor.width) {
                    let alpha =
                        cursor.rgba_premultiplied[(y * usize::from(cursor.width) + x) * 4 + 3];
                    if alpha >= 128 {
                        bitmask[y * row_bytes + x / 8] |= 1u8 << (7 - (x % 8));
                    }
                }
            }
            out.extend_from_slice(&bitmask);
            return true;
        }
        false
    }

    /// Selects the highest-priority supported pixel encoding for this client.
    #[must_use]
    pub fn primary_encoding(&self) -> Encoding {
        self.preferred_encodings
            .first()
            .copied()
            .unwrap_or(Encoding::Raw)
    }

    /// Appends a complete `FramebufferUpdate (0)` message with the `moves` and `dirty` areas of
    /// `frame` to `out` and returns its number of rectangles. Appends nothing when it is zero.
    ///
    /// `desktop_name` and announcements of extensions are included once, `cursor` whenever it is
    /// given. Moves are sent as pixels when the viewer cannot apply them with `CopyRect`.
    pub fn encode_update(
        &mut self,
        frame: &CapturedFrame,
        moves: &[MoveRect],
        dirty: &[Rect],
        desktop_name: Option<&str>,
        cursor: Option<&CapturedCursor>,
        out: &mut Vec<u8>,
    ) -> Result<usize, RfbError> {
        let start = out.len();
        out.extend_from_slice(&[0; 4]); // Message type, padding and the count filled in below.
        let mut count =
            usize::from(desktop_name.is_some_and(|name| self.maybe_append_desktop_name(name, out)));
        count += usize::from(cursor.is_some_and(|cursor| self.append_cursor_rect(cursor, out)));
        count += self.append_announcements(out);
        count += self.append_pixels(frame, moves, dirty, out)?;
        if count == 0 {
            out.truncate(start);
            return Ok(0);
        }

        let header_count = if self.supports_last_rect && count > usize::from(u16::MAX) {
            write_pseudo_header(Rect::new(0, 0, 0, 0), PseudoEncoding::LastRect, out);
            u16::MAX
        } else {
            u16::try_from(count).unwrap_or(u16::MAX)
        };
        out[start + 2..start + 4].copy_from_slice(&header_count.to_be_bytes());
        Ok(count)
    }

    /// Announces QEMU extended key events and extended mouse buttons once.
    fn append_announcements(&mut self, out: &mut Vec<u8>) -> usize {
        let mut count = 0;
        for (supported, announced, encoding) in [
            (
                self.supports_qemu_extended_keys,
                &mut self.qemu_extended_keys_announced,
                PseudoEncoding::QemuExtendedKeyEvent,
            ),
            (
                self.supports_extended_mouse_buttons,
                &mut self.extended_mouse_buttons_announced,
                PseudoEncoding::ExtendedMouseButtons,
            ),
        ] {
            if supported && !*announced {
                *announced = true;
                write_pseudo_header(Rect::new(0, 0, 0, 0), encoding, out);
                count += 1;
            }
        }
        count
    }

    fn append_pixels(
        &mut self,
        frame: &CapturedFrame,
        moves: &[MoveRect],
        dirty: &[Rect],
        out: &mut Vec<u8>,
    ) -> Result<usize, RfbError> {
        let (width, height) = (frame.width, frame.height);
        let mut count = 0;

        // Moves build on each other, so a single invalid one means all are sent as pixels.
        let use_copyrect = self.supports_copyrect
            && !self.video.has_blurred()
            && moves.iter().all(|mv| {
                let src = Rect::new(mv.src_x, mv.src_y, mv.dst.width, mv.dst.height);
                mv.dst.validate_bounds(width, height).is_ok()
                    && src.validate_bounds(width, height).is_ok()
            });
        if use_copyrect {
            for mv in moves.iter().filter(|mv| !mv.dst.is_empty()) {
                write_header(mv.dst, Encoding::CopyRect, out);
                out.put_u16(mv.src_x);
                out.put_u16(mv.src_y);
                count += 1;
            }
        }

        let moved_pixels = if use_copyrect { &[] } else { moves };
        let screen = Rect::new(0, 0, width, height);
        let areas = moved_pixels
            .iter()
            .map(|mv| mv.dst)
            .chain(dirty.iter().copied());
        let mut areas: Vec<Rect> = areas.filter_map(|r| intersect(r, screen)).collect();
        let video = &mut self.video;
        count += usize::from(video.append(frame, &mut areas, self.jpeg_quality, out));

        let encoding = self.primary_encoding();
        let tile = match encoding {
            Encoding::Tight => tight::TILE,
            _ => (u16::MAX, u16::MAX),
        };
        for area in areas {
            for rect in tiles(area, tile) {
                write_header(rect, encoding, out);
                self.pixels.encode(
                    encoding,
                    self.pixel_format,
                    self.jpeg_quality,
                    frame,
                    rect,
                    out,
                )?;
                count += 1;
            }
        }
        Ok(count)
    }
}

/// Compression state and buffers for the pixels of one viewer.
struct PixelEncoder {
    packer: Packer,
    /// Persistent `ZRLE` zlib stream.
    zrle: Compress,
    tight: TightEncoder,
    palette: Palette,
    /// Wire values of the current piece and their palette indices.
    values: Vec<u32>,
    indices: Vec<u8>,
    /// Uncompressed `ZRLE` tiles.
    scratch: Vec<u8>,
}

impl PixelEncoder {
    fn new(pf: PixelFormat, level: Compression) -> Self {
        let stream = || Compress::new(level, true);
        Self {
            packer: Packer::new(pf, OutputPixelOrder::Bgra8),
            zrle: stream(),
            tight: TightEncoder::new([stream(), stream(), stream(), stream()]),
            palette: Palette::new(),
            values: Vec::new(),
            indices: Vec::new(),
            scratch: Vec::new(),
        }
    }

    /// Changes the zlib level. The viewer keeps inflating the same streams, so new ones would
    /// desynchronize it.
    fn set_level(&mut self, level: Compression) {
        for stream in std::iter::once(&mut self.zrle).chain(&mut self.tight.streams) {
            if let Err(err) = stream.set_level(level) {
                tracing::warn!(target: "RfbServer", %err, "Keeping previous zlib level");
            }
        }
    }

    /// Appends the payload of `rect` in `encoding` to `out`.
    fn encode(
        &mut self,
        encoding: Encoding,
        pf: PixelFormat,
        jpeg_quality: Option<u8>,
        frame: &CapturedFrame,
        rect: Rect,
        out: &mut Vec<u8>,
    ) -> Result<(), RfbError> {
        if !self.packer.is_for(pf, frame.order) {
            self.packer = Packer::new(pf, frame.order);
        }
        let view = FrameView {
            width: frame.width,
            order: frame.order,
            pixels: &frame.pixels,
        };
        match encoding {
            Encoding::Tight => {
                self.load(view, rect);
                self.tight.encode(
                    view,
                    rect,
                    &self.values,
                    Layout::tpixel(pf),
                    jpeg_quality.map(|level| (level, &frame.jpeg_tiles)),
                    &mut self.palette,
                    &mut self.indices,
                    out,
                )
            }
            Encoding::Zrle => {
                self.scratch.clear();
                for tile in tiles(rect, (zrle::TILE, zrle::TILE)) {
                    self.load(view, tile);
                    zrle::encode_tile(
                        &self.values,
                        usize::from(tile.width),
                        Layout::cpixel(pf),
                        &mut self.palette,
                        &mut self.indices,
                        &mut self.scratch,
                    );
                }
                let start = out.len();
                out.extend_from_slice(&[0; 4]);
                deflate(&mut self.zrle, &self.scratch, out)?;
                let len = out.len() - start - 4;
                let wire_len = u32::try_from(len)
                    .map_err(|_| limit_exceeded("ZRLE.encode_length", len, u32::MAX as usize))?;
                out[start..start + 4].copy_from_slice(&wire_len.to_be_bytes());
                Ok(())
            }
            Encoding::Hextile => {
                let mut background = None;
                for tile in tiles(rect, (hextile::TILE, hextile::TILE)) {
                    self.load(view, tile);
                    hextile::encode_tile(&self.values, Layout::pixel(pf), &mut background, out);
                }
                Ok(())
            }
            _ => {
                for row in view.rows(rect) {
                    if self.packer.copies_rows() {
                        out.extend_from_slice(row);
                    } else {
                        self.values.clear();
                        self.packer.pack_row(row, &mut self.values);
                        Layout::pixel(pf).write(&self.values, out);
                    }
                }
                Ok(())
            }
        }
    }

    /// Reads the wire values of `rect` into `values`.
    fn load(&mut self, view: FrameView<'_>, rect: Rect) {
        self.values.clear();
        self.values.reserve(rect.pixel_count());
        for row in view.rows(rect) {
            self.packer.pack_row(row, &mut self.values);
        }
    }
}

fn write_header(rect: Rect, encoding: Encoding, out: &mut Vec<u8>) {
    RectHeader {
        rect,
        encoding: EncodingId::Encoding(encoding),
    }
    .encode(out);
}

fn write_pseudo_header(rect: Rect, pseudo: PseudoEncoding, out: &mut Vec<u8>) {
    RectHeader {
        rect,
        encoding: EncodingId::Pseudo(pseudo),
    }
    .encode(out);
}

/// Splits `rect` into pieces of at most `width x height`, row by row.
fn tiles(rect: Rect, (width, height): (u16, u16)) -> impl Iterator<Item = Rect> {
    (0..rect.height)
        .step_by(usize::from(height))
        .flat_map(move |y| {
            (0..rect.width).step_by(usize::from(width)).map(move |x| {
                Rect::new(
                    rect.x + x,
                    rect.y + y,
                    (rect.width - x).min(width),
                    (rect.height - y).min(height),
                )
            })
        })
}

const fn limit_exceeded(context: &'static str, actual: usize, limit: usize) -> RfbError {
    RfbError::LimitExceeded {
        context,
        actual,
        limit,
    }
}

/// Appends the compressed `input` to `out` and flushes, so that the viewer can decode all of it.
fn deflate(stream: &mut Compress, input: &[u8], out: &mut Vec<u8>) -> Result<(), RfbError> {
    let mut rest = input;
    out.reserve(input.len() / 4 + 64);
    loop {
        let before = stream.total_in();
        stream
            .compress_vec(rest, out, FlushCompress::Sync)
            .map_err(|err| RfbError::ProtocolViolation(format!("zlib compress failed: {err}")))?;
        rest = &rest[usize::try_from(stream.total_in() - before).unwrap_or(rest.len())..];
        // Zlib is done once it leaves some of the output space unused.
        if rest.is_empty() && out.len() < out.capacity() {
            return Ok(());
        }
        out.reserve(rest.len() / 4 + 4096);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rfb_decode::Dispatcher;
    use rfb_framebuffer::FullFramePixelBuffer;

    fn frame(width: u16, height: u16, pixels: &[u8]) -> CapturedFrame {
        CapturedFrame {
            width,
            height,
            origin: (0, 0),
            screens: std::sync::Arc::default(),
            order: OutputPixelOrder::Rgba8,
            pixels: pixels.to_vec().into(),
            move_rects: Vec::new(),
            dirty_rects: Vec::new(),
            jpeg_tiles: JpegTiles::default(),
        }
    }

    fn sample_rgba_frame(w: u16, h: u16) -> Vec<u8> {
        let mut buf = vec![0u8; usize::from(w) * usize::from(h) * 4];
        for y in 0..usize::from(h) {
            for x in 0..usize::from(w) {
                let off = (y * usize::from(w) + x) * 4;
                if x < 64 && y < 64 {
                    buf[off..off + 4].copy_from_slice(&[20, 120, 220, 255]);
                } else {
                    #[allow(clippy::cast_possible_truncation)]
                    {
                        buf[off] = ((x * 3) & 0xFF) as u8;
                        buf[off + 1] = ((y * 5) & 0xFF) as u8;
                        buf[off + 2] = (((x + y) * 2) & 0xFF) as u8;
                        buf[off + 3] = 255;
                    }
                }
            }
        }
        buf
    }

    #[tokio::test]
    async fn server_encoders_roundtrip_through_rfb_decode() -> Result<(), RfbError> {
        let w = 128u16;
        let h = 96u16;
        let frame = sample_rgba_frame(w, h);

        for enc in [
            Encoding::Raw,
            Encoding::Hextile,
            Encoding::Zrle,
            Encoding::Tight,
        ] {
            let pf = PixelFormat::rgba8888();
            let mut encoder = ClientEncoderState::new(pf);
            encoder.apply_set_encodings(&[EncodingId::Encoding(enc)]);

            let mut wire = Vec::new();
            let rects = encoder.encode_update(
                &self::frame(w, h, &frame),
                &[],
                &[Rect::new(0, 0, w, h)],
                None,
                None,
                &mut wire,
            )?;
            assert!(rects >= 1);

            let mut slice: &[u8] = &wire;
            assert_eq!(slice[0], 0); // FramebufferUpdate
            let count = u16::from_be_bytes([slice[2], slice[3]]);
            slice = &slice[4..];

            let mut fb = FullFramePixelBuffer::new(w, h, pf, OutputPixelOrder::Rgba8)?;
            let mut dispatcher = Dispatcher::new();
            for _ in 0..count {
                let hdr = RectHeader::decode(&mut slice)?;
                dispatcher.dispatch(hdr, &mut slice, &mut fb).await?;
            }
            assert_eq!(
                fb.as_bytes(),
                frame.as_slice(),
                "pixel mismatch for encoding {enc:?}"
            );
        }
        Ok(())
    }

    /// Applies one server update to a viewer-side framebuffer and returns the rectangle count.
    async fn apply_update(
        wire: &[u8],
        dispatcher: &mut Dispatcher,
        fb: &mut FullFramePixelBuffer,
    ) -> Result<u16, RfbError> {
        let count = u16::from_be_bytes([wire[2], wire[3]]);
        let mut slice = &wire[4..];
        for _ in 0..count {
            let hdr = RectHeader::decode(&mut slice)?;
            let _ = fb.take_dirty_region();
            dispatcher.dispatch(hdr, &mut slice, fb).await?;
            assert_eq!(fb.dirty_region().rects(), &[hdr.rect], "damage");
        }
        assert_eq!(slice.len(), 0, "unread bytes after update");
        Ok(count)
    }

    /// Pictures that make the encoders choose different methods.
    #[allow(clippy::cast_possible_truncation)]
    fn pictures(width: usize, height: usize) -> Vec<(&'static str, Vec<u8>)> {
        let draw = |colour: &dyn Fn(usize, usize) -> [usize; 3]| -> Vec<u8> {
            (0..width * height)
                .flat_map(|i| {
                    let [r, g, b] = colour(i % width, i / width).map(|v| v as u8);
                    [r, g, b, 255]
                })
                .collect()
        };
        let noise = |x: usize, y: usize| (x * 7919 + y * 104_729 + x * y * 31) % 251;
        vec![
            ("plain", draw(&|_, _| [30, 60, 90])),
            (
                "text",
                draw(&|x, y| [if noise(x, y) < 40 { 0 } else { 250 }; 3]),
            ),
            (
                "icons",
                draw(&|x, y| [(noise(x / 3, y / 5) % 13) * 17, 40, (x / 16 % 3) * 90]),
            ),
            (
                "bars",
                draw(&|x, y| [(x / 20) * 11, (y / 30) * 40, noise(x / 40, y / 40)]),
            ),
            ("gradient", draw(&|x, y| [(x + y) / 3, x / 2 + 20, y + 40])),
            (
                "photo",
                draw(&|x, y| {
                    let grain = noise(x, y) % 9;
                    [
                        (x / 2 + grain) % 200,
                        (y + grain * 2) % 200,
                        (x + y) / 3 + grain,
                    ]
                }),
            ),
            (
                "noise",
                draw(&|x, y| [noise(x, y), noise(y, x), noise(x + y, x)]),
            ),
        ]
    }

    #[tokio::test]
    async fn every_method_shows_the_same_picture_as_raw() -> Result<(), RfbError> {
        // Neither side is a multiple of any tile size.
        let (w, h) = (333u16, 141u16);
        let area = [Rect::new(3, 5, 325, 131), Rect::new(0, 0, 1, 1)];
        let big_endian = PixelFormat {
            big_endian: true,
            ..PixelFormat::bgra8888()
        };
        let formats = [
            PixelFormat::rgba8888(),
            PixelFormat::bgra8888(),
            big_endian,
            PixelFormat::rgb565(),
            PixelFormat::rgb332(),
        ];
        for pf in formats {
            for (enc, jpeg) in [
                (Encoding::Hextile, false),
                (Encoding::Zrle, false),
                (Encoding::Tight, false),
                (Encoding::Tight, true),
            ] {
                // All pictures use one connection, so the zlib streams have to stay in sync.
                let mut encoders = [Encoding::Raw, enc].map(|enc| {
                    let mut encoder = ClientEncoderState::new(pf);
                    let mut list = vec![EncodingId::Encoding(enc)];
                    if jpeg {
                        list.push(EncodingId::Pseudo(PseudoEncoding::jpeg_quality(9)));
                    }
                    encoder.apply_set_encodings(&list);
                    (encoder, Dispatcher::new())
                });
                for (name, picture) in pictures(usize::from(w), usize::from(h)) {
                    let frame = frame(w, h, &picture);
                    let mut shown = Vec::new();
                    for (encoder, dispatcher) in &mut encoders {
                        let mut fb = FullFramePixelBuffer::new(w, h, pf, OutputPixelOrder::Rgba8)?;
                        let mut wire = Vec::new();
                        encoder.encode_update(&frame, &[], &area, None, None, &mut wire)?;
                        apply_update(&wire, dispatcher, &mut fb).await?;
                        shown.push(fb.as_bytes().to_vec());
                    }
                    let error = shown[0]
                        .iter()
                        .zip(&shown[1])
                        .map(|(a, b)| a.abs_diff(*b))
                        .max();
                    // Quality 9 still rounds. RGB565 only keeps 5 bits of the original.
                    let allowed = match (jpeg, pf.bits_per_pixel) {
                        (true, 32) => 12,
                        (true, 16) => 20,
                        _ => 0,
                    };
                    assert!(
                        error <= Some(allowed),
                        "{name} {enc:?} jpeg {jpeg} {pf:?}: {error:?}"
                    );
                }
            }
        }
        Ok(())
    }

    #[test]
    fn updates_are_smaller_than_plain_zlib() -> Result<(), RfbError> {
        let (w, h) = (640u16, 360u16);
        let pf = PixelFormat::bgra8888();
        for (name, picture) in pictures(usize::from(w), usize::from(h)) {
            let frame = frame(w, h, &picture);
            let size = |list: &[EncodingId]| -> Result<usize, RfbError> {
                let mut encoder = ClientEncoderState::new(pf);
                encoder.apply_set_encodings(list);
                let mut wire = Vec::new();
                let area = [Rect::new(0, 0, w, h)];
                encoder.encode_update(&frame, &[], &area, None, None, &mut wire)?;
                Ok(wire.len())
            };
            let tight = EncodingId::Encoding(Encoding::Tight);
            let lossless = size(&[tight])?;
            let jpeg = size(&[tight, EncodingId::Pseudo(PseudoEncoding::jpeg_quality(6))])?;
            let zrle = size(&[EncodingId::Encoding(Encoding::Zrle)])?;
            // What both encodings amounted to before: 3 bytes per pixel in one zlib stream.
            let rgb: Vec<u8> = picture
                .as_chunks::<4>()
                .0
                .iter()
                .flat_map(|&[r, g, b, _]| [r, g, b])
                .collect();
            let mut plain = Vec::new();
            deflate(
                &mut Compress::new(Compression::new(2), true),
                &rgb,
                &mut plain,
            )?;
            match name {
                "text" | "icons" => {
                    assert!(
                        lossless * 3 < plain.len() * 2 && zrle * 3 < plain.len() * 2,
                        "{name}"
                    );
                }
                "gradient" => assert!(lossless < plain.len(), "{name}"),
                "photo" => assert!(jpeg * 4 < plain.len(), "{name}"),
                _ => {}
            }
        }
        Ok(())
    }

    #[test]
    fn viewers_share_compressed_jpeg_pieces() -> Result<(), RfbError> {
        let (w, h) = (256u16, 128u16);
        let mut pictures = pictures(usize::from(w), usize::from(h));
        let (_, photo) = pictures.remove(5);
        let frame = frame(w, h, &photo);
        let mut updates = Vec::new();
        // The pixel format does not matter for JPEG.
        for pf in [PixelFormat::bgra8888(), PixelFormat::rgb565()] {
            let mut encoder = ClientEncoderState::new(pf);
            encoder.apply_set_encodings(&[
                EncodingId::Encoding(Encoding::Tight),
                EncodingId::Pseudo(PseudoEncoding::jpeg_quality(6)),
            ]);
            let mut wire = Vec::new();
            let area = [Rect::new(0, 0, w, h)];
            encoder.encode_update(&frame, &[], &area, None, None, &mut wire)?;
            updates.push(wire);
        }
        assert_eq!(updates[0], updates[1]);
        assert_eq!(frame.jpeg_tiles.len(), 1);
        Ok(())
    }

    #[tokio::test]
    async fn changing_compress_level_keeps_viewer_streams_in_sync() -> Result<(), RfbError> {
        let (w, h) = (128u16, 96u16);
        let pf = PixelFormat::rgba8888();
        for enc in [Encoding::Zrle, Encoding::Tight] {
            let mut encoder = ClientEncoderState::new(pf);
            let mut dispatcher = Dispatcher::new();
            let mut fb = FullFramePixelBuffer::new(w, h, pf, OutputPixelOrder::Rgba8)?;
            let mut frame = sample_rgba_frame(w, h);
            // Twice in a row without a frame in between, and through every level.
            for level in [2, 6, 9, 0, 1, 0, 9, 3, 8, 4, 7, 5, 1, 6, 2] {
                for raw in [-256 + (level + 5) % 10, -256 + level] {
                    encoder
                        .apply_set_encodings(&[EncodingId::Encoding(enc), EncodingId::from(raw)]);
                }
                assert_eq!(i32::from(encoder.compress_level), level);
                for px in frame.as_chunks_mut::<4>().0 {
                    px[0] = px[0].wrapping_mul(7).wrapping_add(px[1]);
                }
                let mut wire = Vec::new();
                encoder.encode_update(
                    &self::frame(w, h, &frame),
                    &[],
                    &[Rect::new(0, 0, w, h)],
                    None,
                    None,
                    &mut wire,
                )?;
                apply_update(&wire, &mut dispatcher, &mut fb).await?;
                assert_eq!(fb.as_bytes(), frame.as_slice(), "{enc:?} level {level}");
            }
        }
        Ok(())
    }

    #[tokio::test]
    async fn moved_regions_reach_viewers_with_and_without_copyrect() -> Result<(), RfbError> {
        let (w, h) = (128u16, 96u16);
        let pf = PixelFormat::rgba8888();
        let before = sample_rgba_frame(w, h);
        // Move a 32x16 block from (70, 10) to (8, 72).
        let good = MoveRect {
            src_x: 70,
            src_y: 10,
            dst: Rect::new(8, 72, 32, 16),
        };
        let mut after = before.clone();
        for y in 0..16usize {
            let from = ((10 + y) * 128 + 70) * 4;
            let to = ((72 + y) * 128 + 8) * 4;
            after[to..to + 32 * 4].copy_from_slice(&before[from..from + 32 * 4]);
        }
        let bad_source = MoveRect { src_x: 120, ..good };

        for (copyrect, mv, expect_pixels) in [
            (true, good, false),
            (false, good, true),
            (true, bad_source, true),
        ] {
            let mut encoder = ClientEncoderState::new(pf);
            let mut encodings = vec![EncodingId::Encoding(Encoding::Raw)];
            if copyrect {
                encodings.push(EncodingId::Encoding(Encoding::CopyRect));
            }
            encoder.apply_set_encodings(&encodings);
            let mut dispatcher = Dispatcher::new();
            let mut fb = FullFramePixelBuffer::new(w, h, pf, OutputPixelOrder::Rgba8)?;

            let mut wire = Vec::new();
            let full = [Rect::new(0, 0, w, h)];
            encoder.encode_update(&frame(w, h, &before), &[], &full, None, None, &mut wire)?;
            apply_update(&wire, &mut dispatcher, &mut fb).await?;

            wire.clear();
            let sent =
                encoder.encode_update(&frame(w, h, &after), &[mv], &[], None, None, &mut wire)?;
            assert_eq!(sent, 1);
            assert_eq!(wire.len() > 32 * 16 * 4, expect_pixels);
            apply_update(&wire, &mut dispatcher, &mut fb).await?;
            assert_eq!(fb.as_bytes(), after.as_slice());
        }
        Ok(())
    }

    #[test]
    fn tile_differ_detects_only_changed_tiles() {
        let mut differ = TileDiffer::new();
        let mut f1 = vec![0u8; 128 * 128 * 4];
        let initial = differ.diff(128, 128, &f1);
        assert_eq!(initial, vec![Rect::new(0, 0, 128, 128)]);
        assert_eq!(differ.diff(128, 128, &f1), []);

        // Mutate a single pixel in bottom-right 64x64 tile (x=80, y=90).
        let off = (90 * 128 + 80) * 4;
        f1[off] = 255;
        let dirty = differ.diff(128, 128, &f1);
        assert_eq!(dirty, vec![Rect::new(64, 64, 64, 64)]);
    }
}
