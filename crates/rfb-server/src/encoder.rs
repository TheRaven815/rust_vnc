//! Pure-Rust RFB server encoders (`CopyRect`, `Raw`, `Hextile`, `ZRLE`, `Tight`) and
//! 64x64 tile-based frame diffing (`P6.4`).
//!
//! Every client owns an independent [`ClientEncoderState`] tracking its negotiated `PixelFormat`,
//! encoding priority, persistent `flate2::Compress` streams (`ZRLE` and `Tight`), compression
//! level, `ContinuousUpdates`, and pseudo-encoding capabilities.

use crate::capture::CapturedCursor;
use bytes::{BufMut, BytesMut};
use flate2::{Compress, Compression, FlushCompress, Status};
use rfb_core::{
    Encoding, EncodingId, PixelFormat, PseudoEncoding, Rect, RectHeader, RfbError, ServerMessage,
    fence_flags,
};
use rfb_framebuffer::OutputPixelOrder;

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
    /// horizontally-merged 64x64 dirty rectangles. Updates the internal reference buffer.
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
                    dirty.push(Rect::new(sx, ty, tx - sx, th));
                }

                tx = tx.saturating_add(TILE);
            }
            if let Some(sx) = run_start_x.take() {
                dirty.push(Rect::new(sx, ty, width - sx, th));
            }
            ty = ty.saturating_add(TILE);
        }

        dirty
    }
}

/// Per-client negotiated capabilities, pixel format, and persistent compression streams (`P6.4`).
#[allow(clippy::struct_excessive_bools)]
pub struct ClientEncoderState {
    /// Active wire `PixelFormat` requested by the viewer.
    pub pixel_format: PixelFormat,
    /// Ordered list of pixel encodings supported by the viewer.
    pub preferred_encodings: Vec<Encoding>,
    /// Negotiated Tight/Zlib compression level (`0..=9`).
    pub compress_level: u8,
    /// Negotiated Tight JPEG quality level (`0..=9`).
    pub jpeg_quality: u8,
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
    /// `ContinuousUpdates` currently enabled by client `EnableContinuousUpdates (150)`.
    pub continuous_updates_enabled: bool,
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
    /// Persistent `ZRLE` zlib compressor for this viewer.
    zrle_comp: Compress,
    /// Persistent `Tight` zlib compressor streams (`0..4`) for this viewer.
    tight_comps: [Compress; 4],
    /// Reusable scratch buffer for tile/row serialization.
    scratch: Vec<u8>,
}

impl std::fmt::Debug for ClientEncoderState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ClientEncoderState")
            .field("pixel_format", &self.pixel_format)
            .field("preferred_encodings", &self.preferred_encodings)
            .field("compress_level", &self.compress_level)
            .field("jpeg_quality", &self.jpeg_quality)
            .field(
                "continuous_updates_enabled",
                &self.continuous_updates_enabled,
            )
            .finish_non_exhaustive()
    }
}

impl ClientEncoderState {
    /// Creates a new per-client encoder initialized with `initial_pf`.
    #[must_use]
    pub fn new(initial_pf: PixelFormat) -> Self {
        let lvl = Compression::new(2);
        Self {
            pixel_format: initial_pf,
            preferred_encodings: vec![Encoding::Raw],
            compress_level: 2,
            jpeg_quality: 7,
            supports_copyrect: false,
            supports_last_rect: false,
            supports_desktop_name: false,
            supports_desktop_size: false,
            supports_extended_desktop_size: false,
            supports_fence: false,
            supports_continuous_updates: false,
            continuous_updates_enabled: false,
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
            zrle_comp: Compress::new(lvl, true),
            tight_comps: [
                Compress::new(lvl, true),
                Compress::new(lvl, true),
                Compress::new(lvl, true),
                Compress::new(lvl, true),
            ],
            scratch: Vec::with_capacity(64 * 1024),
        }
    }

    /// Applies a viewer's `SetEncodings` list, updating preferred codecs, compression levels,
    /// and negotiated pseudo-encoding capabilities.
    pub fn apply_set_encodings(&mut self, list: &[EncodingId]) {
        self.preferred_encodings.clear();
        self.supports_copyrect = false;

        for &id in list {
            match id {
                EncodingId::Encoding(Encoding::CopyRect) => {
                    self.supports_copyrect = true;
                }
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
                            // The viewer keeps inflating the same zlib streams, so only the
                            // level may change. New streams would desynchronize it.
                            let level = Compression::new(u32::from(clamped));
                            for comp in
                                std::iter::once(&mut self.zrle_comp).chain(&mut self.tight_comps)
                            {
                                if let Err(err) = comp.set_level(level) {
                                    tracing::warn!(target: "RfbServer", %err, "Keeping previous zlib level");
                                }
                            }
                        }
                    } else if (-32..=-23).contains(&raw) {
                        self.jpeg_quality = u8::try_from(raw + 32).unwrap_or(7);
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
    pub fn announce_extensions(&mut self, out: &mut BytesMut) -> Result<(), RfbError> {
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

    /// Appends a `DesktopName (-307)` pseudo-rectangle payload into a `FramebufferUpdate` body
    /// once when the viewer supports it. Returns `true` if appended.
    fn maybe_append_desktop_name(&mut self, name: &str, out: &mut BytesMut) -> bool {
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
    fn append_cursor_rect(&self, cursor: &CapturedCursor, out: &mut BytesMut) -> bool {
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
            let pf = self.pixel_format;
            for px in cursor.rgba_premultiplied[..pixel_count * 4]
                .as_chunks::<4>()
                .0
            {
                let a = u16::from(px[3]);
                let rgb = if a == 0 {
                    [0, 0, 0]
                } else if a == 255 {
                    [px[0], px[1], px[2]]
                } else {
                    [
                        u8::try_from((u16::from(px[0]) * 255 / a).min(255)).unwrap_or(255),
                        u8::try_from((u16::from(px[1]) * 255 / a).min(255)).unwrap_or(255),
                        u8::try_from((u16::from(px[2]) * 255 / a).min(255)).unwrap_or(255),
                    ]
                };
                write_wire_pixel(rgb, pf, out);
            }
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

    /// Encodes a standalone `FramebufferUpdate (0)` carrying only a cursor shape update (used
    /// when cursor shape changes while the viewer has a pending FBUR or continuous updates).
    #[must_use]
    pub fn encode_cursor_update(&self, cursor: &CapturedCursor, out: &mut BytesMut) -> bool {
        let mut body = BytesMut::new();
        if !self.append_cursor_rect(cursor, &mut body) {
            return false;
        }
        out.put_u8(0); // FramebufferUpdate
        out.put_u8(0); // padding
        out.put_u16(1);
        out.extend_from_slice(&body);
        true
    }

    /// Encodes a complete `FramebufferUpdate (0)` with optional `DesktopName` announcement and
    /// hardware cursor update bundled inside the same solicited update.
    #[allow(clippy::too_many_arguments)]
    pub fn encode_framebuffer_update_with_extras(
        &mut self,
        width: u16,
        height: u16,
        fb_order: OutputPixelOrder,
        fb_pixels: &[u8],
        move_rects: &[MoveRect],
        dirty_rects: &[Rect],
        desktop_name: Option<&str>,
        cursor: Option<&CapturedCursor>,
        out: &mut BytesMut,
    ) -> Result<usize, RfbError> {
        let mut extra_rects = BytesMut::new();
        let mut extra_count = 0usize;
        if let Some(name) = desktop_name
            && self.maybe_append_desktop_name(name, &mut extra_rects)
        {
            extra_count += 1;
        }
        if let Some(cur) = cursor
            && self.append_cursor_rect(cur, &mut extra_rects)
        {
            extra_count += 1;
        }
        let mut pixel_out = BytesMut::new();
        let pixel_rects = self.encode_framebuffer_update(
            width,
            height,
            fb_order,
            fb_pixels,
            move_rects,
            dirty_rects,
            &mut pixel_out,
        )?;
        let total = pixel_rects + extra_count;
        if total == 0 {
            return Ok(0);
        }
        if pixel_rects == 0 {
            out.put_u8(0);
            out.put_u8(0);
            out.put_u16(u16::try_from(extra_count).unwrap_or(u16::MAX));
            out.extend_from_slice(&extra_rects);
            return Ok(extra_count);
        }
        let orig_count = u16::from_be_bytes([pixel_out[2], pixel_out[3]]);
        let new_count = if orig_count == u16::MAX {
            u16::MAX
        } else {
            u16::try_from(total).unwrap_or(u16::MAX)
        };
        out.put_u8(0);
        out.put_u8(0);
        out.put_u16(new_count);
        out.extend_from_slice(&extra_rects);
        out.extend_from_slice(&pixel_out[4..]);
        Ok(total)
    }

    /// Selects the highest-priority supported pixel encoding for this client.
    #[must_use]
    pub fn primary_encoding(&self) -> Encoding {
        self.preferred_encodings
            .first()
            .copied()
            .unwrap_or(Encoding::Raw)
    }

    /// Encodes a complete `FramebufferUpdate (0)` message into `out` for `move_rects` and
    /// `dirty_rects` sourced from `fb_pixels` (`width x height`, `fb_order`).
    /// Moves are sent as pixels when the viewer cannot apply them with `CopyRect`.
    ///
    /// Prepends the `QemuExtendedKeyEvent` support pseudo-rectangle once.
    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    pub fn encode_framebuffer_update(
        &mut self,
        width: u16,
        height: u16,
        fb_order: OutputPixelOrder,
        fb_pixels: &[u8],
        move_rects: &[MoveRect],
        dirty_rects: &[Rect],
        out: &mut BytesMut,
    ) -> Result<usize, RfbError> {
        let mut rect_payloads = BytesMut::with_capacity(64 * 1024);
        let mut rect_count: usize = 0;

        // 1. Announce QEMU extended key events and extended mouse buttons once.
        if self.supports_qemu_extended_keys && !self.qemu_extended_keys_announced {
            self.qemu_extended_keys_announced = true;
            write_pseudo_header(
                Rect::new(0, 0, 0, 0),
                PseudoEncoding::QemuExtendedKeyEvent,
                &mut rect_payloads,
            );
            rect_count += 1;
        }
        if self.supports_extended_mouse_buttons && !self.extended_mouse_buttons_announced {
            self.extended_mouse_buttons_announced = true;
            write_pseudo_header(
                Rect::new(0, 0, 0, 0),
                PseudoEncoding::ExtendedMouseButtons,
                &mut rect_payloads,
            );
            rect_count += 1;
        }

        // 2. Emit CopyRect rectangles for hardware DXGI MoveRects when supported by client.
        // Moves build on each other, so a single invalid one means all are sent as pixels.
        let use_copyrect = self.supports_copyrect
            && move_rects.iter().all(|mv| {
                let src = Rect::new(mv.src_x, mv.src_y, mv.dst.width, mv.dst.height);
                mv.dst.validate_bounds(width, height).is_ok()
                    && src.validate_bounds(width, height).is_ok()
            });
        if use_copyrect {
            for mv in move_rects.iter().filter(|mv| !mv.dst.is_empty()) {
                RectHeader {
                    rect: mv.dst,
                    encoding: EncodingId::Encoding(Encoding::CopyRect),
                }
                .encode(&mut rect_payloads);
                rect_payloads.put_u16(mv.src_x);
                rect_payloads.put_u16(mv.src_y);
                rect_count += 1;
            }
        }

        // 3. Emit pixel rectangles using the viewer's highest-priority encoding.
        let enc = self.primary_encoding();
        let moved_pixels = if use_copyrect { &[] } else { move_rects };
        for raw_rect in moved_pixels
            .iter()
            .map(|mv| mv.dst)
            .chain(dirty_rects.iter().copied())
        {
            let Some(rect) = clamp_rect(raw_rect, width, height) else {
                continue;
            };
            match enc {
                Encoding::Tight => {
                    // Tight tiles max 2048 wide (standard convention: split into <= 256x256 chunks
                    // so small UI areas stay solid/palette and stream fast).
                    let mut ty = 0u16;
                    while ty < rect.height {
                        let th = (rect.height - ty).min(128);
                        let mut tx = 0u16;
                        while tx < rect.width {
                            let tw = (rect.width - tx).min(256);
                            let sub = Rect::new(rect.x + tx, rect.y + ty, tw, th);
                            self.encode_tight_rect(
                                width,
                                fb_order,
                                fb_pixels,
                                sub,
                                &mut rect_payloads,
                            )?;
                            rect_count += 1;
                            tx = tx.saturating_add(256);
                        }
                        ty = ty.saturating_add(128);
                    }
                }
                Encoding::Zrle => {
                    self.encode_zrle_rect(width, fb_order, fb_pixels, rect, &mut rect_payloads)?;
                    rect_count += 1;
                }
                Encoding::Hextile => {
                    encode_hextile_rect(
                        width,
                        fb_order,
                        fb_pixels,
                        rect,
                        self.pixel_format,
                        &mut rect_payloads,
                    );
                    rect_count += 1;
                }
                _ => {
                    encode_raw_rect(
                        width,
                        fb_order,
                        fb_pixels,
                        rect,
                        self.pixel_format,
                        &mut rect_payloads,
                    );
                    rect_count += 1;
                }
            }
        }

        if rect_count == 0 {
            return Ok(0);
        }

        let header_count = if self.supports_last_rect && rect_count > usize::from(u16::MAX) {
            write_pseudo_header(
                Rect::new(0, 0, 0, 0),
                PseudoEncoding::LastRect,
                &mut rect_payloads,
            );
            u16::MAX
        } else {
            u16::try_from(rect_count).unwrap_or(u16::MAX)
        };

        out.put_u8(0); // ServerMessageType::FramebufferUpdate
        out.put_u8(0); // padding
        out.put_u16(header_count);
        out.extend_from_slice(&rect_payloads);
        Ok(rect_count)
    }

    fn encode_zrle_rect(
        &mut self,
        fb_width: u16,
        fb_order: OutputPixelOrder,
        fb_pixels: &[u8],
        rect: Rect,
        out: &mut BytesMut,
    ) -> Result<(), RfbError> {
        let pf = self.pixel_format;
        let cpixel_mode = ZrleCpixelMode::from_pf(pf);
        self.scratch.clear();

        let stride = usize::from(fb_width) * 4;
        let mut ty = 0u16;
        while ty < rect.height {
            let th = (rect.height - ty).min(64);
            let mut tx = 0u16;
            while tx < rect.width {
                let tw = (rect.width - tx).min(64);
                let first_rgb = read_rgb(fb_pixels, stride, fb_order, rect.x + tx, rect.y + ty);
                let mut is_solid = true;
                'solid_check: for dy in 0..th {
                    for dx in 0..tw {
                        if read_rgb(
                            fb_pixels,
                            stride,
                            fb_order,
                            rect.x + tx + dx,
                            rect.y + ty + dy,
                        ) != first_rgb
                        {
                            is_solid = false;
                            break 'solid_check;
                        }
                    }
                }

                if is_solid {
                    // ZRLE subencoding 1: Solid colour tile
                    self.scratch.push(1);
                    cpixel_mode.write_rgb(first_rgb, pf, &mut self.scratch);
                } else {
                    // ZRLE subencoding 0: Raw tile
                    self.scratch.push(0);
                    for dy in 0..th {
                        for dx in 0..tw {
                            let rgb = read_rgb(
                                fb_pixels,
                                stride,
                                fb_order,
                                rect.x + tx + dx,
                                rect.y + ty + dy,
                            );
                            cpixel_mode.write_rgb(rgb, pf, &mut self.scratch);
                        }
                    }
                }

                tx = tx.saturating_add(64);
            }
            ty = ty.saturating_add(64);
        }

        let compressed = deflate_sync(&mut self.zrle_comp, &self.scratch)?;
        RectHeader {
            rect,
            encoding: EncodingId::Encoding(Encoding::Zrle),
        }
        .encode(out);
        let len_u32 = u32::try_from(compressed.len()).map_err(|_| RfbError::LimitExceeded {
            context: "ZRLE.encode_length",
            actual: compressed.len(),
            limit: usize::try_from(u32::MAX).unwrap_or(usize::MAX),
        })?;
        out.put_u32(len_u32);
        out.extend_from_slice(&compressed);
        Ok(())
    }

    fn encode_tight_rect(
        &mut self,
        fb_width: u16,
        fb_order: OutputPixelOrder,
        fb_pixels: &[u8],
        rect: Rect,
        out: &mut BytesMut,
    ) -> Result<(), RfbError> {
        let pf = self.pixel_format;
        let use_tpixel3 = uses_3byte_tpixel(pf);
        let stride = usize::from(fb_width) * 4;

        let first_rgb = read_rgb(fb_pixels, stride, fb_order, rect.x, rect.y);
        let mut is_solid = true;
        'solid_check: for dy in 0..rect.height {
            for dx in 0..rect.width {
                if read_rgb(fb_pixels, stride, fb_order, rect.x + dx, rect.y + dy) != first_rgb {
                    is_solid = false;
                    break 'solid_check;
                }
            }
        }

        RectHeader {
            rect,
            encoding: EncodingId::Encoding(Encoding::Tight),
        }
        .encode(out);

        if is_solid {
            // Tight Fill mode: control byte 0x80 (high nibble 8, no stream resets) + 1 TPIXEL
            out.put_u8(0x80);
            write_tpixel(first_rgb, pf, use_tpixel3, out);
            return Ok(());
        }

        // Tight Basic Copy filter using persistent zlib stream 0 (control byte 0x00).
        self.scratch.clear();
        let tlen = if use_tpixel3 { 3 } else { pf.bytes_per_pixel() };
        self.scratch.reserve(rect.pixel_count() * tlen);
        for dy in 0..rect.height {
            for dx in 0..rect.width {
                let rgb = read_rgb(fb_pixels, stride, fb_order, rect.x + dx, rect.y + dy);
                write_tpixel_vec(rgb, pf, use_tpixel3, &mut self.scratch);
            }
        }

        out.put_u8(0x00); // stream 0, no filter (Copy)
        if self.scratch.len() < 12 {
            out.extend_from_slice(&self.scratch);
        } else {
            let compressed = deflate_sync(&mut self.tight_comps[0], &self.scratch)?;
            write_tight_compact_len(compressed.len(), out)?;
            out.extend_from_slice(&compressed);
        }
        Ok(())
    }
}

fn write_pseudo_header(rect: Rect, pseudo: PseudoEncoding, out: &mut BytesMut) {
    RectHeader {
        rect,
        encoding: EncodingId::Pseudo(pseudo),
    }
    .encode(out);
}

fn clamp_rect(rect: Rect, width: u16, height: u16) -> Option<Rect> {
    if rect.is_empty() || rect.x >= width || rect.y >= height {
        return None;
    }
    let w = rect.width.min(width - rect.x);
    let h = rect.height.min(height - rect.y);
    if w == 0 || h == 0 {
        None
    } else {
        Some(Rect::new(rect.x, rect.y, w, h))
    }
}

#[inline]
fn read_rgb(
    fb_pixels: &[u8],
    stride: usize,
    fb_order: OutputPixelOrder,
    x: u16,
    y: u16,
) -> [u8; 3] {
    let off = usize::from(y) * stride + usize::from(x) * 4;
    match fb_order {
        OutputPixelOrder::Rgba8 => [fb_pixels[off], fb_pixels[off + 1], fb_pixels[off + 2]],
        OutputPixelOrder::Bgra8 => [fb_pixels[off + 2], fb_pixels[off + 1], fb_pixels[off]],
    }
}

fn encode_raw_rect(
    fb_width: u16,
    fb_order: OutputPixelOrder,
    fb_pixels: &[u8],
    rect: Rect,
    pf: PixelFormat,
    out: &mut BytesMut,
) {
    RectHeader {
        rect,
        encoding: EncodingId::Encoding(Encoding::Raw),
    }
    .encode(out);

    let stride = usize::from(fb_width) * 4;
    let fast_same_rgba = fb_order == OutputPixelOrder::Rgba8 && pf == PixelFormat::rgba8888();
    let fast_same_bgra = fb_order == OutputPixelOrder::Bgra8 && pf == PixelFormat::bgra8888();

    if fast_same_rgba || fast_same_bgra {
        let row_bytes = usize::from(rect.width) * 4;
        for dy in 0..usize::from(rect.height) {
            let off = (usize::from(rect.y) + dy) * stride + usize::from(rect.x) * 4;
            out.extend_from_slice(&fb_pixels[off..off + row_bytes]);
        }
        return;
    }

    for dy in 0..rect.height {
        for dx in 0..rect.width {
            let rgb = read_rgb(fb_pixels, stride, fb_order, rect.x + dx, rect.y + dy);
            write_wire_pixel(rgb, pf, out);
        }
    }
}

fn encode_hextile_rect(
    fb_width: u16,
    fb_order: OutputPixelOrder,
    fb_pixels: &[u8],
    rect: Rect,
    pf: PixelFormat,
    out: &mut BytesMut,
) {
    const SUB_RAW: u8 = 1 << 0;
    const SUB_BG: u8 = 1 << 1;

    RectHeader {
        rect,
        encoding: EncodingId::Encoding(Encoding::Hextile),
    }
    .encode(out);

    let stride = usize::from(fb_width) * 4;
    let mut last_bg: Option<[u8; 3]> = None;

    let mut ty = 0u16;
    while ty < rect.height {
        let th = (rect.height - ty).min(16);
        let mut tx = 0u16;
        while tx < rect.width {
            let tw = (rect.width - tx).min(16);
            let first = read_rgb(fb_pixels, stride, fb_order, rect.x + tx, rect.y + ty);
            let mut is_solid = true;
            'check: for dy in 0..th {
                for dx in 0..tw {
                    if read_rgb(
                        fb_pixels,
                        stride,
                        fb_order,
                        rect.x + tx + dx,
                        rect.y + ty + dy,
                    ) != first
                    {
                        is_solid = false;
                        break 'check;
                    }
                }
            }

            if is_solid {
                if last_bg == Some(first) {
                    out.put_u8(0); // reuse previous background
                } else {
                    out.put_u8(SUB_BG);
                    write_wire_pixel(first, pf, out);
                    last_bg = Some(first);
                }
            } else {
                out.put_u8(SUB_RAW);
                last_bg = None;
                for dy in 0..th {
                    for dx in 0..tw {
                        let rgb = read_rgb(
                            fb_pixels,
                            stride,
                            fb_order,
                            rect.x + tx + dx,
                            rect.y + ty + dy,
                        );
                        write_wire_pixel(rgb, pf, out);
                    }
                }
            }
            tx = tx.saturating_add(16);
        }
        ty = ty.saturating_add(16);
    }
}

#[inline]
fn pack_pixel_u32(rgb: [u8; 3], pf: PixelFormat) -> u32 {
    let r = (u32::from(rgb[0]) * u32::from(pf.red_max) + 127) / 255;
    let g = (u32::from(rgb[1]) * u32::from(pf.green_max) + 127) / 255;
    let b = (u32::from(rgb[2]) * u32::from(pf.blue_max) + 127) / 255;
    (r << pf.red_shift) | (g << pf.green_shift) | (b << pf.blue_shift)
}

#[inline]
fn write_wire_pixel(rgb: [u8; 3], pf: PixelFormat, out: &mut BytesMut) {
    let val = pack_pixel_u32(rgb, pf);
    match pf.bits_per_pixel {
        #[allow(clippy::cast_possible_truncation)]
        8 => out.put_u8(val as u8),
        #[allow(clippy::cast_possible_truncation)]
        16 => {
            if pf.big_endian {
                out.put_u16(val as u16);
            } else {
                out.put_u16_le(val as u16);
            }
        }
        _ => {
            if pf.big_endian {
                out.put_u32(val);
            } else {
                out.put_u32_le(val);
            }
        }
    }
}

#[inline]
fn write_wire_pixel_vec(rgb: [u8; 3], pf: PixelFormat, out: &mut Vec<u8>) {
    let val = pack_pixel_u32(rgb, pf);
    match pf.bits_per_pixel {
        #[allow(clippy::cast_possible_truncation)]
        8 => out.push(val as u8),
        #[allow(clippy::cast_possible_truncation)]
        16 => {
            let b = if pf.big_endian {
                (val as u16).to_be_bytes()
            } else {
                (val as u16).to_le_bytes()
            };
            out.extend_from_slice(&b);
        }
        _ => {
            let b = if pf.big_endian {
                val.to_be_bytes()
            } else {
                val.to_le_bytes()
            };
            out.extend_from_slice(&b);
        }
    }
}

#[derive(Clone, Copy)]
enum ZrleCpixelMode {
    Full,
    ThreeLow,
    ThreeHigh,
}

impl ZrleCpixelMode {
    const fn from_pf(pf: PixelFormat) -> Self {
        if pf.true_colour && pf.bits_per_pixel == 32 && pf.depth <= 24 {
            let mask = ((pf.red_max as u32) << pf.red_shift)
                | ((pf.green_max as u32) << pf.green_shift)
                | ((pf.blue_max as u32) << pf.blue_shift);
            if (mask & 0xFF00_0000) == 0 {
                return Self::ThreeLow;
            }
            if mask.trailing_zeros() >= 8 {
                return Self::ThreeHigh;
            }
        }
        Self::Full
    }

    #[inline]
    fn write_rgb(self, rgb: [u8; 3], pf: PixelFormat, out: &mut Vec<u8>) {
        match self {
            Self::Full => write_wire_pixel_vec(rgb, pf, out),
            Self::ThreeLow => {
                let val = pack_pixel_u32(rgb, pf);
                let b = if pf.big_endian {
                    let full = val.to_be_bytes();
                    [full[1], full[2], full[3]]
                } else {
                    let full = val.to_le_bytes();
                    [full[0], full[1], full[2]]
                };
                out.extend_from_slice(&b);
            }
            Self::ThreeHigh => {
                let val = pack_pixel_u32(rgb, pf);
                let b = if pf.big_endian {
                    let full = val.to_be_bytes();
                    [full[0], full[1], full[2]]
                } else {
                    let full = val.to_le_bytes();
                    [full[1], full[2], full[3]]
                };
                out.extend_from_slice(&b);
            }
        }
    }
}

const fn uses_3byte_tpixel(pf: PixelFormat) -> bool {
    pf.true_colour
        && pf.bits_per_pixel == 32
        && pf.depth == 24
        && pf.red_max == 255
        && pf.green_max == 255
        && pf.blue_max == 255
}

#[inline]
fn write_tpixel(rgb: [u8; 3], pf: PixelFormat, use_3byte: bool, out: &mut BytesMut) {
    if use_3byte {
        out.extend_from_slice(&rgb);
    } else {
        write_wire_pixel(rgb, pf, out);
    }
}

#[inline]
fn write_tpixel_vec(rgb: [u8; 3], pf: PixelFormat, use_3byte: bool, out: &mut Vec<u8>) {
    if use_3byte {
        out.extend_from_slice(&rgb);
    } else {
        write_wire_pixel_vec(rgb, pf, out);
    }
}

fn write_tight_compact_len(len: usize, out: &mut BytesMut) -> Result<(), RfbError> {
    if len > 0x003F_FFFF {
        return Err(RfbError::LimitExceeded {
            context: "Tight.compact_length",
            actual: len,
            limit: 0x003F_FFFF,
        });
    }
    #[allow(clippy::cast_possible_truncation)]
    let mut b0 = (len & 0x7F) as u8;
    if len <= 0x7F {
        out.put_u8(b0);
        return Ok(());
    }
    b0 |= 0x80;
    out.put_u8(b0);
    #[allow(clippy::cast_possible_truncation)]
    let mut b1 = ((len >> 7) & 0x7F) as u8;
    if len <= 0x3FFF {
        out.put_u8(b1);
        return Ok(());
    }
    b1 |= 0x80;
    out.put_u8(b1);
    #[allow(clippy::cast_possible_truncation)]
    out.put_u8(((len >> 14) & 0xFF) as u8);
    Ok(())
}

fn deflate_sync(comp: &mut Compress, input: &[u8]) -> Result<Vec<u8>, RfbError> {
    let mut out = Vec::with_capacity(input.len() / 2 + 64);
    let mut in_pos = 0usize;
    let mut chunk = [0u8; 16 * 1024];

    loop {
        let before_in = comp.total_in();
        let before_out = comp.total_out();
        let status = comp
            .compress(&input[in_pos..], &mut chunk, FlushCompress::Sync)
            .map_err(|e| RfbError::ProtocolViolation(format!("zlib compress failed: {e}")))?;
        let consumed = usize::try_from(comp.total_in() - before_in).unwrap_or(0);
        let produced = usize::try_from(comp.total_out() - before_out).unwrap_or(0);
        in_pos = in_pos.saturating_add(consumed);
        if produced > 0 {
            out.extend_from_slice(&chunk[..produced]);
        }
        if matches!(status, Status::StreamEnd) || (in_pos >= input.len() && produced < chunk.len())
        {
            break;
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rfb_decode::Dispatcher;
    use rfb_framebuffer::FullFramePixelBuffer;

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

            let mut wire = BytesMut::new();
            let rects = encoder.encode_framebuffer_update(
                w,
                h,
                OutputPixelOrder::Rgba8,
                &frame,
                &[],
                &[Rect::new(0, 0, w, h)],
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
            dispatcher.dispatch(hdr, &mut slice, fb).await?;
        }
        assert_eq!(slice.len(), 0, "unread bytes after update");
        Ok(count)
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
                let mut wire = BytesMut::new();
                encoder.encode_framebuffer_update(
                    w,
                    h,
                    OutputPixelOrder::Rgba8,
                    &frame,
                    &[],
                    &[Rect::new(0, 0, w, h)],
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

            let mut wire = BytesMut::new();
            let full = [Rect::new(0, 0, w, h)];
            let order = OutputPixelOrder::Rgba8;
            encoder.encode_framebuffer_update(w, h, order, &before, &[], &full, &mut wire)?;
            apply_update(&wire, &mut dispatcher, &mut fb).await?;

            wire.clear();
            let sent =
                encoder.encode_framebuffer_update(w, h, order, &after, &[mv], &[], &mut wire)?;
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
