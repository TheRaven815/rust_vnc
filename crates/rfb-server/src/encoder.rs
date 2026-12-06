//! Pure-Rust RFB server encoders (`CopyRect`, `Raw`, `Hextile`, `ZRLE`, `Tight`) and
//! 64x64 tile-based frame diffing (`P6.4`).
//!
//! Every client owns an independent [`ClientEncoderState`] tracking its negotiated `PixelFormat`,
//! encoding priority, persistent `flate2::Compress` streams (`ZRLE` and `Tight`), compression
//! level, `ContinuousUpdates`, and pseudo-encoding capabilities.

use bytes::{BufMut, BytesMut};
use flate2::{Compress, Compression, FlushCompress, Status};
use rfb_core::{Encoding, EncodingId, PixelFormat, PseudoEncoding, Rect, RectHeader, RfbError};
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
    /// Viewer supports `ExtendedClipboard`.
    pub supports_extended_clipboard: bool,
    /// Viewer supports `XVP (-309)`.
    pub supports_xvp: bool,
    /// Viewer supports `TextChat (-239 / 11)`.
    pub supports_text_chat: bool,
    /// Viewer supports `FileTransfer (7)`.
    pub supports_file_transfer: bool,
    /// Whether initial capability pseudo-rectangles have already been announced to the viewer.
    pub capabilities_announced: bool,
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
            supports_extended_clipboard: false,
            supports_xvp: false,
            supports_text_chat: false,
            supports_file_transfer: false,
            capabilities_announced: false,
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
                            let c = Compression::new(u32::from(clamped));
                            self.zrle_comp = Compress::new(c, true);
                            for tc in &mut self.tight_comps {
                                *tc = Compress::new(c, true);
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
    ///
    /// Automatically prepends capability announcement pseudo-rectangles (`Fence`,
    /// `ContinuousUpdates`, `QemuExtendedKeyEvent`) on the very first update.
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

        // 1. Announce server-supported P3 extensions once on first FramebufferUpdate.
        if !self.capabilities_announced {
            self.capabilities_announced = true;
            if self.supports_fence {
                write_pseudo_header(
                    Rect::new(0, 0, 0, 0),
                    PseudoEncoding::Fence,
                    &mut rect_payloads,
                );
                rect_count += 1;
            }
            if self.supports_continuous_updates {
                write_pseudo_header(
                    Rect::new(0, 0, 0, 0),
                    PseudoEncoding::ContinuousUpdates,
                    &mut rect_payloads,
                );
                rect_count += 1;
            }
            if self.supports_qemu_extended_keys {
                write_pseudo_header(
                    Rect::new(0, 0, 0, 0),
                    PseudoEncoding::QemuExtendedKeyEvent,
                    &mut rect_payloads,
                );
                rect_count += 1;
            }
        }

        // 2. Emit CopyRect rectangles for hardware DXGI MoveRects when supported by client.
        if self.supports_copyrect {
            for mv in move_rects {
                if mv.dst.is_empty() || mv.dst.validate_bounds(width, height).is_err() {
                    continue;
                }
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
        for &raw_rect in dirty_rects {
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

    #[test]
    fn tile_differ_detects_only_changed_tiles() {
        let mut differ = TileDiffer::new();
        let mut f1 = vec![0u8; 128 * 128 * 4];
        let initial = differ.diff(128, 128, &f1);
        assert_eq!(initial, vec![Rect::new(0, 0, 128, 128)]);
        assert!(differ.diff(128, 128, &f1).is_empty());

        // Mutate a single pixel in bottom-right 64x64 tile (x=80, y=90).
        let off = (90 * 128 + 80) * 4;
        f1[off] = 255;
        let dirty = differ.diff(128, 128, &f1);
        assert_eq!(dirty, vec![Rect::new(64, 64, 64, 64)]);
    }
}
