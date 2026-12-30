//! Cross-platform screen capture abstraction:
//! - **Windows:** Hardware-accelerated DXGI Desktop Duplication (`dirty_rects` + `move_rects` for
//!   `CopyRect`) with automatic Win32 GDI `BitBlt` fallback (`EnumDisplayMonitors` multi-monitor)
//! - **Linux:** Wayland (`xdg-desktop-portal` + `PipeWire`) / X11 (`XShm`/`GetImage`)
//! - **macOS:** the `screencapture` tool
//! - **Synthetic:** Deterministic offscreen test capturer for CI & headless benchmarks

#[cfg(any(windows, test))]
#[cfg_attr(not(windows), allow(dead_code))]
mod combined;
#[cfg(any(windows, test))]
mod pool;
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub mod unix;
#[cfg(windows)]
pub mod windows;
#[cfg(target_os = "linux")]
mod x11;

use std::sync::Arc;

use rfb_core::Rect;
use rfb_framebuffer::OutputPixelOrder;
use serde::{Deserialize, Serialize};

use crate::encoder::{JpegTiles, MoveRect, TileDiffer};
use crate::error::ServerError;
use crate::input::ScreenArea;

/// Active screen capture backend implementation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CaptureBackendKind {
    /// Windows DXGI Desktop Duplication API (hardware dirty rects + move rects).
    WindowsDxgi,
    /// Windows GDI `BitBlt`/`GetDIBits` fallback (lock screen / RDP / virtual display).
    WindowsGdi,
    /// Linux Wayland `xdg-desktop-portal` + `PipeWire`.
    LinuxPipeWire,
    /// Linux X11.
    LinuxX11,
    /// macOS `screencapture` tool.
    MacOsScreencapture,
    /// Deterministic in-memory test framebuffer.
    Synthetic,
}

/// Which part of the desktop viewers see.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum SharedScreens {
    /// The primary monitor on Windows, everything on X11 and the monitor picked in the system
    /// dialog on Wayland.
    #[default]
    Default,
    /// One monitor, by its position in [`list_monitors`].
    Monitor(usize),
    /// All monitors side by side.
    All,
}

impl std::str::FromStr for SharedScreens {
    type Err = String;

    /// Reads `default`, `all` or the number of a monitor.
    fn from_str(raw: &str) -> Result<Self, String> {
        match raw {
            "default" => Ok(Self::Default),
            "all" => Ok(Self::All),
            _ => raw
                .parse()
                .map(Self::Monitor)
                .map_err(|_| "expected default, all or the number of a monitor".to_owned()),
        }
    }
}

/// Physical or virtual monitor descriptor mapped to RFB `ExtendedDesktopSize` (`Screen`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MonitorInfo {
    /// Stable monitor identifier (`ExtendedDesktopSize` screen id).
    pub id: u32,
    /// Friendly display name (e.g. `"\\\\.\\DISPLAY1"`).
    pub name: String,
    /// Virtual desktop X offset (may be negative on left-extended monitors; normalized on wire).
    pub x: i32,
    /// Virtual desktop Y offset.
    pub y: i32,
    /// Monitor width in physical pixels.
    pub width: u16,
    /// Monitor height in physical pixels.
    pub height: u16,
    /// Whether this monitor is the primary OS display.
    pub primary: bool,
}

/// Host mouse cursor bitmap captured separately from the desktop image (e.g. Windows DXGI).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CapturedCursor {
    /// Cursor image width in pixels.
    pub width: u16,
    /// Cursor image height in pixels.
    pub height: u16,
    /// Hotspot X offset inside the cursor bitmap.
    pub hotspot_x: u16,
    /// Hotspot Y offset inside the cursor bitmap.
    pub hotspot_y: u16,
    /// Premultiplied RGBA8 pixel buffer (`width * height * 4` bytes).
    pub rgba_premultiplied: Vec<u8>,
}

/// Single captured desktop frame with pixel data and damage metadata.
#[derive(Debug)]
pub struct CapturedFrame {
    /// Frame width in pixels.
    pub width: u16,
    /// Frame height in pixels.
    pub height: u16,
    /// Position of the top-left pixel on the host's virtual desktop.
    pub origin: (i32, i32),
    /// Where each monitor is in this frame. Empty if it shows only one.
    pub screens: Arc<[Rect]>,
    /// Byte order of `pixels` (`Bgra8` on Windows DXGI/GDI, `Rgba8` on synthetic).
    pub order: OutputPixelOrder,
    /// Tightly-packed 32-bit pixels (`width * height * 4` bytes, row-major).
    ///
    /// Shared, so that a capturer can use the buffer again once nobody reads it anymore.
    pub pixels: Arc<Vec<u8>>,
    /// Regions moved without redrawing (emitted as RFB `CopyRect` before `dirty_rects`).
    pub move_rects: Vec<MoveRect>,
    /// Damaged regions to encode and transmit to viewers.
    pub dirty_rects: Vec<Rect>,
    /// JPEG images of parts of this frame, compressed once for all viewers.
    pub jpeg_tiles: JpegTiles,
}

impl CapturedFrame {
    /// The part of the desktop this frame shows.
    #[must_use]
    pub const fn area(&self) -> ScreenArea {
        ScreenArea {
            x: self.origin.0,
            y: self.origin.1,
            width: self.width,
            height: self.height,
        }
    }
}

/// Platform-independent screen capture trait consumed by [`crate::RfbServer`].
pub trait ScreenCapturer: Send {
    /// Suspend push-based video sources while no viewers are connected.
    fn set_active(&mut self, _active: bool) {}

    /// A revocable capture grant must stop the listener even when no viewer is connected.
    fn session_cancel(&self) -> Option<tokio_util::sync::CancellationToken> {
        None
    }

    /// Returns the active capture backend kind.
    fn backend_kind(&self) -> CaptureBackendKind;

    /// Returns the current framebuffer `(width, height)` in pixels.
    fn dimensions(&self) -> (u16, u16);

    /// Returns the native pixel byte order produced by this capturer.
    fn pixel_order(&self) -> OutputPixelOrder;

    /// Returns the enumerated list of attached displays (`MonitorSelect` / `ExtendedDesktopSize`).
    fn monitors(&self) -> Vec<MonitorInfo>;

    /// Chooses what the next frames show.
    fn select_screens(&mut self, screens: SharedScreens) -> Result<(), ServerError>;

    /// Captures the latest screen state. Returns `Ok(None)` when no pixels changed since the
    /// previous capture; returns `Ok(Some(frame))` when new damage or moves are available.
    /// When `force_full` is `true`, always returns a full-screen dirty frame.
    fn capture_frame(&mut self, force_full: bool) -> Result<Option<CapturedFrame>, ServerError>;

    /// Returns the most recently updated hardware cursor shape if it changed since the previous
    /// call. Backends that already embed the cursor in frames return `None`.
    fn take_cursor_shape(&mut self) -> Option<CapturedCursor> {
        None
    }
}

/// Prepares this process for capturing the screen. Call once at startup, before any window opens.
pub fn prepare_process() {
    #[cfg(windows)]
    windows::enable_dpi_awareness();
}

/// Lists the monitors that can be shared on their own, the primary one first. Empty where the
/// system asks the user instead (Wayland) or without a screen.
#[must_use]
pub fn list_monitors() -> Vec<MonitorInfo> {
    #[cfg(windows)]
    {
        windows::enumerate_windows_monitors()
    }
    #[cfg(target_os = "linux")]
    {
        if crate::wayland::is_session() {
            return Vec::new();
        }
        x11::list_monitors()
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    {
        Vec::new()
    }
}

/// Creates the best available platform [`ScreenCapturer`] for the current OS.
///
/// On Windows, tries hardware DXGI Desktop Duplication first and automatically falls back to
/// Win32 GDI `BitBlt` if DXGI is unavailable (e.g. headless/RDP/Winlogon session).
/// On Wayland use [`crate::RfbServer::start_with_approver`] to request a paired portal session.
pub fn create_default_capturer() -> Result<Box<dyn ScreenCapturer>, ServerError> {
    #[cfg(windows)]
    {
        Ok(Box::new(windows::WindowsScreenCapturer::new()?))
    }
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    {
        Ok(Box::new(unix::UnixScreenCapturer::new()?))
    }
    #[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
    {
        Err(ServerError::Capture(
            "screen capture is not supported on this operating system".to_owned(),
        ))
    }
}

/// Deterministic in-memory test capturer with animated dirty rects & optional `CopyRect` moves.
#[derive(Debug)]
pub struct SyntheticCapturer {
    kind: CaptureBackendKind,
    width: u16,
    height: u16,
    pixels: Vec<u8>,
    frame_seq: u64,
    differ: TileDiffer,
    animate: bool,
}

impl SyntheticCapturer {
    /// Creates a new `width x height` synthetic RGBA8 capturer.
    #[must_use]
    pub fn new(width: u16, height: u16) -> Self {
        Self::with_kind(width, height, CaptureBackendKind::Synthetic)
    }

    /// Creates a synthetic capturer reporting a specific [`CaptureBackendKind`].
    #[must_use]
    pub fn with_kind(width: u16, height: u16, kind: CaptureBackendKind) -> Self {
        let mut pixels = vec![0u8; usize::from(width) * usize::from(height) * 4];
        fill_pattern(&mut pixels, width, height, 0);
        Self {
            kind,
            width,
            height,
            pixels,
            frame_seq: 0,
            differ: TileDiffer::new(),
            animate: false,
        }
    }

    /// Enables a moving accent rectangle on every capture tick to test incremental updates.
    #[must_use]
    pub const fn with_animation(mut self, animate: bool) -> Self {
        self.animate = animate;
        self
    }

    /// Directly paints a solid RGBA rectangle into the synthetic framebuffer (for tests).
    pub fn paint_rect(&mut self, rect: Rect, rgba: [u8; 4]) {
        let stride = usize::from(self.width) * 4;
        for dy in 0..usize::from(rect.height) {
            let y = usize::from(rect.y) + dy;
            if y >= usize::from(self.height) {
                break;
            }
            for dx in 0..usize::from(rect.width) {
                let x = usize::from(rect.x) + dx;
                if x >= usize::from(self.width) {
                    break;
                }
                let off = y * stride + x * 4;
                self.pixels[off..off + 4].copy_from_slice(&rgba);
            }
        }
    }
}

impl ScreenCapturer for SyntheticCapturer {
    fn backend_kind(&self) -> CaptureBackendKind {
        self.kind
    }

    fn dimensions(&self) -> (u16, u16) {
        (self.width, self.height)
    }

    fn pixel_order(&self) -> OutputPixelOrder {
        OutputPixelOrder::Rgba8
    }

    fn monitors(&self) -> Vec<MonitorInfo> {
        vec![MonitorInfo {
            id: 1,
            name: "Synthetic-Display-1".to_owned(),
            x: 0,
            y: 0,
            width: self.width,
            height: self.height,
            primary: true,
        }]
    }

    fn select_screens(&mut self, _screens: SharedScreens) -> Result<(), ServerError> {
        Ok(())
    }

    fn capture_frame(&mut self, force_full: bool) -> Result<Option<CapturedFrame>, ServerError> {
        self.frame_seq = self.frame_seq.wrapping_add(1);
        if self.animate {
            let box_w = 32u16.min(self.width);
            let box_h = 32u16.min(self.height);
            let max_x = self.width.saturating_sub(box_w).max(1);
            #[allow(clippy::cast_possible_truncation)]
            let x = ((self.frame_seq * 16) % u64::from(max_x)) as u16;
            self.paint_rect(Rect::new(x, 0, box_w, box_h), [56, 189, 248, 255]);
        }

        let dirty = if force_full {
            let _ = self.differ.diff(self.width, self.height, &self.pixels);
            vec![Rect::new(0, 0, self.width, self.height)]
        } else {
            self.differ.diff(self.width, self.height, &self.pixels)
        };

        if dirty.is_empty() {
            return Ok(None);
        }

        Ok(Some(CapturedFrame {
            width: self.width,
            height: self.height,
            origin: (0, 0),
            screens: Arc::default(),
            order: OutputPixelOrder::Rgba8,
            pixels: self.pixels.clone().into(),
            move_rects: Vec::new(),
            dirty_rects: dirty,
            jpeg_tiles: JpegTiles::default(),
        }))
    }
}

fn fill_pattern(buf: &mut [u8], width: u16, height: u16, seed: u8) {
    for y in 0..usize::from(height) {
        for x in 0..usize::from(width) {
            let off = (y * usize::from(width) + x) * 4;
            #[allow(clippy::cast_possible_truncation)]
            {
                buf[off] = ((x / 4) as u8).wrapping_add(seed);
                buf[off + 1] = ((y / 4) as u8).wrapping_add(24);
                buf[off + 2] = 48;
                buf[off + 3] = 255;
            }
        }
    }
}
