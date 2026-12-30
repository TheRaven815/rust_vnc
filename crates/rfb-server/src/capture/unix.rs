//! X11 (`x11rb` XShm/GetImage) and macOS (`screencapture` + `CoreGraphics` geometry) capture
//! adapters. Wayland uses a paired `xdg-desktop-portal` + `PipeWire` session instead.

#![allow(unsafe_code)]

#[cfg(target_os = "macos")]
use std::process::Command;

#[cfg(target_os = "macos")]
use rfb_core::Rect;
use rfb_framebuffer::OutputPixelOrder;

use crate::capture::{
    CaptureBackendKind, CapturedFrame, MonitorInfo, ScreenCapturer, SharedScreens,
};
#[cfg(target_os = "macos")]
use crate::encoder::TileDiffer;
use crate::error::ServerError;

/// Screen capturer for Linux X11 (`x11rb` XShm/GetImage) and macOS.
#[derive(Debug)]
pub struct UnixScreenCapturer {
    #[cfg(target_os = "linux")]
    inner: crate::capture::x11::X11Capturer,
    #[cfg(target_os = "macos")]
    size: (u16, u16),
    #[cfg(target_os = "macos")]
    differ: TileDiffer,
}

impl UnixScreenCapturer {
    /// Initializes native X11 capture on Linux or verifies `screencapture` on macOS.
    pub fn new() -> Result<Self, ServerError> {
        #[cfg(target_os = "linux")]
        {
            if crate::wayland::is_session() {
                return Err(ServerError::Capture(
                    "Wayland requires a desktop portal session".into(),
                ));
            }
            if std::env::var_os("DISPLAY").is_none_or(|d| d.is_empty()) {
                return Err(ServerError::Capture(
                    "no X11 display found (DISPLAY is not set)".to_owned(),
                ));
            }
            let inner = crate::capture::x11::X11Capturer::new()?;
            Ok(Self { inner })
        }
        #[cfg(target_os = "macos")]
        {
            let has_tool = Command::new("which")
                .arg("screencapture")
                .output()
                .is_ok_and(|o| o.status.success());
            if !has_tool {
                return Err(ServerError::Capture(
                    "`screencapture` was not found".to_owned(),
                ));
            }
            let size = macos_main_display_size();
            tracing::info!(
                target: "RfbServerCapture",
                width = size.0,
                height = size.1,
                "Initialized macOS screen capturer"
            );
            Ok(Self {
                size,
                differ: TileDiffer::new(),
            })
        }
    }

    #[cfg(target_os = "macos")]
    fn capture_macos_image() -> Result<(u16, u16, Vec<u8>), ServerError> {
        let failed = |detail: &dyn std::fmt::Display| {
            ServerError::Capture(format!(
                "`screencapture` could not capture the screen: {detail}"
            ))
        };
        // Create an unpredictable 0600 temp file atomically (prevents symlink/TOCTOU attacks).
        let tmp = tempfile::Builder::new()
            .prefix("rustvnc_mac_cap_")
            .suffix(".jpg")
            .tempfile()
            .map_err(|err| failed(&err))?;
        let status = Command::new("screencapture")
            .args(["-x", "-t", "jpg"])
            .arg(tmp.path())
            .status()
            .map_err(|err| failed(&err))?;
        if !status.success() {
            return Err(failed(&status));
        }
        let bytes = std::fs::read(tmp.path()).map_err(|err| failed(&err))?;
        crate::privacy::decode_privacy_jpeg_rgba(&bytes).map_err(|err| failed(&err))
    }
}

impl ScreenCapturer for UnixScreenCapturer {
    fn backend_kind(&self) -> CaptureBackendKind {
        #[cfg(target_os = "linux")]
        {
            self.inner.backend_kind()
        }
        #[cfg(target_os = "macos")]
        {
            CaptureBackendKind::MacOsScreencapture
        }
    }

    fn dimensions(&self) -> (u16, u16) {
        #[cfg(target_os = "linux")]
        {
            self.inner.dimensions()
        }
        #[cfg(target_os = "macos")]
        {
            self.size
        }
    }

    fn pixel_order(&self) -> OutputPixelOrder {
        #[cfg(target_os = "linux")]
        {
            self.inner.pixel_order()
        }
        #[cfg(target_os = "macos")]
        {
            OutputPixelOrder::Rgba8
        }
    }

    fn monitors(&self) -> Vec<MonitorInfo> {
        #[cfg(target_os = "linux")]
        {
            self.inner.monitors()
        }
        #[cfg(target_os = "macos")]
        {
            vec![MonitorInfo {
                id: 1,
                name: "Main Display".to_owned(),
                x: 0,
                y: 0,
                width: self.size.0,
                height: self.size.1,
                primary: true,
            }]
        }
    }

    fn select_screens(&mut self, screens: SharedScreens) -> Result<(), ServerError> {
        #[cfg(target_os = "linux")]
        {
            self.inner.select_screens(screens)
        }
        #[cfg(target_os = "macos")]
        {
            if !matches!(screens, SharedScreens::Default | SharedScreens::Monitor(0)) {
                return Err(ServerError::Capture(
                    "only the main display can be shared on macOS".to_owned(),
                ));
            }
            Ok(())
        }
    }

    fn capture_frame(&mut self, force_full: bool) -> Result<Option<CapturedFrame>, ServerError> {
        #[cfg(target_os = "linux")]
        {
            self.inner.capture_frame(force_full)
        }
        #[cfg(target_os = "macos")]
        {
            let (width, height, pixels) = Self::capture_macos_image()?;
            self.size = (width, height);
            let mut dirty_rects = self.differ.diff(width, height, &pixels);
            if force_full {
                dirty_rects = vec![Rect::new(0, 0, width, height)];
            }
            if dirty_rects.is_empty() {
                return Ok(None);
            }
            Ok(Some(CapturedFrame {
                width,
                height,
                origin: (0, 0),
                screens: std::sync::Arc::default(),
                order: OutputPixelOrder::Rgba8,
                pixels: pixels.into(),
                move_rects: Vec::new(),
                dirty_rects,
                jpeg_tiles: crate::encoder::JpegTiles::default(),
            }))
        }
    }
}

#[cfg(target_os = "macos")]
fn macos_main_display_size() -> (u16, u16) {
    #[link(name = "CoreGraphics", kind = "framework")]
    unsafe extern "C" {
        fn CGMainDisplayID() -> u32;
        fn CGDisplayPixelsWide(display: u32) -> usize;
        fn CGDisplayPixelsHigh(display: u32) -> usize;
    }
    // SAFETY: CoreGraphics display dimension queries have no pointer preconditions.
    unsafe {
        let id = CGMainDisplayID();
        let w = u16::try_from(CGDisplayPixelsWide(id)).unwrap_or(0);
        let h = u16::try_from(CGDisplayPixelsHigh(id)).unwrap_or(0);
        (w, h)
    }
}
