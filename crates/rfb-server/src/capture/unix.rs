//! X11 and macOS capture adapters. Wayland requires a shared portal grant.

use std::process::Command;

use rfb_core::Rect;
use rfb_framebuffer::OutputPixelOrder;

use crate::capture::{CaptureBackendKind, CapturedFrame, MonitorInfo, ScreenCapturer};
use crate::encoder::TileDiffer;
use crate::error::ServerError;

/// Screen capturer for X11 and macOS.
#[derive(Debug)]
pub struct UnixScreenCapturer {
    tool: UnixCaptureTool,
    /// Size of the last image, `(0, 0)` before the first one.
    size: (u16, u16),
    differ: TileDiffer,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(dead_code)]
enum UnixCaptureTool {
    /// X11 `import -window root ppm:-` (`ImageMagick`).
    X11Import,
    /// macOS `screencapture -x -t jpg` (works without native `ObjC` FFI).
    MacOsScreencapture,
}

impl UnixScreenCapturer {
    /// Checks that the screen can be captured on this desktop.
    pub fn new() -> Result<Self, ServerError> {
        #[cfg(target_os = "linux")]
        if crate::wayland::is_session() {
            return Err(ServerError::Capture(
                "Wayland requires a desktop portal session".into(),
            ));
        }
        let tool = find_tool(
            std::env::var_os("DISPLAY").is_some_and(|display| !display.is_empty()),
            command_exists,
        )?;
        tracing::info!(target: "RfbServerCapture", ?tool, "Initialized Unix screen capturer");
        Ok(Self {
            tool,
            size: (0, 0),
            differ: TileDiffer::new(),
        })
    }

    fn capture_image(&self) -> Result<(u16, u16, Vec<u8>), ServerError> {
        let failed = |tool: &str, detail: &dyn std::fmt::Display| {
            ServerError::Capture(format!("`{tool}` could not capture the screen: {detail}"))
        };
        match self.tool {
            UnixCaptureTool::X11Import => {
                let out = Command::new("import")
                    .args(["-window", "root", "ppm:-"])
                    .output()
                    .map_err(|err| failed("import", &err))?;
                if !out.status.success() {
                    let detail = String::from_utf8_lossy(&out.stderr);
                    return Err(failed("import", &detail.trim()));
                }
                parse_p6_ppm_to_rgba(&out.stdout)
                    .ok_or_else(|| failed("import", &"unexpected image format"))
            }
            UnixCaptureTool::MacOsScreencapture => {
                let tmp = std::env::temp_dir()
                    .join(format!("rustvnc_mac_cap_{}.jpg", std::process::id()));
                let status = Command::new("screencapture")
                    .args(["-x", "-t", "jpg"])
                    .arg(&tmp)
                    .status()
                    .map_err(|err| failed("screencapture", &err))?;
                if !status.success() {
                    return Err(failed("screencapture", &status));
                }
                let bytes = std::fs::read(&tmp).map_err(|err| failed("screencapture", &err))?;
                let _ = std::fs::remove_file(&tmp);
                crate::privacy::decode_privacy_jpeg_rgba(&bytes)
                    .map_err(|err| failed("screencapture", &err))
            }
        }
    }
}

impl ScreenCapturer for UnixScreenCapturer {
    fn backend_kind(&self) -> CaptureBackendKind {
        match self.tool {
            UnixCaptureTool::X11Import => CaptureBackendKind::LinuxX11,
            UnixCaptureTool::MacOsScreencapture => CaptureBackendKind::MacOsScreenCaptureKit,
        }
    }

    fn dimensions(&self) -> (u16, u16) {
        self.size
    }

    fn pixel_order(&self) -> OutputPixelOrder {
        OutputPixelOrder::Rgba8
    }

    fn monitors(&self) -> Vec<MonitorInfo> {
        vec![MonitorInfo {
            id: 1,
            name: "Desktop".to_owned(),
            x: 0,
            y: 0,
            width: self.size.0,
            height: self.size.1,
            primary: true,
        }]
    }

    fn select_monitor(&mut self, index: Option<usize>) -> Result<(), ServerError> {
        if index.is_some_and(|i| i != 0) {
            return Err(ServerError::Capture(
                "only the whole desktop can be shared here".to_owned(),
            ));
        }
        Ok(())
    }

    fn capture_frame(&mut self, force_full: bool) -> Result<Option<CapturedFrame>, ServerError> {
        let (width, height, pixels) = self.capture_image()?;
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
            order: OutputPixelOrder::Rgba8,
            pixels,
            move_rects: Vec::new(),
            dirty_rects,
        }))
    }
}

/// Picks the capture program. Without one the server must not start: viewers would see a made-up
/// picture instead of the desktop.
fn find_tool(
    has_display: bool,
    exists: impl Fn(&str) -> bool,
) -> Result<UnixCaptureTool, ServerError> {
    if cfg!(target_os = "macos") {
        return exists("screencapture")
            .then_some(UnixCaptureTool::MacOsScreencapture)
            .ok_or_else(|| ServerError::Capture("`screencapture` was not found".to_owned()));
    }
    if !has_display {
        return Err(ServerError::Capture(
            "no X11 display found (DISPLAY is not set)".to_owned(),
        ));
    }
    if !exists("import") {
        return Err(ServerError::Capture(
            "X11 capture needs the `import` program from ImageMagick".to_owned(),
        ));
    }
    Ok(UnixCaptureTool::X11Import)
}

fn command_exists(bin: &str) -> bool {
    Command::new("which")
        .arg(bin)
        .output()
        .is_ok_and(|o| o.status.success())
}

/// Parses a binary `P6` Netpbm PPM image into `(width, height, rgba8)`.
pub(crate) fn parse_p6_ppm_to_rgba(data: &[u8]) -> Option<(u16, u16, Vec<u8>)> {
    if !data.starts_with(b"P6") {
        return None;
    }
    let mut pos = 2usize;
    let mut tokens = Vec::with_capacity(3);
    while tokens.len() < 3 && pos < data.len() {
        while pos < data.len() && data[pos].is_ascii_whitespace() {
            pos += 1;
        }
        if pos < data.len() && data[pos] == b'#' {
            while pos < data.len() && data[pos] != b'\n' {
                pos += 1;
            }
            continue;
        }
        let start = pos;
        while pos < data.len() && !data[pos].is_ascii_whitespace() {
            pos += 1;
        }
        if start < pos {
            tokens.push(std::str::from_utf8(&data[start..pos]).ok()?);
        }
    }
    if tokens.len() != 3 || pos >= data.len() {
        return None;
    }
    // Skip single whitespace delimiter after maxval
    pos += 1;
    let w = tokens[0].parse::<u16>().ok()?;
    let h = tokens[1].parse::<u16>().ok()?;
    let maxval = tokens[2].parse::<u16>().ok()?;
    if maxval != 255 || w == 0 || h == 0 {
        return None;
    }
    let pixel_count = usize::from(w) * usize::from(h);
    let rgb = data.get(pos..pos + pixel_count * 3)?;
    let mut rgba = Vec::with_capacity(pixel_count * 4);
    let (pixels, _) = rgb.as_chunks::<3>();
    for px in pixels {
        rgba.extend_from_slice(&[px[0], px[1], px[2], 255]);
    }
    Some((w, h, rgba))
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;

    #[test]
    fn missing_display_or_tool_is_an_error() {
        assert!(find_tool(false, |_| true).is_err());
        assert!(find_tool(true, |_| false).is_err());
        assert_eq!(
            find_tool(true, |bin| bin == "import").ok(),
            Some(UnixCaptureTool::X11Import)
        );
    }
}
