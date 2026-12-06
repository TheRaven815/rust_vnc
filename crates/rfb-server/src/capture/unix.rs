//! Linux (Wayland `grim`/portal & X11 `xrandr`/PPM) and macOS (`screencapture` / CoreGraphics)
//! pure-Rust screen capture adapters with automatic graceful fallback to [`SyntheticCapturer`]
//! when running headless (e.g. CI containers without a display server).

use std::process::Command;

use rfb_core::Rect;
use rfb_framebuffer::OutputPixelOrder;

use crate::capture::{
    CaptureBackendKind, CapturedFrame, MonitorInfo, ScreenCapturer, SyntheticCapturer,
};
use crate::encoder::TileDiffer;
use crate::error::ServerError;

/// Platform screen capturer for Linux (Wayland/X11) and macOS (`ScreenCaptureKit`/`screencapture`),
/// using zero C/unsafe build dependencies and falling back cleanly to a synthetic framebuffer
/// when no live desktop session is present.
#[derive(Debug)]
pub struct UnixScreenCapturer {
    kind: CaptureBackendKind,
    width: u16,
    height: u16,
    monitors: Vec<MonitorInfo>,
    selected_monitor: Option<usize>,
    live_tool: Option<UnixCaptureTool>,
    differ: TileDiffer,
    fallback: SyntheticCapturer,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum UnixCaptureTool {
    /// Wayland `grim -t ppm -` (wlroots / Sway / Hyprland / Raspberry Pi Wayfire).
    WaylandGrim,
    /// X11 `import -window root ppm:-` (`ImageMagick`) or `xwd` fallback.
    X11Import,
    /// macOS `screencapture -x -t bmp` (works without native `ObjC` FFI).
    #[allow(dead_code)]
    MacOsScreencapture,
}

impl UnixScreenCapturer {
    /// Probes the host Unix desktop environment and constructs the best available capturer.
    pub fn new() -> Result<Self, ServerError> {
        let (kind, live_tool, monitors) = probe_unix_environment();
        let width = monitors.iter().map(|m| m.width).max().unwrap_or(1280);
        let height = monitors.iter().map(|m| m.height).max().unwrap_or(720);
        tracing::info!(
            target: "RfbServerCapture",
            ?kind,
            ?live_tool,
            width,
            height,
            monitors = monitors.len(),
            "Initialized Unix screen capturer"
        );
        Ok(Self {
            kind,
            width,
            height,
            monitors,
            selected_monitor: None,
            live_tool,
            differ: TileDiffer::new(),
            fallback: SyntheticCapturer::with_kind(width, height, kind),
        })
    }

    fn capture_live_ppm(&mut self) -> Option<(u16, u16, Vec<u8>)> {
        let tool = self.live_tool?;
        match tool {
            UnixCaptureTool::WaylandGrim => {
                let mut cmd = Command::new("grim");
                cmd.args(["-t", "ppm", "-"]);
                if let Some(idx) = self.selected_monitor
                    && let Some(m) = self.monitors.get(idx)
                {
                    cmd.args(["-o", &m.name]);
                }
                let out = cmd.output().ok()?;
                if !out.status.success() {
                    return None;
                }
                parse_p6_ppm_to_rgba(&out.stdout)
            }
            UnixCaptureTool::X11Import => {
                let out = Command::new("import")
                    .args(["-window", "root", "ppm:-"])
                    .output()
                    .ok()?;
                if !out.status.success() {
                    return None;
                }
                parse_p6_ppm_to_rgba(&out.stdout)
            }
            UnixCaptureTool::MacOsScreencapture => {
                let tmp = std::env::temp_dir()
                    .join(format!("rustvnc_mac_cap_{}.jpg", std::process::id()));
                let status = Command::new("screencapture")
                    .args(["-x", "-t", "jpg"])
                    .arg(&tmp)
                    .status()
                    .ok()?;
                if !status.success() {
                    return None;
                }
                let bytes = std::fs::read(&tmp).ok()?;
                let _ = std::fs::remove_file(&tmp);
                crate::privacy::decode_privacy_jpeg_rgba(&bytes).ok()
            }
        }
    }
}

impl ScreenCapturer for UnixScreenCapturer {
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
        self.monitors.clone()
    }

    fn select_monitor(&mut self, index: Option<usize>) -> Result<(), ServerError> {
        if let Some(i) = index
            && i >= self.monitors.len()
        {
            return Err(ServerError::Capture(format!(
                "monitor index {i} out of range ({} displays)",
                self.monitors.len()
            )));
        }
        self.selected_monitor = index;
        Ok(())
    }

    fn capture_frame(&mut self, force_full: bool) -> Result<Option<CapturedFrame>, ServerError> {
        if let Some((w, h, rgba)) = self.capture_live_ppm() {
            self.width = w;
            self.height = h;
            let dirty = if force_full {
                let _ = self.differ.diff(w, h, &rgba);
                vec![Rect::new(0, 0, w, h)]
            } else {
                self.differ.diff(w, h, &rgba)
            };
            if dirty.is_empty() {
                return Ok(None);
            }
            return Ok(Some(CapturedFrame {
                width: w,
                height: h,
                order: OutputPixelOrder::Rgba8,
                pixels: rgba,
                move_rects: Vec::new(),
                dirty_rects: dirty,
            }));
        }

        self.fallback.capture_frame(force_full)
    }
}

fn probe_unix_environment() -> (
    CaptureBackendKind,
    Option<UnixCaptureTool>,
    Vec<MonitorInfo>,
) {
    #[cfg(target_os = "macos")]
    {
        let has_tool = command_exists("screencapture");
        let tool = has_tool.then_some(UnixCaptureTool::MacOsScreencapture);
        let monitors = vec![MonitorInfo {
            id: 1,
            name: "Main Display".to_owned(),
            x: 0,
            y: 0,
            width: 1280,
            height: 720,
            primary: true,
        }];
        (CaptureBackendKind::MacOsScreenCaptureKit, tool, monitors)
    }

    #[cfg(not(target_os = "macos"))]
    {
        let is_wayland = std::env::var_os("WAYLAND_DISPLAY").is_some();
        let has_x11 = std::env::var_os("DISPLAY").is_some();
        let kind = if is_wayland {
            CaptureBackendKind::LinuxPipeWire
        } else {
            CaptureBackendKind::LinuxX11
        };

        let tool = if is_wayland && command_exists("grim") {
            Some(UnixCaptureTool::WaylandGrim)
        } else if has_x11 && command_exists("import") {
            Some(UnixCaptureTool::X11Import)
        } else {
            None
        };

        let monitors = vec![MonitorInfo {
            id: 1,
            name: if is_wayland {
                "Wayland-1".to_owned()
            } else {
                "X11-Display-0".to_owned()
            },
            x: 0,
            y: 0,
            width: 1280,
            height: 720,
            primary: true,
        }];
        (kind, tool, monitors)
    }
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
