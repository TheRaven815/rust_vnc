//! Windows screen capture backend:
//! - Primary: **DXGI Desktop Duplication API** (`IDXGIOutput1::DuplicateOutput`) reading GPU
//!   frames plus hardware `GetFrameDirtyRects` and `GetFrameMoveRects` (direct RFB `CopyRect`!)
//! - Automatic fallback: **Win32 GDI** (`BitBlt` to a DIB section) for UAC/Winlogon/RDP/headless
//!   sessions where DXGI Desktop Duplication is unavailable. DXGI is tried again later.
//! - Both show the same monitor: the selected one, or the primary one. For all monitors there is
//!   one capturer each.
//! - Multi-monitor inventory via `EnumDisplayMonitors`.

#![allow(unsafe_code)]

use std::ffi::c_void;
use std::ptr::NonNull;
use std::sync::Arc;
use std::time::{Duration, Instant};

use rfb_core::Rect;
use rfb_framebuffer::OutputPixelOrder;
use windows::Win32::Foundation::{HMODULE, LPARAM, RECT};
use windows::Win32::Graphics::Direct3D::D3D_DRIVER_TYPE_UNKNOWN;
use windows::Win32::Graphics::Direct3D11::{
    D3D11_BOX, D3D11_CPU_ACCESS_READ, D3D11_CREATE_DEVICE_BGRA_SUPPORT, D3D11_MAP_READ,
    D3D11_MAPPED_SUBRESOURCE, D3D11_SDK_VERSION, D3D11_TEXTURE2D_DESC, D3D11_USAGE_STAGING,
    D3D11CreateDevice, ID3D11Device, ID3D11DeviceContext, ID3D11Texture2D,
};
use windows::Win32::Graphics::Dxgi::Common::{
    DXGI_FORMAT_B8G8R8A8_UNORM, DXGI_MODE_ROTATION, DXGI_MODE_ROTATION_ROTATE90,
    DXGI_MODE_ROTATION_ROTATE180, DXGI_MODE_ROTATION_ROTATE270, DXGI_SAMPLE_DESC,
};
use windows::Win32::Graphics::Dxgi::{
    CreateDXGIFactory1, DXGI_ERROR_WAIT_TIMEOUT, DXGI_OUTDUPL_FRAME_INFO, DXGI_OUTDUPL_MOVE_RECT,
    DXGI_OUTDUPL_POINTER_SHAPE_INFO, DXGI_OUTDUPL_POINTER_SHAPE_TYPE_COLOR,
    DXGI_OUTDUPL_POINTER_SHAPE_TYPE_MASKED_COLOR, DXGI_OUTDUPL_POINTER_SHAPE_TYPE_MONOCHROME,
    IDXGIAdapter1, IDXGIFactory1, IDXGIOutput1, IDXGIOutputDuplication, IDXGIResource,
};
use windows::Win32::Graphics::Gdi::{
    BI_RGB, BITMAPINFO, BITMAPINFOHEADER, BitBlt, CreateCompatibleDC, CreateDIBSection,
    DIB_RGB_COLORS, DeleteDC, DeleteObject, EnumDisplayMonitors, GdiFlush, GetDC, GetMonitorInfoW,
    HBITMAP, HDC, HGDIOBJ, HMONITOR, MONITORINFOEXW, ReleaseDC, SRCCOPY, SelectObject,
};
use windows::Win32::UI::HiDpi::{
    DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2, SetProcessDpiAwarenessContext,
};
use windows::Win32::UI::WindowsAndMessaging::{GetSystemMetrics, SM_CXSCREEN, SM_CYSCREEN};
use windows::core::{BOOL, Interface};

use super::combined::Combined;
use super::pool::FramePool;
use super::{
    CaptureBackendKind, CapturedCursor, CapturedFrame, MonitorInfo, ScreenCapturer, SharedScreens,
};
use crate::encoder::{JpegTiles, MoveRect, TileDiffer};
use crate::error::ServerError;

/// Enumerates all attached Windows monitors via `EnumDisplayMonitors`.
#[must_use]
pub fn enumerate_windows_monitors() -> Vec<MonitorInfo> {
    unsafe extern "system" fn enum_proc(
        hmon: HMONITOR,
        _hdc: HDC,
        _rect: *mut RECT,
        data: LPARAM,
    ) -> BOOL {
        // SAFETY: `data` points to our local `Vec<MonitorInfo>` alive for the duration of `EnumDisplayMonitors`.
        let list = unsafe { &mut *(data.0 as *mut Vec<MonitorInfo>) };
        let mut info = MONITORINFOEXW::default();
        info.monitorInfo.cbSize = u32::try_from(std::mem::size_of::<MONITORINFOEXW>()).unwrap_or(0);
        // SAFETY: `info` is validly initialized with `cbSize`.
        let ok = unsafe { GetMonitorInfoW(hmon, (&raw mut info.monitorInfo).cast()) };
        if ok.as_bool() {
            let r = info.monitorInfo.rcMonitor;
            let w = u16::try_from((r.right - r.left).max(1)).unwrap_or(1920);
            let h = u16::try_from((r.bottom - r.top).max(1)).unwrap_or(1080);
            let name_len = info
                .szDevice
                .iter()
                .position(|&c| c == 0)
                .unwrap_or(info.szDevice.len());
            let name = String::from_utf16_lossy(&info.szDevice[..name_len]);
            let id = u32::try_from(list.len() + 1).unwrap_or(1);
            list.push(MonitorInfo {
                id,
                name,
                x: r.left,
                y: r.top,
                width: w,
                height: h,
                primary: (info.monitorInfo.dwFlags & 1) != 0,
            });
        }
        BOOL(1)
    }

    let mut monitors: Vec<MonitorInfo> = Vec::new();

    // SAFETY: Callback pointer and `LPARAM` reference remain valid until `EnumDisplayMonitors` returns.
    unsafe {
        let _ = EnumDisplayMonitors(
            None,
            None,
            Some(enum_proc),
            LPARAM((&raw mut monitors) as isize),
        );
    }

    if monitors.is_empty() {
        // SAFETY: `GetSystemMetrics` has no pointer preconditions.
        let w = unsafe { GetSystemMetrics(SM_CXSCREEN) }.max(640);
        let h = unsafe { GetSystemMetrics(SM_CYSCREEN) }.max(480);
        monitors.push(MonitorInfo {
            id: 1,
            name: "Primary".to_owned(),
            x: 0,
            y: 0,
            width: u16::try_from(w).unwrap_or(1920),
            height: u16::try_from(h).unwrap_or(1080),
            primary: true,
        });
    }
    monitors.sort_by(|a, b| {
        b.primary
            .cmp(&a.primary)
            .then_with(|| a.x.cmp(&b.x))
            .then_with(|| a.y.cmp(&b.y))
            .then_with(|| a.name.cmp(&b.name))
    });
    for (idx, mon) in monitors.iter_mut().enumerate() {
        mon.id = u32::try_from(idx + 1).unwrap_or(u32::MAX);
    }
    monitors
}

/// Makes Windows report real pixels on scaled displays. Capture and pointer coordinates only
/// match when they use the same unit. Has no effect once the process has chosen a DPI mode.
pub(crate) fn enable_dpi_awareness() {
    // SAFETY: Takes a constant context value.
    let _ = unsafe { SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2) };
}

/// Maps desktop images, which DXGI always delivers unrotated, to what the monitor shows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Rotation {
    None,
    Clockwise90,
    Half,
    Clockwise270,
}

impl Rotation {
    const fn from_dxgi(mode: DXGI_MODE_ROTATION) -> Self {
        match mode {
            DXGI_MODE_ROTATION_ROTATE90 => Self::Clockwise90,
            DXGI_MODE_ROTATION_ROTATE180 => Self::Half,
            DXGI_MODE_ROTATION_ROTATE270 => Self::Clockwise270,
            _ => Self::None,
        }
    }

    /// Size on the monitor of an unrotated `width x height` image.
    const fn size(self, width: u16, height: u16) -> (u16, u16) {
        match self {
            Self::None | Self::Half => (width, height),
            Self::Clockwise90 | Self::Clockwise270 => (height, width),
        }
    }

    /// Maps `rect` of an unrotated `width x height` image.
    const fn rect(self, r: Rect, width: u16, height: u16) -> Rect {
        let right = width.saturating_sub(r.x.saturating_add(r.width));
        let bottom = height.saturating_sub(r.y.saturating_add(r.height));
        match self {
            Self::None => r,
            Self::Clockwise90 => Rect::new(bottom, r.x, r.height, r.width),
            Self::Half => Rect::new(right, bottom, r.width, r.height),
            Self::Clockwise270 => Rect::new(r.y, right, r.height, r.width),
        }
    }

    /// Copies `area` of an unrotated `width x height` image with 32-bit pixels from `src`, whose
    /// rows are `pitch` bytes apart, to its place in the tightly packed `dst`.
    fn copy(
        self,
        src: &[u8],
        pitch: usize,
        (width, height): (u16, u16),
        area: Rect,
        dst: &mut [u8],
    ) {
        let (w, h) = (usize::from(width), usize::from(height));
        let (x, columns) = (usize::from(area.x), usize::from(area.width));
        let rows = src.chunks(pitch).enumerate();
        for (y, row) in rows
            .skip(usize::from(area.y))
            .take(usize::from(area.height))
        {
            let row = &row[x * 4..][..columns * 4];
            // Position of the first pixel of this row and distance to the next one, in pixels.
            let (start, step) = match self {
                Self::None => {
                    dst[(y * w + x) * 4..][..columns * 4].copy_from_slice(row);
                    continue;
                }
                Self::Half => (w * h - 1 - y * w - x, -1),
                Self::Clockwise90 => (x * h + h - 1 - y, h.cast_signed()),
                Self::Clockwise270 => (h * (w - 1 - x) + y, -h.cast_signed()),
            };
            let mut at = start;
            for pixel in row.as_chunks::<4>().0 {
                dst[at * 4..][..4].copy_from_slice(pixel);
                at = at.wrapping_add_signed(step);
            }
        }
    }
}

/// Converts a DXGI rectangle, or returns `None` when it is empty.
fn to_rect(r: RECT) -> Option<Rect> {
    let side = |v: i32| u16::try_from(v.max(0)).unwrap_or(0);
    let (w, h) = (side(r.right - r.left), side(r.bottom - r.top));
    (w > 0 && h > 0).then(|| Rect::new(side(r.left), side(r.top), w, h))
}

struct DxgiState {
    device: ID3D11Device,
    context: ID3D11DeviceContext,
    duplication: IDXGIOutputDuplication,
    rotation: Rotation,
    /// CPU-readable copy of the desktop image and its unrotated size.
    staging: Option<(ID3D11Texture2D, u16, u16)>,
    frames: FramePool,
    /// Last image as shown on the monitor.
    latest: Option<Arc<Vec<u8>>>,
    width: u16,
    height: u16,
    origin: (i32, i32),
    connected_at: Instant,
    pending_cursor: Option<CapturedCursor>,
}

impl DxgiState {
    /// A working duplication delivers the current image right away. On some laptops with two
    /// graphics chips Windows attaches it to the wrong one, which reports no error but never
    /// delivers anything.
    const FIRST_IMAGE_TIMEOUT: Duration = Duration::from_secs(1);

    const fn has_image(&self) -> bool {
        self.latest.is_some()
    }

    fn try_new(monitor: &MonitorInfo) -> Result<Self, String> {
        let (adapter, output) = Self::find_output(monitor)?;
        // SAFETY: Standard D3D11 device + DXGI output duplication initialization sequence.
        unsafe {
            let mut device: Option<ID3D11Device> = None;
            let mut context: Option<ID3D11DeviceContext> = None;
            // An output can only be duplicated by a device of the adapter it is connected to.
            D3D11CreateDevice(
                &adapter,
                D3D_DRIVER_TYPE_UNKNOWN,
                HMODULE::default(),
                D3D11_CREATE_DEVICE_BGRA_SUPPORT,
                None,
                D3D11_SDK_VERSION,
                Some(&raw mut device),
                None,
                Some(&raw mut context),
            )
            .map_err(|e| format!("D3D11CreateDevice failed: {e}"))?;

            let device = device.ok_or_else(|| "D3D11 device missing".to_owned())?;
            let context = context.ok_or_else(|| "D3D11 context missing".to_owned())?;
            let duplication = output
                .DuplicateOutput(&device)
                .map_err(|e| format!("DuplicateOutput failed: {e}"))?;
            let rotation = Rotation::from_dxgi(duplication.GetDesc().Rotation);

            Ok(Self {
                device,
                context,
                duplication,
                rotation,
                staging: None,
                frames: FramePool::default(),
                latest: None,
                width: monitor.width,
                height: monitor.height,
                origin: (monitor.x, monitor.y),
                connected_at: Instant::now(),
                pending_cursor: None,
            })
        }
    }

    fn find_output(monitor: &MonitorInfo) -> Result<(IDXGIAdapter1, IDXGIOutput1), String> {
        // SAFETY: Plain COM enumeration; every returned interface is reference counted.
        unsafe {
            let factory: IDXGIFactory1 =
                CreateDXGIFactory1().map_err(|e| format!("CreateDXGIFactory1 failed: {e}"))?;
            for adapter in (0..).map_while(|i| factory.EnumAdapters1(i).ok()) {
                for output in (0..).map_while(|i| adapter.EnumOutputs(i).ok()) {
                    let Ok(desc) = output.GetDesc() else {
                        continue;
                    };
                    let name = String::from_utf16_lossy(&desc.DeviceName);
                    if name.trim_end_matches('\0') == monitor.name {
                        let output = output
                            .cast()
                            .map_err(|e| format!("IDXGIOutput1 cast failed: {e}"))?;
                        return Ok((adapter, output));
                    }
                }
            }
        }
        Err(format!("no DXGI output named {}", monitor.name))
    }

    fn frame(&self, move_rects: Vec<MoveRect>, dirty_rects: Vec<Rect>) -> Option<CapturedFrame> {
        Some(CapturedFrame {
            width: self.width,
            height: self.height,
            origin: self.origin,
            screens: Arc::default(),
            order: OutputPixelOrder::Bgra8,
            pixels: Arc::clone(self.latest.as_ref()?),
            move_rects,
            dirty_rects,
            jpeg_tiles: JpegTiles::default(),
        })
    }

    /// Returns `None` when nothing changed since the last frame.
    /// Waits up to `wait_ms` for a change.
    fn acquire(&mut self, force_full: bool, wait_ms: u32) -> Result<Option<CapturedFrame>, String> {
        let mut info = DXGI_OUTDUPL_FRAME_INFO::default();
        let mut resource: Option<IDXGIResource> = None;
        // SAFETY: `AcquireNextFrame` is balanced with `ReleaseFrame` before returning on success.
        let acquired = unsafe {
            self.duplication
                .AcquireNextFrame(wait_ms, &raw mut info, &raw mut resource)
        };
        let first = !self.has_image();
        let damage = match acquired {
            Err(err) if err.code() == DXGI_ERROR_WAIT_TIMEOUT => None,
            Err(err) => return Err(err.to_string()),
            // Zero means only the mouse pointer moved or changed; the desktop image is unchanged.
            Ok(()) if info.LastPresentTime == 0 && !first => {
                if info.PointerShapeBufferSize > 0 {
                    self.read_pointer_shape(info.PointerShapeBufferSize as usize);
                }
                self.release_frame();
                None
            }
            Ok(()) => {
                if info.PointerShapeBufferSize > 0 {
                    self.read_pointer_shape(info.PointerShapeBufferSize as usize);
                }
                let changes = self.changes(info.TotalMetadataBufferSize as usize);
                let damage = resource
                    .ok_or_else(|| "missing resource".to_owned())
                    .and_then(|resource| self.read_image(&resource, changes));
                self.release_frame();
                Some(damage?)
            }
        };
        let full = || vec![Rect::new(0, 0, self.width, self.height)];
        Ok(match damage {
            None if force_full && !first => self.frame(Vec::new(), full()),
            None => None,
            Some(_) if force_full => self.frame(Vec::new(), full()),
            Some((moves, dirty)) => self.frame(moves, dirty),
        })
    }

    fn release_frame(&self) {
        // SAFETY: Only called after `AcquireNextFrame` succeeded.
        let _ = unsafe { self.duplication.ReleaseFrame() };
    }

    fn read_pointer_shape(&mut self, buf_size: usize) {
        const MAX_CURSOR_BUF: usize = 4 * 1024 * 1024;
        if buf_size == 0 || buf_size > MAX_CURSOR_BUF {
            return;
        }
        let mut raw = vec![0u8; buf_size];
        let mut required = 0u32;
        let mut shape_info = DXGI_OUTDUPL_POINTER_SHAPE_INFO::default();
        let Ok(cap) = u32::try_from(raw.len()) else {
            return;
        };
        // SAFETY: `raw` has length `cap`; `required` and `shape_info` are valid out pointers.
        let ok = unsafe {
            self.duplication.GetFramePointerShape(
                cap,
                raw.as_mut_ptr().cast::<c_void>(),
                &raw mut required,
                &raw mut shape_info,
            )
        };
        if ok.is_err() {
            return;
        }
        let used = (required as usize).min(raw.len());
        if let Some(cursor) = decode_dxgi_pointer_shape(&shape_info, &raw[..used]) {
            self.pending_cursor = Some(cursor);
        }
    }

    /// Makes the acquired desktop image the latest one, turned the way the monitor shows it. Only
    /// reads what changed. Returns the moved and other changed areas as shown on the monitor.
    fn read_image(
        &mut self,
        resource: &IDXGIResource,
        (moves, dirty): (Vec<MoveRect>, Vec<Rect>),
    ) -> Result<(Vec<MoveRect>, Vec<Rect>), String> {
        let texture: ID3D11Texture2D = resource
            .cast()
            .map_err(|e| format!("texture cast failed: {e}"))?;
        let mut desc = D3D11_TEXTURE2D_DESC::default();
        // SAFETY: `desc` is a valid out pointer.
        unsafe { texture.GetDesc(&raw mut desc) };
        if desc.Format != DXGI_FORMAT_B8G8R8A8_UNORM {
            return Err(format!("unsupported desktop format {}", desc.Format.0));
        }
        let size = u16::try_from(desc.Width)
            .ok()
            .zip(u16::try_from(desc.Height).ok())
            .filter(|&(w, h)| w > 0 && h > 0);
        let Some((raw_w, raw_h)) = size else {
            return Err("unsupported desktop size".to_owned());
        };
        let known = matches!(self.staging, Some((_, w, h)) if (w, h) == (raw_w, raw_h))
            && self.latest.is_some();
        if !known {
            self.staging = Some((self.create_staging(&desc)?, raw_w, raw_h));
            (self.width, self.height) = self.rotation.size(raw_w, raw_h);
        }
        let Some((staging, ..)) = &self.staging else {
            return Err("staging texture missing".to_owned());
        };

        // Without any details about what changed, everything may have.
        let full = Rect::new(0, 0, raw_w, raw_h);
        let inside = |r: &Rect| r.validate_bounds(raw_w, raw_h).is_ok();
        let (moves, dirty) = if known
            && !(moves.is_empty() && dirty.is_empty())
            && moves.iter().map(|mv| &mv.dst).chain(&dirty).all(inside)
        {
            (moves, dirty)
        } else {
            (Vec::new(), vec![full])
        };
        let changed: Vec<Rect> = moves
            .iter()
            .map(|mv| mv.dst)
            .chain(dirty.iter().copied())
            .collect();

        let (rotation, len) = (self.rotation, full.pixel_count() * 4);
        // SAFETY: Both textures have the same dimensions and format, and all areas lie inside
        // them. The mapped memory holds `RowPitch` bytes per row, of which the last row may only
        // have its pixels, and is not used after `Unmap`.
        let latest = unsafe {
            for area in &changed {
                let part = D3D11_BOX {
                    left: area.x.into(),
                    top: area.y.into(),
                    front: 0,
                    right: area.right(),
                    bottom: area.bottom(),
                    back: 1,
                };
                self.context.CopySubresourceRegion(
                    staging,
                    0,
                    part.left,
                    part.top,
                    0,
                    &texture,
                    0,
                    Some(&raw const part),
                );
            }
            let mut mapped = D3D11_MAPPED_SUBRESOURCE::default();
            self.context
                .Map(staging, 0, D3D11_MAP_READ, 0, Some(&raw mut mapped))
                .map_err(|e| format!("Map staging failed: {e}"))?;
            let pitch = mapped.RowPitch as usize;
            let mapped_len = pitch * (usize::from(raw_h) - 1) + usize::from(raw_w) * 4;
            let pixels = std::slice::from_raw_parts(mapped.pData.cast::<u8>(), mapped_len);
            let latest = self.frames.next(len, full, &changed, |area, out| {
                rotation.copy(pixels, pitch, (raw_w, raw_h), area, out);
            });
            self.context.Unmap(staging, 0);
            latest
        };
        self.latest = Some(latest);

        let place = |r: Rect| rotation.rect(r, raw_w, raw_h);
        let moves = moves
            .into_iter()
            .map(|mv| {
                let src = Rect::new(mv.src_x, mv.src_y, mv.dst.width, mv.dst.height);
                let src = place(src);
                MoveRect {
                    src_x: src.x,
                    src_y: src.y,
                    dst: place(mv.dst),
                }
            })
            .collect();
        Ok((moves, dirty.into_iter().map(place).collect()))
    }

    fn create_staging(&self, image: &D3D11_TEXTURE2D_DESC) -> Result<ID3D11Texture2D, String> {
        let desc = D3D11_TEXTURE2D_DESC {
            Width: image.Width,
            Height: image.Height,
            MipLevels: 1,
            ArraySize: 1,
            Format: image.Format,
            SampleDesc: DXGI_SAMPLE_DESC {
                Count: 1,
                Quality: 0,
            },
            Usage: D3D11_USAGE_STAGING,
            BindFlags: 0,
            CPUAccessFlags: D3D11_CPU_ACCESS_READ.0.cast_unsigned(),
            MiscFlags: 0,
        };
        let mut staging: Option<ID3D11Texture2D> = None;
        // SAFETY: `desc` and `staging` outlive the call.
        unsafe {
            self.device
                .CreateTexture2D(&raw const desc, None, Some(&raw mut staging))
        }
        .map_err(|e| format!("CreateTexture2D staging failed: {e}"))?;
        staging.ok_or_else(|| "staging texture missing".to_owned())
    }

    /// Reads what changed in the acquired frame, in positions of the unrotated image. Returns
    /// nothing if any part of it is unknown, which counts as a change of the whole screen.
    fn changes(&self, metadata_len: usize) -> (Vec<MoveRect>, Vec<Rect>) {
        let mut moves = vec![
            DXGI_OUTDUPL_MOVE_RECT::default();
            metadata_len / size_of::<DXGI_OUTDUPL_MOVE_RECT>()
        ];
        let mut dirty = vec![RECT::default(); metadata_len / size_of::<RECT>()];
        let (mut moves_len, mut dirty_len) = (0u32, 0u32);
        let bytes = |len: usize| u32::try_from(len).unwrap_or(0);
        // SAFETY: Both buffers are at least as long as the sizes passed along with them.
        let read = unsafe {
            self.duplication
                .GetFrameMoveRects(
                    bytes(size_of_val(moves.as_slice())),
                    moves.as_mut_ptr(),
                    &raw mut moves_len,
                )
                .and_then(|()| {
                    self.duplication.GetFrameDirtyRects(
                        bytes(size_of_val(dirty.as_slice())),
                        dirty.as_mut_ptr(),
                        &raw mut dirty_len,
                    )
                })
        };
        if read.is_err() {
            return (Vec::new(), Vec::new());
        }
        moves.truncate(moves_len as usize / size_of::<DXGI_OUTDUPL_MOVE_RECT>());
        dirty.truncate(dirty_len as usize / size_of::<RECT>());

        let moves = moves
            .into_iter()
            .filter_map(|mv| {
                let side = |v: i32| u16::try_from(v.max(0)).unwrap_or(0);
                Some(MoveRect {
                    src_x: side(mv.SourcePoint.x),
                    src_y: side(mv.SourcePoint.y),
                    dst: to_rect(mv.DestinationRect)?,
                })
            })
            .collect();
        let dirty = dirty.into_iter().filter_map(to_rect).collect();
        (moves, dirty)
    }
}

/// Spaces out attempts to get DXGI back after the UAC prompt, the lock screen or a display
/// change took it away. Each attempt creates a graphics device, so they must not follow each
/// other closely where DXGI never works, e.g. in some remote sessions.
#[derive(Debug)]
struct DxgiRetry {
    at: Instant,
    delay: Duration,
}

impl DxgiRetry {
    const FIRST: Duration = Duration::from_millis(500);
    const MAX: Duration = Duration::from_secs(30);

    const fn new(now: Instant) -> Self {
        Self {
            at: now,
            delay: Self::FIRST,
        }
    }

    fn is_due(&self, now: Instant) -> bool {
        now >= self.at
    }

    /// Schedules the next attempt. Returns `true` for the first failure in a row.
    fn failed(&mut self, now: Instant) -> bool {
        let first = self.delay == Self::FIRST;
        self.at = now + self.delay;
        self.delay = (self.delay * 2).min(Self::MAX);
        first
    }
}

/// Windows screen capturer combining DXGI Desktop Duplication with automatic GDI fallback.
pub struct WindowsScreenCapturer {
    dxgi: Option<DxgiState>,
    retry: DxgiRetry,
    monitors: Vec<MonitorInfo>,
    selected_monitor: Option<usize>,
    /// How long DXGI waits for a change.
    wait_ms: u32,
    /// Captures all monitors in place of this one.
    combined: Option<Box<Combined<Self>>>,
    /// Only exists while DXGI does not deliver images.
    gdi: Option<GdiCapture>,
    width: u16,
    height: u16,
}

impl std::fmt::Debug for WindowsScreenCapturer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WindowsScreenCapturer")
            .field("backend", &self.backend_kind())
            .field("width", &self.width)
            .field("height", &self.height)
            .field("monitor_count", &self.monitors.len())
            .finish_non_exhaustive()
    }
}

/// The selected monitor, or the primary one without a selection or after it was unplugged.
fn shared_monitor(monitors: &[MonitorInfo], selected: Option<usize>) -> Option<&MonitorInfo> {
    selected
        .and_then(|index| monitors.get(index))
        .or_else(|| monitors.iter().find(|m| m.primary))
        .or_else(|| monitors.first())
}

impl WindowsScreenCapturer {
    /// Creates a Windows capturer, attempting DXGI Desktop Duplication first and falling back
    /// seamlessly to Win32 GDI if DXGI cannot attach (e.g. RDP, lock screen, or virtual session).
    pub fn new() -> Result<Self, ServerError> {
        Ok(Self::of_monitor(None, 16))
    }

    fn of_monitor(selected_monitor: Option<usize>, wait_ms: u32) -> Self {
        let mut capturer = Self {
            dxgi: None,
            retry: DxgiRetry::new(Instant::now()),
            monitors: Vec::new(),
            selected_monitor,
            wait_ms,
            combined: None,
            gdi: None,
            width: 0,
            height: 0,
        };
        capturer.connect_dxgi();
        capturer
    }

    /// Looks the monitors up again and returns the shared one.
    fn refresh_monitor(&mut self) -> Result<MonitorInfo, ServerError> {
        self.monitors = enumerate_windows_monitors();
        let monitor = shared_monitor(&self.monitors, self.selected_monitor)
            .cloned()
            .ok_or_else(|| ServerError::Capture("no monitor found".to_owned()))?;
        (self.width, self.height) = (monitor.width, monitor.height);
        Ok(monitor)
    }

    fn connect_dxgi(&mut self) {
        let state = self
            .refresh_monitor()
            .map_err(|err| err.to_string())
            .and_then(|monitor| DxgiState::try_new(&monitor));
        match state {
            Ok(state) => {
                tracing::info!(
                    target: "RfbServerCapture",
                    width = state.width,
                    height = state.height,
                    "Capturing with Windows DXGI Desktop Duplication"
                );
                self.dxgi = Some(state);
            }
            Err(reason) => self.dxgi_failed(&reason),
        }
    }

    fn dxgi_failed(&mut self, reason: &str) {
        self.dxgi = None;
        if self.retry.failed(Instant::now()) {
            tracing::warn!(
                target: "RfbServerCapture",
                %reason,
                "DXGI Desktop Duplication unavailable; using Win32 GDI until it works again"
            );
        }
    }

    fn capture_gdi(&mut self, force_full: bool) -> Result<Option<CapturedFrame>, ServerError> {
        let MonitorInfo {
            x: ox,
            y: oy,
            width: w,
            height: h,
            ..
        } = self.refresh_monitor()?;
        let gdi = match &mut self.gdi {
            Some(gdi) if (gdi.surface.width, gdi.surface.height) == (w, h) => gdi,
            // Free the old one first; each holds a whole screen.
            other => {
                *other = None;
                other.insert(GdiCapture::new(w, h)?)
            }
        };
        let image = match gdi.surface.copy_screen(ox, oy) {
            Ok(image) => image,
            Err(err) => {
                self.gdi = None;
                return Err(err);
            }
        };

        let full = Rect::new(0, 0, w, h);
        let changed = gdi.differ.diff(w, h, image);
        if !changed.is_empty() {
            let pixels = gdi.frames.next(image.len(), full, &changed, |area, out| {
                Rotation::None.copy(image, usize::from(w) * 4, (w, h), area, out);
            });
            gdi.latest = Some(pixels);
        } else if !force_full {
            return Ok(None);
        }
        let Some(latest) = &gdi.latest else {
            return Ok(None);
        };
        Ok(Some(CapturedFrame {
            width: w,
            height: h,
            origin: (ox, oy),
            screens: Arc::default(),
            order: OutputPixelOrder::Bgra8,
            pixels: Arc::clone(latest),
            move_rects: Vec::new(),
            dirty_rects: if force_full { vec![full] } else { changed },
            jpeg_tiles: JpegTiles::default(),
        }))
    }
}

/// Bitmap in this process's memory that GDI can copy the screen to.
struct GdiSurface {
    dc: HDC,
    bitmap: HBITMAP,
    /// What was selected into `dc` before `bitmap`.
    previous: HGDIOBJ,
    pixels: NonNull<u8>,
    width: u16,
    height: u16,
}

// SAFETY: The handles and the memory belong to this value alone, and GDI allows using them from
// any thread as long as it is one at a time.
unsafe impl Send for GdiSurface {}

impl GdiSurface {
    fn new(width: u16, height: u16) -> Result<Self, ServerError> {
        let failed = |what: &str| ServerError::Capture(format!("{what} failed"));
        let info = BITMAPINFO {
            bmiHeader: BITMAPINFOHEADER {
                biSize: u32::try_from(size_of::<BITMAPINFOHEADER>()).unwrap_or(40),
                biWidth: i32::from(width),
                // Negative height selects top-down DIB ordering matching RFB row order.
                biHeight: -i32::from(height),
                biPlanes: 1,
                biBitCount: 32,
                biCompression: BI_RGB.0,
                ..BITMAPINFOHEADER::default()
            },
            ..BITMAPINFO::default()
        };
        // SAFETY: `info` and `bits` outlive the calls. Everything created is deleted here on
        // failure and otherwise by `drop`.
        unsafe {
            let screen = GetDC(None);
            if screen.is_invalid() {
                return Err(failed("GetDC"));
            }
            let dc = CreateCompatibleDC(Some(screen));
            let _ = ReleaseDC(None, screen);
            if dc.is_invalid() {
                return Err(failed("CreateCompatibleDC"));
            }
            let mut bits: *mut c_void = std::ptr::null_mut();
            let section = CreateDIBSection(
                Some(dc),
                &raw const info,
                DIB_RGB_COLORS,
                &raw mut bits,
                None,
                0,
            );
            let (Ok(bitmap), Some(pixels)) = (section, NonNull::new(bits.cast::<u8>())) else {
                let _ = DeleteDC(dc);
                return Err(failed("CreateDIBSection"));
            };
            let previous = SelectObject(dc, bitmap.into());
            Ok(Self {
                dc,
                bitmap,
                previous,
                pixels,
                width,
                height,
            })
        }
    }

    /// Copies the part of the desktop that starts at `x`, `y` and returns its pixels.
    fn copy_screen(&mut self, x: i32, y: i32) -> Result<&[u8], ServerError> {
        let (width, height) = (i32::from(self.width), i32::from(self.height));
        // SAFETY: The bitmap holds `width * height` 32-bit pixels for as long as `self` exists.
        // `GdiFlush` finishes writing them, and nothing else does while they are borrowed.
        unsafe {
            // Not kept, because it can stop working when Windows switches to another desktop.
            let screen = GetDC(None);
            if screen.is_invalid() {
                return Err(ServerError::Capture("GetDC(NULL) failed".to_owned()));
            }
            let copied = BitBlt(self.dc, 0, 0, width, height, Some(screen), x, y, SRCCOPY);
            let _ = GdiFlush();
            let _ = ReleaseDC(None, screen);
            copied.map_err(|err| ServerError::Capture(format!("GDI BitBlt failed: {err}")))?;
            let len = usize::from(self.width) * usize::from(self.height) * 4;
            Ok(std::slice::from_raw_parts(self.pixels.as_ptr(), len))
        }
    }
}

impl Drop for GdiSurface {
    fn drop(&mut self) {
        // SAFETY: Created in `new` and not used afterwards.
        unsafe {
            let _ = SelectObject(self.dc, self.previous);
            let _ = DeleteObject(self.bitmap.into());
            let _ = DeleteDC(self.dc);
        }
    }
}

/// Everything GDI capture keeps between frames.
struct GdiCapture {
    surface: GdiSurface,
    differ: TileDiffer,
    frames: FramePool,
    latest: Option<Arc<Vec<u8>>>,
}

impl GdiCapture {
    fn new(width: u16, height: u16) -> Result<Self, ServerError> {
        Ok(Self {
            surface: GdiSurface::new(width, height)?,
            differ: TileDiffer::new(),
            frames: FramePool::default(),
            latest: None,
        })
    }
}

impl ScreenCapturer for WindowsScreenCapturer {
    fn backend_kind(&self) -> CaptureBackendKind {
        let shown = self.combined.as_ref().and_then(|all| all.first());
        if shown.unwrap_or(self).dxgi.is_some() {
            CaptureBackendKind::WindowsDxgi
        } else {
            CaptureBackendKind::WindowsGdi
        }
    }

    fn dimensions(&self) -> (u16, u16) {
        if let Some(all) = &self.combined {
            return (all.area().width, all.area().height);
        }
        (self.width, self.height)
    }

    fn pixel_order(&self) -> OutputPixelOrder {
        OutputPixelOrder::Bgra8
    }

    fn monitors(&self) -> Vec<MonitorInfo> {
        self.monitors.clone()
    }

    fn select_screens(&mut self, screens: SharedScreens) -> Result<(), ServerError> {
        self.monitors = enumerate_windows_monitors();
        let index = match screens {
            SharedScreens::Default => None,
            SharedScreens::Monitor(index) => Some(index),
            SharedScreens::All => {
                // Windows gives each monitor to only one capturer of a program.
                self.dxgi = None;
                self.gdi = None;
                self.combined = Some(Box::new(Combined::new(
                    Box::new(enumerate_windows_monitors),
                    // Waiting for one monitor would delay the others.
                    Box::new(|index| Ok(Self::of_monitor(Some(index), 0))),
                )?));
                return Ok(());
            }
        };
        if let Some(i) = index
            && i >= self.monitors.len()
        {
            return Err(ServerError::Capture(format!(
                "monitor index {i} out of range ({} displays)",
                self.monitors.len()
            )));
        }
        self.selected_monitor = index;
        self.combined = None;
        self.dxgi = None;
        self.gdi = None;
        self.connect_dxgi();
        Ok(())
    }

    fn capture_frame(&mut self, force_full: bool) -> Result<Option<CapturedFrame>, ServerError> {
        if let Some(all) = &mut self.combined {
            return all.capture(force_full);
        }
        if self.dxgi.is_none() && self.retry.is_due(Instant::now()) {
            self.connect_dxgi();
        }
        if let Some(dxgi) = &mut self.dxgi {
            match dxgi.acquire(force_full, self.wait_ms) {
                Ok(Some(frame)) => {
                    (self.width, self.height) = (frame.width, frame.height);
                    self.retry.delay = DxgiRetry::FIRST;
                    self.gdi = None;
                    return Ok(Some(frame));
                }
                Ok(None) if dxgi.has_image() => return Ok(None),
                Ok(None) => {
                    // GDI delivers images until DXGI has its first one.
                    if dxgi.connected_at.elapsed() > DxgiState::FIRST_IMAGE_TIMEOUT {
                        self.dxgi_failed("no image arrived");
                    }
                }
                Err(reason) if dxgi.has_image() => {
                    // Usually a display change or the secure desktop; often over already.
                    tracing::debug!(target: "RfbServerCapture", %reason, "DXGI capture interrupted");
                    self.connect_dxgi();
                }
                Err(reason) => self.dxgi_failed(&reason),
            }
        }
        self.capture_gdi(force_full)
    }

    fn take_cursor_shape(&mut self) -> Option<CapturedCursor> {
        if let Some(all) = &mut self.combined {
            return all.take_cursor_shape();
        }
        self.dxgi.as_mut().and_then(|d| d.pending_cursor.take())
    }
}

fn decode_dxgi_pointer_shape(
    info: &DXGI_OUTDUPL_POINTER_SHAPE_INFO,
    raw: &[u8],
) -> Option<CapturedCursor> {
    let width = u16::try_from(info.Width)
        .ok()
        .filter(|&w| w > 0 && w <= 512)?;
    let pitch = usize::try_from(info.Pitch).ok()?;
    let hotspot_x = u16::try_from(info.HotSpot.x.max(0))
        .unwrap_or(0)
        .min(width - 1);

    let shape_type = info.Type;
    if shape_type == DXGI_OUTDUPL_POINTER_SHAPE_TYPE_MONOCHROME.0.cast_unsigned() {
        let height = u16::try_from(info.Height / 2)
            .ok()
            .filter(|&h| h > 0 && h <= 512)?;
        let hotspot_y = u16::try_from(info.HotSpot.y.max(0))
            .unwrap_or(0)
            .min(height - 1);
        let plane_bytes = pitch.checked_mul(usize::from(height))?;
        if raw.len() < plane_bytes.checked_mul(2)? || pitch < usize::from(width).div_ceil(8) {
            return None;
        }
        let and_plane = &raw[..plane_bytes];
        let xor_plane = &raw[plane_bytes..plane_bytes * 2];
        let mut rgba = vec![0u8; usize::from(width) * usize::from(height) * 4];
        for y in 0..usize::from(height) {
            for x in 0..usize::from(width) {
                let bit = 7 - (x % 8);
                let and_bit = (and_plane[y * pitch + x / 8] >> bit) & 1;
                let xor_bit = (xor_plane[y * pitch + x / 8] >> bit) & 1;
                let px = match (and_bit, xor_bit) {
                    (0, 0) => [0, 0, 0, 255],
                    (0 | 1, 1) => [255, 255, 255, 255],
                    _ => [0, 0, 0, 0],
                };
                let off = (y * usize::from(width) + x) * 4;
                rgba[off..off + 4].copy_from_slice(&px);
            }
        }
        return Some(CapturedCursor {
            width,
            height,
            hotspot_x,
            hotspot_y,
            rgba_premultiplied: rgba,
        });
    }

    let is_color = shape_type == DXGI_OUTDUPL_POINTER_SHAPE_TYPE_COLOR.0.cast_unsigned();
    let is_masked = shape_type
        == DXGI_OUTDUPL_POINTER_SHAPE_TYPE_MASKED_COLOR
            .0
            .cast_unsigned();
    if !is_color && !is_masked {
        return None;
    }

    let height = u16::try_from(info.Height)
        .ok()
        .filter(|&h| h > 0 && h <= 512)?;
    let hotspot_y = u16::try_from(info.HotSpot.y.max(0))
        .unwrap_or(0)
        .min(height - 1);
    let row_bytes = usize::from(width) * 4;
    if pitch < row_bytes || raw.len() < pitch.checked_mul(usize::from(height))? {
        return None;
    }
    let mut rgba = Vec::with_capacity(row_bytes * usize::from(height));
    for y in 0..usize::from(height) {
        let row = &raw[y * pitch..y * pitch + row_bytes];
        for bgra in row.as_chunks::<4>().0 {
            let [b, g, r, a] = *bgra;
            if is_masked {
                if a == 0 {
                    rgba.extend_from_slice(&[r, g, b, 255]);
                } else if r == 0 && g == 0 && b == 0 {
                    rgba.extend_from_slice(&[0, 0, 0, 0]);
                } else {
                    rgba.extend_from_slice(&[r, g, b, 255]);
                }
            } else {
                // Clamp RGB <= alpha so GPU premultiplied blending stays valid.
                let pr = r.min(a);
                let pg = g.min(a);
                let pb = b.min(a);
                rgba.extend_from_slice(&[pr, pg, pb, a]);
            }
        }
    }
    Some(CapturedCursor {
        width,
        height,
        hotspot_x,
        hotspot_y,
        rgba_premultiplied: rgba,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rotated_monitors_show_an_upright_image() {
        // Unrotated 3x2 image with 4 bytes of row padding.
        let raw: Vec<u8> = [[1u8, 2, 3, 99], [4, 5, 6, 99]]
            .concat()
            .into_iter()
            .flat_map(|v| [v; 4])
            .collect();
        let pixel = Rect::new(2, 0, 1, 1); // value 3
        for (rotation, size, expected, place) in [
            (Rotation::None, (3, 2), [1, 2, 3, 4, 5, 6], (2, 0)),
            (Rotation::Clockwise90, (2, 3), [4, 1, 5, 2, 6, 3], (1, 2)),
            (Rotation::Half, (3, 2), [6, 5, 4, 3, 2, 1], (0, 1)),
            (Rotation::Clockwise270, (2, 3), [3, 6, 2, 5, 1, 4], (0, 0)),
        ] {
            assert_eq!(rotation.size(3, 2), size);
            let mut out = vec![0; 24];
            // In two parts, as when only some areas of the screen changed.
            for area in [Rect::new(0, 0, 2, 2), Rect::new(2, 0, 1, 2)] {
                rotation.copy(&raw, 16, (3, 2), area, &mut out);
            }
            let shown: Vec<u8> = out.iter().step_by(4).copied().collect();
            assert_eq!(shown, expected, "{rotation:?}");
            assert_eq!(
                rotation.rect(pixel, 3, 2),
                Rect::new(place.0, place.1, 1, 1),
                "{rotation:?}"
            );
        }
        assert_eq!(
            Rotation::Clockwise90.rect(Rect::new(0, 0, 2, 1), 3, 2),
            Rect::new(1, 0, 1, 2)
        );
    }

    #[test]
    fn dxgi_is_retried_with_growing_pauses() {
        let start = Instant::now();
        let mut retry = DxgiRetry::new(start);
        assert!(retry.is_due(start));
        assert!(retry.failed(start));
        assert!(!retry.is_due(start) && retry.is_due(start + DxgiRetry::FIRST));
        for _ in 0..10 {
            assert!(!retry.failed(start));
        }
        assert!(retry.is_due(start + DxgiRetry::MAX));
    }

    #[test]
    fn both_backends_share_the_primary_monitor_by_default() {
        let monitor = |id, x, primary| MonitorInfo {
            id,
            name: String::new(),
            x,
            y: 0,
            width: 10,
            height: 10,
            primary,
        };
        let monitors = [monitor(1, -10, false), monitor(2, 0, true)];
        let id = |selected| shared_monitor(&monitors, selected).map(|m| m.id);
        assert_eq!(id(None), Some(2));
        assert_eq!(id(Some(0)), Some(1));
        assert_eq!(id(Some(7)), Some(2), "unplugged");
    }
}
