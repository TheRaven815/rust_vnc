//! Windows screen capture backend (`P6.2`):
//! - Primary: **DXGI Desktop Duplication API** (`IDXGIOutput1::DuplicateOutput`) reading GPU
//!   frames plus hardware `GetFrameDirtyRects` and `GetFrameMoveRects` (direct RFB `CopyRect`!)
//! - Automatic fallback: **Win32 GDI** (`BitBlt` + `GetDIBits`) for UAC/Winlogon/RDP/headless
//!   sessions where DXGI Desktop Duplication is unavailable.
//! - Multi-monitor inventory via `EnumDisplayMonitors`.

#![allow(unsafe_code)]

use std::ffi::c_void;

use rfb_core::Rect;
use rfb_framebuffer::OutputPixelOrder;
use windows::Win32::Foundation::{HMODULE, LPARAM, RECT};
use windows::Win32::Graphics::Direct3D::D3D_DRIVER_TYPE_HARDWARE;
use windows::Win32::Graphics::Direct3D11::{
    D3D11_CPU_ACCESS_READ, D3D11_CREATE_DEVICE_BGRA_SUPPORT, D3D11_MAP_READ,
    D3D11_MAPPED_SUBRESOURCE, D3D11_SDK_VERSION, D3D11_TEXTURE2D_DESC, D3D11_USAGE_STAGING,
    D3D11CreateDevice, ID3D11Device, ID3D11DeviceContext, ID3D11Texture2D,
};
use windows::Win32::Graphics::Dxgi::Common::DXGI_SAMPLE_DESC;
use windows::Win32::Graphics::Dxgi::{
    DXGI_ERROR_ACCESS_LOST, DXGI_ERROR_WAIT_TIMEOUT, DXGI_OUTDUPL_FRAME_INFO,
    DXGI_OUTDUPL_MOVE_RECT, IDXGIDevice, IDXGIOutput1, IDXGIOutputDuplication, IDXGIResource,
};
use windows::Win32::Graphics::Gdi::{
    BI_RGB, BITMAPINFO, BITMAPINFOHEADER, BitBlt, CreateCompatibleBitmap, CreateCompatibleDC,
    DIB_RGB_COLORS, DeleteDC, DeleteObject, EnumDisplayMonitors, GetDC, GetDIBits, GetMonitorInfoW,
    HDC, HMONITOR, MONITORINFOEXW, ReleaseDC, SRCCOPY, SelectObject,
};
use windows::Win32::UI::WindowsAndMessaging::{
    GetSystemMetrics, SM_CXSCREEN, SM_CXVIRTUALSCREEN, SM_CYSCREEN, SM_CYVIRTUALSCREEN,
    SM_XVIRTUALSCREEN, SM_YVIRTUALSCREEN,
};
use windows::core::{BOOL, Interface};

use super::{CaptureBackendKind, CapturedFrame, MonitorInfo, ScreenCapturer};
use crate::encoder::{MoveRect, TileDiffer};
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
    monitors
}

struct DxgiState {
    device: ID3D11Device,
    context: ID3D11DeviceContext,
    duplication: IDXGIOutputDuplication,
    staging: ID3D11Texture2D,
    width: u16,
    height: u16,
    frame_buf: Vec<u8>,
}

impl DxgiState {
    fn try_new(output_index: u32) -> Result<Self, String> {
        // SAFETY: Standard D3D11 device + DXGI output duplication initialization sequence.
        unsafe {
            let mut device: Option<ID3D11Device> = None;
            let mut context: Option<ID3D11DeviceContext> = None;
            D3D11CreateDevice(
                None,
                D3D_DRIVER_TYPE_HARDWARE,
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

            let dxgi_device: IDXGIDevice = device
                .cast()
                .map_err(|e| format!("IDXGIDevice cast failed: {e}"))?;
            let adapter = dxgi_device
                .GetAdapter()
                .map_err(|e| format!("GetAdapter failed: {e}"))?;
            let output = adapter
                .EnumOutputs(output_index)
                .map_err(|e| format!("EnumOutputs({output_index}) failed: {e}"))?;
            let output1: IDXGIOutput1 = output
                .cast()
                .map_err(|e| format!("IDXGIOutput1 cast failed: {e}"))?;
            let duplication = output1
                .DuplicateOutput(&device)
                .map_err(|e| format!("DuplicateOutput failed: {e}"))?;

            let desc = duplication.GetDesc();
            let width = u16::try_from(desc.ModeDesc.Width.max(1)).unwrap_or(1920);
            let height = u16::try_from(desc.ModeDesc.Height.max(1)).unwrap_or(1080);

            let tex_desc = D3D11_TEXTURE2D_DESC {
                Width: u32::from(width),
                Height: u32::from(height),
                MipLevels: 1,
                ArraySize: 1,
                Format: desc.ModeDesc.Format,
                SampleDesc: DXGI_SAMPLE_DESC {
                    Count: 1,
                    Quality: 0,
                },
                Usage: D3D11_USAGE_STAGING,
                BindFlags: 0,
                CPUAccessFlags: D3D11_CPU_ACCESS_READ.0 as u32,
                MiscFlags: 0,
            };
            let mut staging: Option<ID3D11Texture2D> = None;
            device
                .CreateTexture2D(&raw const tex_desc, None, Some(&raw mut staging))
                .map_err(|e| format!("CreateTexture2D staging failed: {e}"))?;
            let staging = staging.ok_or_else(|| "staging texture missing".to_owned())?;

            Ok(Self {
                device,
                context,
                duplication,
                staging,
                width,
                height,
                frame_buf: vec![0u8; usize::from(width) * usize::from(height) * 4],
            })
        }
    }

    #[allow(clippy::too_many_lines)]
    fn acquire(&mut self, force_full: bool) -> Result<Option<CapturedFrame>, DxgiAcquireError> {
        let mut info = DXGI_OUTDUPL_FRAME_INFO::default();
        let mut resource: Option<IDXGIResource> = None;
        // SAFETY: `AcquireNextFrame` is balanced with `ReleaseFrame` before returning on success.
        let hr = unsafe {
            self.duplication
                .AcquireNextFrame(16, &raw mut info, &raw mut resource)
        };
        if let Err(err) = hr {
            if err.code() == DXGI_ERROR_WAIT_TIMEOUT {
                if force_full && !self.frame_buf.is_empty() {
                    return Ok(Some(CapturedFrame {
                        width: self.width,
                        height: self.height,
                        order: OutputPixelOrder::Bgra8,
                        pixels: self.frame_buf.clone(),
                        move_rects: Vec::new(),
                        dirty_rects: vec![Rect::new(0, 0, self.width, self.height)],
                    }));
                }
                return Ok(None);
            }
            if err.code() == DXGI_ERROR_ACCESS_LOST {
                return Err(DxgiAcquireError::AccessLost);
            }
            return Err(DxgiAcquireError::Other(err.to_string()));
        }

        let result = (|| -> Result<Option<CapturedFrame>, DxgiAcquireError> {
            let mut move_rects = Vec::new();
            let mut dirty_rects = Vec::new();

            if info.TotalMetadataBufferSize > 0 {
                // 1. Read DXGI MoveRects -> RFB CopyRect
                let mut move_buf_size = 0u32;
                let max_moves = (info.TotalMetadataBufferSize as usize)
                    / std::mem::size_of::<DXGI_OUTDUPL_MOVE_RECT>().max(1);
                if max_moves > 0 {
                    let mut raw_moves = vec![DXGI_OUTDUPL_MOVE_RECT::default(); max_moves];
                    let bytes = u32::try_from(
                        raw_moves.len() * std::mem::size_of::<DXGI_OUTDUPL_MOVE_RECT>(),
                    )
                    .unwrap_or(0);
                    // SAFETY: Buffer size matches allocation in bytes.
                    if unsafe {
                        self.duplication.GetFrameMoveRects(
                            bytes,
                            raw_moves.as_mut_ptr(),
                            &raw mut move_buf_size,
                        )
                    }
                    .is_ok()
                    {
                        let count = (move_buf_size as usize)
                            / std::mem::size_of::<DXGI_OUTDUPL_MOVE_RECT>();
                        for mv in raw_moves.into_iter().take(count) {
                            let dx = u16::try_from(mv.DestinationRect.left.max(0)).unwrap_or(0);
                            let dy = u16::try_from(mv.DestinationRect.top.max(0)).unwrap_or(0);
                            let dw = u16::try_from(
                                (mv.DestinationRect.right - mv.DestinationRect.left).max(0),
                            )
                            .unwrap_or(0);
                            let dh = u16::try_from(
                                (mv.DestinationRect.bottom - mv.DestinationRect.top).max(0),
                            )
                            .unwrap_or(0);
                            let sx = u16::try_from(mv.SourcePoint.x.max(0)).unwrap_or(0);
                            let sy = u16::try_from(mv.SourcePoint.y.max(0)).unwrap_or(0);
                            if dw > 0 && dh > 0 {
                                move_rects.push(MoveRect {
                                    src_x: sx,
                                    src_y: sy,
                                    dst: Rect::new(dx, dy, dw, dh),
                                });
                            }
                        }
                    }
                }

                // 2. Read DXGI DirtyRects
                let mut dirty_buf_size = 0u32;
                let max_dirty =
                    (info.TotalMetadataBufferSize as usize) / std::mem::size_of::<RECT>().max(1);
                if max_dirty > 0 {
                    let mut raw_dirty = vec![RECT::default(); max_dirty];
                    let bytes =
                        u32::try_from(raw_dirty.len() * std::mem::size_of::<RECT>()).unwrap_or(0);
                    // SAFETY: Buffer size matches allocation in bytes.
                    if unsafe {
                        self.duplication.GetFrameDirtyRects(
                            bytes,
                            raw_dirty.as_mut_ptr(),
                            &raw mut dirty_buf_size,
                        )
                    }
                    .is_ok()
                    {
                        let count = (dirty_buf_size as usize) / std::mem::size_of::<RECT>();
                        for r in raw_dirty.into_iter().take(count) {
                            let x = u16::try_from(r.left.max(0)).unwrap_or(0);
                            let y = u16::try_from(r.top.max(0)).unwrap_or(0);
                            let w = u16::try_from((r.right - r.left).max(0)).unwrap_or(0);
                            let h = u16::try_from((r.bottom - r.top).max(0)).unwrap_or(0);
                            if w > 0 && h > 0 {
                                dirty_rects.push(Rect::new(x, y, w, h));
                            }
                        }
                    }
                }
            }

            if force_full || (dirty_rects.is_empty() && move_rects.is_empty()) {
                dirty_rects.clear();
                dirty_rects.push(Rect::new(0, 0, self.width, self.height));
            }

            // Copy desktop surface into CPU-readable staging texture and read rows.
            let res = resource.ok_or_else(|| DxgiAcquireError::Other("missing resource".into()))?;
            let desktop_tex: ID3D11Texture2D = res
                .cast()
                .map_err(|e| DxgiAcquireError::Other(format!("texture cast failed: {e}")))?;

            // SAFETY: Both textures share identical dimensions/format; `Unmap` is always called.
            unsafe {
                self.context.CopyResource(&self.staging, &desktop_tex);
                let mut mapped = D3D11_MAPPED_SUBRESOURCE::default();
                self.context
                    .Map(&self.staging, 0, D3D11_MAP_READ, 0, Some(&raw mut mapped))
                    .map_err(|e| DxgiAcquireError::Other(format!("Map staging failed: {e}")))?;

                let row_bytes = usize::from(self.width) * 4;
                let src_pitch = mapped.RowPitch as usize;
                let src_ptr = mapped.pData.cast::<u8>();
                for row in 0..usize::from(self.height) {
                    let src_slice =
                        std::slice::from_raw_parts(src_ptr.add(row * src_pitch), row_bytes);
                    let dst_off = row * row_bytes;
                    self.frame_buf[dst_off..dst_off + row_bytes].copy_from_slice(src_slice);
                }
                self.context.Unmap(&self.staging, 0);
            }

            let _ = &self.device;
            Ok(Some(CapturedFrame {
                width: self.width,
                height: self.height,
                order: OutputPixelOrder::Bgra8,
                pixels: self.frame_buf.clone(),
                move_rects,
                dirty_rects,
            }))
        })();

        // SAFETY: Always release DXGI frame after `AcquireNextFrame` succeeded.
        unsafe {
            let _ = self.duplication.ReleaseFrame();
        }
        result
    }
}

enum DxgiAcquireError {
    AccessLost,
    Other(String),
}

/// Windows screen capturer combining DXGI Desktop Duplication with automatic GDI fallback.
pub struct WindowsScreenCapturer {
    dxgi: Option<DxgiState>,
    monitors: Vec<MonitorInfo>,
    selected_monitor: Option<usize>,
    gdi_differ: TileDiffer,
    gdi_buf: Vec<u8>,
    width: u16,
    height: u16,
    origin_x: i32,
    origin_y: i32,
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

impl WindowsScreenCapturer {
    /// Creates a Windows capturer, attempting DXGI Desktop Duplication first and falling back
    /// seamlessly to Win32 GDI if DXGI cannot attach (e.g. RDP, lock screen, or virtual session).
    pub fn new() -> Result<Self, ServerError> {
        let monitors = enumerate_windows_monitors();
        let dxgi = match DxgiState::try_new(0) {
            Ok(state) => {
                tracing::info!(
                    target: "RfbServerCapture",
                    width = state.width,
                    height = state.height,
                    "Initialized Windows DXGI Desktop Duplication capturer"
                );
                Some(state)
            }
            Err(err) => {
                tracing::warn!(
                    target: "RfbServerCapture",
                    reason = %err,
                    "DXGI Desktop Duplication unavailable; using Win32 GDI BitBlt fallback"
                );
                None
            }
        };

        let (origin_x, origin_y, width, height) = if let Some(ref d) = dxgi {
            (0, 0, d.width, d.height)
        } else {
            gdi_virtual_bounds()
        };

        Ok(Self {
            dxgi,
            monitors,
            selected_monitor: None,
            gdi_differ: TileDiffer::new(),
            gdi_buf: vec![0u8; usize::from(width) * usize::from(height) * 4],
            width,
            height,
            origin_x,
            origin_y,
        })
    }

    fn capture_gdi(&mut self, force_full: bool) -> Result<Option<CapturedFrame>, ServerError> {
        let (ox, oy, w, h) = if let Some(idx) = self.selected_monitor {
            if let Some(m) = self.monitors.get(idx) {
                (m.x, m.y, m.width, m.height)
            } else {
                gdi_virtual_bounds()
            }
        } else {
            gdi_virtual_bounds()
        };

        self.origin_x = ox;
        self.origin_y = oy;
        self.width = w;
        self.height = h;
        let byte_len = usize::from(w) * usize::from(h) * 4;
        if self.gdi_buf.len() != byte_len {
            self.gdi_buf.resize(byte_len, 0);
            self.gdi_differ.reset();
        }

        // SAFETY: All GDI handles (`screen_dc`, `mem_dc`, `bmp`) are released/deleted before returning.
        unsafe {
            let screen_dc = GetDC(None);
            if screen_dc.is_invalid() {
                return Err(ServerError::Capture("GetDC(NULL) failed".to_owned()));
            }
            let mem_dc = CreateCompatibleDC(Some(screen_dc));
            if mem_dc.is_invalid() {
                let _ = ReleaseDC(None, screen_dc);
                return Err(ServerError::Capture("CreateCompatibleDC failed".to_owned()));
            }
            let bmp = CreateCompatibleBitmap(screen_dc, i32::from(w), i32::from(h));
            if bmp.is_invalid() {
                let _ = DeleteDC(mem_dc);
                let _ = ReleaseDC(None, screen_dc);
                return Err(ServerError::Capture(
                    "CreateCompatibleBitmap failed".to_owned(),
                ));
            }
            let old_obj = SelectObject(mem_dc, bmp.into());
            let blit_ok = BitBlt(
                mem_dc,
                0,
                0,
                i32::from(w),
                i32::from(h),
                Some(screen_dc),
                ox,
                oy,
                SRCCOPY,
            );

            let mut bmi = BITMAPINFO {
                bmiHeader: BITMAPINFOHEADER {
                    biSize: u32::try_from(std::mem::size_of::<BITMAPINFOHEADER>()).unwrap_or(40),
                    biWidth: i32::from(w),
                    // Negative height selects top-down DIB ordering matching RFB row order.
                    biHeight: -i32::from(h),
                    biPlanes: 1,
                    biBitCount: 32,
                    biCompression: BI_RGB.0,
                    ..BITMAPINFOHEADER::default()
                },
                ..BITMAPINFO::default()
            };

            let scanlines = if blit_ok.is_ok() {
                GetDIBits(
                    mem_dc,
                    bmp,
                    0,
                    u32::from(h),
                    Some(self.gdi_buf.as_mut_ptr().cast::<c_void>()),
                    &raw mut bmi,
                    DIB_RGB_COLORS,
                )
            } else {
                0
            };

            let _ = SelectObject(mem_dc, old_obj);
            let _ = DeleteObject(bmp.into());
            let _ = DeleteDC(mem_dc);
            let _ = ReleaseDC(None, screen_dc);

            if scanlines == 0 {
                return Err(ServerError::Capture(
                    "GDI BitBlt/GetDIBits returned 0 scanlines".to_owned(),
                ));
            }
        }

        let dirty = if force_full {
            let _ = self.gdi_differ.diff(w, h, &self.gdi_buf);
            vec![Rect::new(0, 0, w, h)]
        } else {
            self.gdi_differ.diff(w, h, &self.gdi_buf)
        };

        if dirty.is_empty() {
            return Ok(None);
        }

        Ok(Some(CapturedFrame {
            width: w,
            height: h,
            order: OutputPixelOrder::Bgra8,
            pixels: self.gdi_buf.clone(),
            move_rects: Vec::new(),
            dirty_rects: dirty,
        }))
    }
}

fn gdi_virtual_bounds() -> (i32, i32, u16, u16) {
    // SAFETY: `GetSystemMetrics` has no preconditions.
    unsafe {
        let vx = GetSystemMetrics(SM_XVIRTUALSCREEN);
        let vy = GetSystemMetrics(SM_YVIRTUALSCREEN);
        let vw = GetSystemMetrics(SM_CXVIRTUALSCREEN);
        let vh = GetSystemMetrics(SM_CYVIRTUALSCREEN);
        if vw > 0 && vh > 0 {
            (
                vx,
                vy,
                u16::try_from(vw).unwrap_or(1920),
                u16::try_from(vh).unwrap_or(1080),
            )
        } else {
            let w = GetSystemMetrics(SM_CXSCREEN).max(640);
            let h = GetSystemMetrics(SM_CYSCREEN).max(480);
            (
                0,
                0,
                u16::try_from(w).unwrap_or(1920),
                u16::try_from(h).unwrap_or(1080),
            )
        }
    }
}

impl ScreenCapturer for WindowsScreenCapturer {
    fn backend_kind(&self) -> CaptureBackendKind {
        if self.dxgi.is_some() {
            CaptureBackendKind::WindowsDxgi
        } else {
            CaptureBackendKind::WindowsGdi
        }
    }

    fn dimensions(&self) -> (u16, u16) {
        (self.width, self.height)
    }

    fn pixel_order(&self) -> OutputPixelOrder {
        OutputPixelOrder::Bgra8
    }

    fn monitors(&self) -> Vec<MonitorInfo> {
        self.monitors.clone()
    }

    fn select_monitor(&mut self, index: Option<usize>) -> Result<(), ServerError> {
        self.selected_monitor = index;
        self.monitors = enumerate_windows_monitors();
        let out_idx = u32::try_from(index.unwrap_or(0)).unwrap_or(0);
        self.dxgi = DxgiState::try_new(out_idx).ok();
        if let Some(ref d) = self.dxgi {
            self.width = d.width;
            self.height = d.height;
        }
        self.gdi_differ.reset();
        Ok(())
    }

    fn capture_frame(&mut self, force_full: bool) -> Result<Option<CapturedFrame>, ServerError> {
        if let Some(ref mut dxgi) = self.dxgi {
            match dxgi.acquire(force_full) {
                Ok(frame) => return Ok(frame),
                Err(DxgiAcquireError::AccessLost) => {
                    tracing::warn!(
                        target: "RfbServerCapture",
                        "DXGI_ERROR_ACCESS_LOST (desktop/UAC switch); re-initializing DXGI or falling back to GDI"
                    );
                    let idx = u32::try_from(self.selected_monitor.unwrap_or(0)).unwrap_or(0);
                    self.dxgi = DxgiState::try_new(idx).ok();
                }
                Err(DxgiAcquireError::Other(err)) => {
                    tracing::warn!(
                        target: "RfbServerCapture",
                        reason = %err,
                        "DXGI frame acquire error; falling back to Win32 GDI"
                    );
                    self.dxgi = None;
                }
            }
        }
        self.capture_gdi(force_full)
    }
}
