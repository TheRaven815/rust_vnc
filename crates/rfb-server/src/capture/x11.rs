//! Native Linux X11 screen capture via `x11rb` (`MIT-SHM` with `GetImage` fallback).
//!
//! Avoids spawning external `import` processes per frame.

#![allow(unsafe_code)]

use std::ptr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use rfb_core::Rect;
use rfb_framebuffer::OutputPixelOrder;
use x11rb::connection::Connection;
use x11rb::protocol::randr::ConnectionExt as RandrExt;
use x11rb::protocol::shm::{self, ConnectionExt as ShmExt};
use x11rb::protocol::xproto::{ConnectionExt, ImageFormat, Visualtype};
use x11rb::rust_connection::RustConnection;

use crate::capture::{
    CaptureBackendKind, CapturedFrame, MonitorInfo, ScreenCapturer, SharedScreens,
};
use crate::encoder::{JpegTiles, TileDiffer};
use crate::error::ServerError;
use crate::input::ScreenArea;

struct ShmSegment {
    seg_id: u32,
    shm_id: libc::c_int,
    addr: *mut libc::c_void,
    len: usize,
    width: u16,
    height: u16,
}

// SAFETY: `ShmSegment` owns a process-wide SysV shared memory mapping accessed exclusively through
// `&mut self` on the capture thread.
unsafe impl Send for ShmSegment {}

impl ShmSegment {
    fn create(conn: &RustConnection, width: u16, height: u16) -> Option<Self> {
        let len = usize::from(width)
            .checked_mul(usize::from(height))?
            .checked_mul(4)?;
        if len == 0 {
            return None;
        }
        // SAFETY: Standard SysV shared memory allocation (private IPC key, owner-only 0600).
        let shm_id = unsafe { libc::shmget(libc::IPC_PRIVATE, len, libc::IPC_CREAT | 0o600) };
        if shm_id < 0 {
            return None;
        }
        // SAFETY: `shm_id` was just returned by `shmget`.
        let addr = unsafe { libc::shmat(shm_id, ptr::null(), 0) };
        if addr == (-1isize as *mut libc::c_void) || addr.is_null() {
            // SAFETY: Cleaning up the newly allocated `shm_id`.
            unsafe {
                libc::shmctl(shm_id, libc::IPC_RMID, ptr::null_mut());
            }
            return None;
        }
        let Ok(seg_id) = conn.generate_id() else {
            // SAFETY: Detach and destroy unused SysV segment.
            unsafe {
                libc::shmdt(addr);
                libc::shmctl(shm_id, libc::IPC_RMID, ptr::null_mut());
            }
            return None;
        };
        let attach_ok = conn
            .shm_attach(seg_id, shm_id.cast_unsigned(), false)
            .is_ok_and(|cookie| cookie.check().is_ok());
        // Mark for automatic removal once both X server and this process detach.
        // SAFETY: `IPC_RMID` is safe while attached on Linux.
        unsafe {
            libc::shmctl(shm_id, libc::IPC_RMID, ptr::null_mut());
        }
        if !attach_ok {
            // SAFETY: Detach after failed X11 attach.
            unsafe {
                libc::shmdt(addr);
            }
            return None;
        }
        Some(Self {
            seg_id,
            shm_id,
            addr,
            len,
            width,
            height,
        })
    }

    fn as_slice(&self) -> &[u8] {
        // SAFETY: `self.addr` is mapped for `self.len` bytes for the lifetime of `self`.
        unsafe { std::slice::from_raw_parts(self.addr.cast::<u8>(), self.len) }
    }

    fn detach(self, conn: &RustConnection) {
        let _ = conn.shm_detach(self.seg_id);
        let _ = conn.flush();
        // `Drop` detaches the local SysV mapping.
    }
}

impl Drop for ShmSegment {
    fn drop(&mut self) {
        let _ = self.shm_id;
        if !self.addr.is_null() {
            // SAFETY: `self.addr` was returned by `shmat` and is detached once here.
            unsafe {
                libc::shmdt(self.addr);
            }
            self.addr = ptr::null_mut();
        }
    }
}

/// Native X11 screen capturer using `x11rb` (`MIT-SHM` with `GetImage` fallback).
pub struct X11Capturer {
    conn: RustConnection,
    root: u32,
    root_size: (u16, u16),
    monitors: Vec<MonitorInfo>,
    monitors_read: Instant,
    selected_monitor: Option<usize>,
    /// The shared part of the root window.
    area: ScreenArea,
    red_shift: u32,
    green_shift: u32,
    blue_shift: u32,
    shm_available: bool,
    shm: Option<ShmSegment>,
    buf: Vec<u8>,
    differ: TileDiffer,
}

impl std::fmt::Debug for X11Capturer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("X11Capturer")
            .field("area", &self.area)
            .field("shm_available", &self.shm_available)
            .finish_non_exhaustive()
    }
}

/// Lists the monitors, the primary one first. Without `RandR` the whole screen counts as one.
fn read_monitors(
    conn: &RustConnection,
    root: u32,
    (width, height): (u16, u16),
) -> Vec<MonitorInfo> {
    let reply = conn
        .randr_get_monitors(root, true)
        .ok()
        .and_then(|cookie| cookie.reply().ok());
    let mut found = reply.map_or_else(Vec::new, |reply| reply.monitors);
    found.retain(|m| m.width > 0 && m.height > 0);
    found.sort_by_key(|m| (!m.primary, m.x, m.y));
    let mut monitors: Vec<MonitorInfo> = found
        .iter()
        .map(|m| {
            let name = conn
                .get_atom_name(m.name)
                .ok()
                .and_then(|cookie| cookie.reply().ok())
                .map(|reply| String::from_utf8_lossy(&reply.name).into_owned());
            MonitorInfo {
                id: 0,
                name: name.unwrap_or_default(),
                x: m.x.into(),
                y: m.y.into(),
                width: m.width,
                height: m.height,
                primary: m.primary,
            }
        })
        .collect();
    if monitors.is_empty() {
        monitors.push(MonitorInfo {
            id: 0,
            name: "X11-Root".to_owned(),
            x: 0,
            y: 0,
            width,
            height,
            primary: true,
        });
    }
    for (id, monitor) in (1..).zip(&mut monitors) {
        monitor.id = id;
    }
    monitors
}

/// Lists the monitors of the active display without capturing it. Empty if there is none.
pub fn list_monitors() -> Vec<MonitorInfo> {
    let Ok((conn, screen_num)) = x11rb::connect(None) else {
        return Vec::new();
    };
    conn.setup()
        .roots
        .get(screen_num)
        .map_or_else(Vec::new, |screen| {
            let size = (screen.width_in_pixels, screen.height_in_pixels);
            read_monitors(&conn, screen.root, size)
        })
}

/// The part of a `width x height` screen that `monitor` shows.
fn visible_part(monitor: &MonitorInfo, (width, height): (u16, u16)) -> Option<Rect> {
    let x = u16::try_from(monitor.x).ok()?;
    let y = u16::try_from(monitor.y).ok()?;
    let part = Rect::new(
        x,
        y,
        monitor.width.min(width.saturating_sub(x)),
        monitor.height.min(height.saturating_sub(y)),
    );
    (!part.is_empty()).then_some(part)
}

impl X11Capturer {
    /// How soon a monitor that was added or moved is noticed.
    const LAYOUT_CHECK: Duration = Duration::from_secs(1);

    /// Connects to the active X11 display (`$DISPLAY`) and queries root window geometry.
    pub fn new() -> Result<Self, ServerError> {
        let (conn, screen_num) = x11rb::connect(None).map_err(|err| {
            ServerError::Capture(format!("failed to connect to X11 display: {err}"))
        })?;
        let screen = conn
            .setup()
            .roots
            .get(screen_num)
            .ok_or_else(|| ServerError::Capture("X11 default screen not found".to_owned()))?;
        let root = screen.root;
        let width = screen.width_in_pixels;
        let height = screen.height_in_pixels;
        let (red_shift, green_shift, blue_shift) = find_root_visual_shifts(screen);

        let shm_available = shm::query_version(&conn).is_ok_and(|c| c.reply().is_ok());
        let shm = if shm_available {
            ShmSegment::create(&conn, width, height)
        } else {
            None
        };

        tracing::info!(
            target: "RfbServerCapture",
            width,
            height,
            shm = shm.is_some(),
            "Initialized native x11rb X11 capturer"
        );

        Ok(Self {
            monitors: read_monitors(&conn, root, (width, height)),
            monitors_read: Instant::now(),
            selected_monitor: None,
            conn,
            root,
            root_size: (width, height),
            area: ScreenArea {
                x: 0,
                y: 0,
                width,
                height,
            },
            red_shift,
            green_shift,
            blue_shift,
            shm_available,
            shm,
            buf: Vec::with_capacity(usize::from(width) * usize::from(height) * 4),
            differ: TileDiffer::new(),
        })
    }

    /// Finds the shared area again after the screen or its monitors changed.
    fn refresh_geometry(&mut self) -> Result<ScreenArea, ServerError> {
        let geom = self
            .conn
            .get_geometry(self.root)
            .map_err(|e| ServerError::Capture(format!("X11 get_geometry send failed: {e}")))?
            .reply()
            .map_err(|e| ServerError::Capture(format!("X11 get_geometry reply failed: {e}")))?;
        let (w, h) = (geom.width, geom.height);
        if w == 0 || h == 0 {
            return Err(ServerError::Capture(
                "X11 root window has zero size".to_owned(),
            ));
        }
        if (w, h) != self.root_size || self.monitors_read.elapsed() >= Self::LAYOUT_CHECK {
            self.root_size = (w, h);
            self.monitors = read_monitors(&self.conn, self.root, self.root_size);
            self.monitors_read = Instant::now();
        }
        let part = match self.selected_monitor {
            None => Rect::new(0, 0, w, h),
            // After it was unplugged only the primary one is shown, not everything.
            Some(index) => self
                .monitors
                .get(index)
                .or_else(|| self.monitors.first())
                .and_then(|monitor| visible_part(monitor, self.root_size))
                .ok_or_else(|| ServerError::Capture("the shared monitor is off".to_owned()))?,
        };
        let area = ScreenArea {
            x: part.x.into(),
            y: part.y.into(),
            width: part.width,
            height: part.height,
        };
        if area != self.area {
            self.differ.reset();
        }
        if (area.width, area.height) != (self.area.width, self.area.height) {
            if let Some(old) = self.shm.take() {
                old.detach(&self.conn);
            }
            if self.shm_available {
                self.shm = ShmSegment::create(&self.conn, area.width, area.height);
            }
        }
        self.area = area;
        Ok(area)
    }

    /// Where each monitor is when the whole screen is shared.
    fn screens(&self) -> Arc<[Rect]> {
        if self.selected_monitor.is_some() || self.monitors.len() < 2 {
            return Arc::default();
        }
        self.monitors
            .iter()
            .filter_map(|monitor| visible_part(monitor, self.root_size))
            .collect()
    }

    fn capture_raw_rgba(&mut self, area: ScreenArea) -> Result<(), ServerError> {
        let (w, h) = (area.width, area.height);
        // Positions on an X11 screen always fit.
        let x = i16::try_from(area.x).unwrap_or(i16::MAX);
        let y = i16::try_from(area.y).unwrap_or(i16::MAX);
        let pixel_count = usize::from(w) * usize::from(h);
        self.buf.clear();
        self.buf.reserve(pixel_count * 4);

        if let Some(ref shm) = self.shm
            && shm.width == w
            && shm.height == h
            && self
                .conn
                .shm_get_image(
                    self.root,
                    x,
                    y,
                    w,
                    h,
                    !0u32,
                    u8::from(ImageFormat::Z_PIXMAP),
                    shm.seg_id,
                    0,
                )
                .is_ok_and(|c| c.reply().is_ok())
        {
            unpack_x11_32bpp(
                shm.as_slice(),
                pixel_count,
                self.red_shift,
                self.green_shift,
                self.blue_shift,
                &mut self.buf,
            );
            return Ok(());
        }

        let reply = self
            .conn
            .get_image(ImageFormat::Z_PIXMAP, self.root, x, y, w, h, !0u32)
            .map_err(|e| ServerError::Capture(format!("X11 GetImage send failed: {e}")))?
            .reply()
            .map_err(|e| ServerError::Capture(format!("X11 GetImage reply failed: {e}")))?;
        unpack_x11_32bpp(
            &reply.data,
            pixel_count,
            self.red_shift,
            self.green_shift,
            self.blue_shift,
            &mut self.buf,
        );
        Ok(())
    }
}

impl Drop for X11Capturer {
    fn drop(&mut self) {
        if let Some(shm) = self.shm.take() {
            shm.detach(&self.conn);
        }
    }
}

impl ScreenCapturer for X11Capturer {
    fn backend_kind(&self) -> CaptureBackendKind {
        CaptureBackendKind::LinuxX11
    }

    fn dimensions(&self) -> (u16, u16) {
        (self.area.width, self.area.height)
    }

    fn pixel_order(&self) -> OutputPixelOrder {
        OutputPixelOrder::Rgba8
    }

    fn monitors(&self) -> Vec<MonitorInfo> {
        self.monitors.clone()
    }

    fn select_screens(&mut self, screens: SharedScreens) -> Result<(), ServerError> {
        self.selected_monitor = match screens {
            SharedScreens::Default | SharedScreens::All => None,
            SharedScreens::Monitor(index) if index < self.monitors.len() => Some(index),
            SharedScreens::Monitor(index) => {
                return Err(ServerError::Capture(format!(
                    "monitor index {index} out of range ({} displays)",
                    self.monitors.len()
                )));
            }
        };
        Ok(())
    }

    fn capture_frame(&mut self, force_full: bool) -> Result<Option<CapturedFrame>, ServerError> {
        let area = self.refresh_geometry()?;
        let (w, h) = (area.width, area.height);
        self.capture_raw_rgba(area)?;
        let mut dirty_rects = self.differ.diff(w, h, &self.buf);
        if force_full {
            dirty_rects = vec![Rect::new(0, 0, w, h)];
        }
        if dirty_rects.is_empty() {
            return Ok(None);
        }
        Ok(Some(CapturedFrame {
            width: w,
            height: h,
            origin: (area.x, area.y),
            screens: self.screens(),
            order: OutputPixelOrder::Rgba8,
            pixels: self.buf.clone().into(),
            move_rects: Vec::new(),
            dirty_rects,
            jpeg_tiles: JpegTiles::default(),
        }))
    }
}

fn find_root_visual_shifts(screen: &x11rb::protocol::xproto::Screen) -> (u32, u32, u32) {
    let visual: Option<&Visualtype> = screen
        .allowed_depths
        .iter()
        .find_map(|d| d.visuals.iter().find(|v| v.visual_id == screen.root_visual));
    if let Some(v) = visual {
        (
            v.red_mask.trailing_zeros().min(24),
            v.green_mask.trailing_zeros().min(24),
            v.blue_mask.trailing_zeros().min(24),
        )
    } else {
        (16, 8, 0)
    }
}

fn unpack_x11_32bpp(
    raw: &[u8],
    pixel_count: usize,
    r_shift: u32,
    g_shift: u32,
    b_shift: u32,
    out: &mut Vec<u8>,
) {
    for chunk in raw.as_chunks::<4>().0.iter().take(pixel_count) {
        let px = u32::from_ne_bytes(*chunk);
        let r = ((px >> r_shift) & 0xFF) as u8;
        let g = ((px >> g_shift) & 0xFF) as u8;
        let b = ((px >> b_shift) & 0xFF) as u8;
        out.extend_from_slice(&[r, g, b, 255]);
    }
}
