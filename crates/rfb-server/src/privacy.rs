//! Privacy Mode: physical screen blanking (`BlankablePixelBuffer` + custom `.jpg`/`.jpeg`
//! curtain image + Windows capture-excluded privacy curtain) and local input lock preserving
//! OS emergency `Ctrl+Alt+Del` escape (`P6.6`).

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use rfb_core::Rect;
use rfb_framebuffer::OutputPixelOrder;
use serde::{Deserialize, Serialize};
use zune_jpeg::JpegDecoder as ZuneJpeg;
use zune_jpeg::zune_core::colorspace::ColorSpace;
use zune_jpeg::zune_core::options::DecoderOptions;

use crate::capture::CapturedFrame;
use crate::encoder::JpegTiles;
use crate::rbac::ClientPermissions;

/// Maximum accepted custom JPEG privacy curtain file size (16 MiB).
const MAX_PRIVACY_JPEG_BYTES: usize = 16 * 1024 * 1024;

/// Configuration for Privacy Mode (`P6.6`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrivacyConfig {
    /// Blank physical monitors while an authorized viewer is connected.
    pub blank_screen: bool,
    /// Temporarily lock local keyboard and mouse input (`Ctrl+Alt+Del` always unlocks on Windows).
    pub lock_local_input: bool,
    /// Optional custom RGB solid colour for the blanking buffer / curtain (default: deep charcoal).
    pub curtain_rgb: [u8; 3],
    /// Optional path to a custom `.jpg` / `.jpeg` privacy curtain image (`RealVNC` `BlankScreen` image).
    #[serde(default)]
    pub curtain_jpeg_path: Option<PathBuf>,
    /// Optional custom privacy notice banner text.
    pub banner_text: String,
    /// If `true`, invoke real OS hooks (`BlockInput` / privacy curtain) when running on host desktop.
    /// Set `false` in headless tests so CI never locks host input!
    pub apply_os_hooks: bool,
}

impl Default for PrivacyConfig {
    fn default() -> Self {
        Self {
            blank_screen: false,
            lock_local_input: false,
            curtain_rgb: [15, 18, 24],
            curtain_jpeg_path: None,
            banner_text: "Remote session in progress — Press Ctrl+Alt+Del to unlock".to_owned(),
            apply_os_hooks: true,
        }
    }
}

/// Live Privacy Mode status snapshot reported to Tray UI and Broker IPC. Describes what the
/// computer really does, not what was asked for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct PrivacyStatus {
    /// Physical screen blanking is currently engaged.
    pub screen_blanked: bool,
    /// Local keyboard/mouse input lock is currently engaged.
    pub local_input_locked: bool,
    /// Whether the OS `BlockInput` hook succeeded (may be `false` without admin/UIPI privilege).
    pub os_input_lock_active: bool,
}

/// `RealVNC` `BlankablePixelBuffer` equivalent: wraps a captured frame and can overlay or
/// substitute a solid colour or custom `.jpg`/`.jpeg` privacy image for unauthorized observers.
#[derive(Debug, Clone)]
pub struct BlankablePixelBuffer {
    blank_rgb: [u8; 3],
    custom_rgba: Option<(u16, u16, Vec<u8>)>,
}

impl BlankablePixelBuffer {
    /// Creates a new [`BlankablePixelBuffer`] using solid colour `blank_rgb`.
    #[must_use]
    pub const fn new(blank_rgb: [u8; 3]) -> Self {
        Self {
            blank_rgb,
            custom_rgba: None,
        }
    }

    /// Installs a custom decoded RGBA privacy image (e.g. decoded from a JPEG banner).
    pub fn set_custom_image(&mut self, width: u16, height: u16, rgba: Vec<u8>) {
        if rgba.len() == usize::from(width) * usize::from(height) * 4 {
            self.custom_rgba = Some((width, height, rgba));
        }
    }

    /// Decodes a JPEG byte slice into an RGBA8 custom privacy curtain image.
    pub fn load_jpeg_bytes(&mut self, jpeg_bytes: &[u8]) -> Result<(u16, u16), String> {
        let (w, h, rgba) = decode_privacy_jpeg_rgba(jpeg_bytes)?;
        self.custom_rgba = Some((w, h, rgba));
        Ok((w, h))
    }

    /// Loads and decodes a `.jpg` or `.jpeg` privacy curtain image from disk
    /// (rejects non-JPEG extensions per `RealVNC` `os_blankscreen_err_not_jpeg`).
    pub fn load_jpeg_file(&mut self, path: &Path) -> Result<(u16, u16), String> {
        let (w, h, rgba) = load_privacy_jpeg_file_rgba(path)?;
        self.custom_rgba = Some((w, h, rgba));
        Ok((w, h))
    }

    /// Produces a blanked [`CapturedFrame`] matching `(width, height, order)`.
    ///
    /// If a custom JPEG/RGBA image is loaded, scales it smoothly to `(width, height)`.
    #[must_use]
    pub fn render_blank_frame(
        &self,
        width: u16,
        height: u16,
        order: OutputPixelOrder,
    ) -> CapturedFrame {
        let len = usize::from(width) * usize::from(height) * 4;
        let mut pixels = vec![0u8; len];
        if let Some((cw, ch, ref img)) = self.custom_rgba
            && cw > 0
            && ch > 0
            && width > 0
            && height > 0
        {
            let dst_w = usize::from(width);
            let dst_h = usize::from(height);
            let src_w = usize::from(cw);
            let src_h = usize::from(ch);
            for dy in 0..dst_h {
                let sy = (dy * src_h) / dst_h;
                for dx in 0..dst_w {
                    let sx = (dx * src_w) / dst_w;
                    let sp = (sy * src_w + sx) * 4;
                    let dp = (dy * dst_w + dx) * 4;
                    let px = order.pack_rgb(img[sp], img[sp + 1], img[sp + 2]);
                    pixels[dp..dp + 4].copy_from_slice(&px);
                }
            }
            return CapturedFrame {
                width,
                height,
                origin: (0, 0),
                order,
                pixels: pixels.into(),
                move_rects: Vec::new(),
                dirty_rects: vec![Rect::new(0, 0, width, height)],
                jpeg_tiles: JpegTiles::default(),
            };
        }

        let fill = order.pack_rgb(self.blank_rgb[0], self.blank_rgb[1], self.blank_rgb[2]);
        for px in pixels.as_chunks_mut::<4>().0 {
            px.copy_from_slice(&fill);
        }
        CapturedFrame {
            width,
            height,
            origin: (0, 0),
            order,
            pixels: pixels.into(),
            move_rects: Vec::new(),
            dirty_rects: vec![Rect::new(0, 0, width, height)],
            jpeg_tiles: JpegTiles::default(),
        }
    }
}

/// Validates extension (`.jpg`/`.jpeg`) and decodes a privacy curtain JPEG file into RGBA8.
pub fn load_privacy_jpeg_file_rgba(path: &Path) -> Result<(u16, u16, Vec<u8>), String> {
    let ext = path
        .extension()
        .and_then(|s| s.to_str())
        .map(str::to_ascii_lowercase)
        .unwrap_or_default();
    if ext != "jpg" && ext != "jpeg" {
        return Err("Privacy curtain image must be .jpg or .jpeg".to_owned());
    }
    let meta = std::fs::metadata(path)
        .map_err(|e| format!("failed to read privacy JPEG metadata: {e}"))?;
    if meta.len() > MAX_PRIVACY_JPEG_BYTES as u64 {
        return Err("Privacy curtain JPEG exceeds 16 MiB limit".to_owned());
    }
    let bytes =
        std::fs::read(path).map_err(|e| format!("failed to read privacy JPEG file: {e}"))?;
    decode_privacy_jpeg_rgba(&bytes)
}

/// Decodes raw JPEG bytes into `(width, height, rgba8)` for privacy screen blanking.
pub fn decode_privacy_jpeg_rgba(jpeg_bytes: &[u8]) -> Result<(u16, u16, Vec<u8>), String> {
    const MAX_PRIVACY_DIM: usize = 8192;
    if jpeg_bytes.len() > MAX_PRIVACY_JPEG_BYTES {
        return Err("Privacy curtain JPEG exceeds 16 MiB limit".to_owned());
    }
    let options = DecoderOptions::default()
        .set_max_width(MAX_PRIVACY_DIM)
        .set_max_height(MAX_PRIVACY_DIM)
        .jpeg_set_out_colorspace(ColorSpace::RGB);
    let mut jpg = ZuneJpeg::new_with_options(std::io::Cursor::new(jpeg_bytes), options);
    jpg.decode_headers()
        .map_err(|e| format!("invalid JPEG privacy curtain header: {e}"))?;
    let (w, h) = jpg
        .dimensions()
        .ok_or_else(|| "JPEG header did not contain image dimensions".to_owned())?;
    if w == 0 || h == 0 || w > MAX_PRIVACY_DIM || h > MAX_PRIVACY_DIM {
        return Err(format!(
            "JPEG privacy curtain dimensions {w}x{h} out of allowed bounds"
        ));
    }
    let pixels = jpg
        .decode()
        .map_err(|e| format!("invalid JPEG privacy curtain image: {e}"))?;
    let width = u16::try_from(w).map_err(|_| "JPEG width exceeds u16".to_owned())?;
    let height = u16::try_from(h).map_err(|_| "JPEG height exceeds u16".to_owned())?;
    let pixel_count = w.saturating_mul(h);

    let mut rgba = Vec::with_capacity(pixel_count.saturating_mul(4));
    if pixels.len() >= pixel_count.saturating_mul(3) {
        for px in pixels.as_chunks::<3>().0.iter().take(pixel_count) {
            rgba.extend_from_slice(&[px[0], px[1], px[2], 255]);
        }
    } else if pixels.len() == pixel_count {
        for &luma in &pixels {
            rgba.extend_from_slice(&[luma, luma, luma, 255]);
        }
    } else {
        return Err("decoded JPEG pixel buffer truncated".to_owned());
    }

    Ok((width, height, rgba))
}

/// Connected viewers whose role allows each part of Privacy Mode.
#[derive(Debug, Default)]
struct PrivacyViewers {
    may_blank: usize,
    may_lock: usize,
    /// What should be engaged now, whether or not the OS allowed it.
    want_blank: bool,
    want_lock: bool,
}

/// Manages host Privacy Mode (screen blanking + local input lock) with guaranteed `Drop` release
/// so the host machine can never remain locked after the last remote viewer disconnects.
///
/// Each part is engaged only while it is enabled in the [`PrivacyConfig`] and at least one
/// connected viewer has the matching permission.
#[derive(Debug)]
pub struct PrivacyController {
    config: Mutex<PrivacyConfig>,
    /// Held while a change is applied, so concurrent changes cannot leave the OS hooks in a
    /// different state than the flags.
    viewers: Mutex<PrivacyViewers>,
    screen_blanked: AtomicBool,
    local_input_locked: AtomicBool,
    os_input_lock_active: AtomicBool,
    #[cfg(windows)]
    curtain_stop: Mutex<Option<Arc<AtomicBool>>>,
}

impl PrivacyController {
    /// Creates a new [`PrivacyController`] with `config`.
    #[must_use]
    pub fn new(config: PrivacyConfig) -> Self {
        Self {
            config: Mutex::new(config),
            viewers: Mutex::default(),
            screen_blanked: AtomicBool::new(false),
            local_input_locked: AtomicBool::new(false),
            os_input_lock_active: AtomicBool::new(false),
            #[cfg(windows)]
            curtain_stop: Mutex::new(None),
        }
    }

    /// Returns a cloned snapshot of the current [`PrivacyConfig`].
    #[must_use]
    pub fn config(&self) -> PrivacyConfig {
        self.config.lock().map(|g| g.clone()).unwrap_or_default()
    }

    /// Replaces the live [`PrivacyConfig`] and applies it to the viewers connected now. Without
    /// a viewer it only takes effect when the next one connects.
    pub fn update_config(&self, new_cfg: PrivacyConfig) -> PrivacyStatus {
        let mut viewers = self.lock_viewers();
        *self.config.lock().unwrap_or_else(PoisonError::into_inner) = new_cfg;
        self.refresh(&mut viewers);
        self.status()
    }

    /// Registers a connected viewer and engages the parts of Privacy Mode its permissions allow.
    /// They are released when the last such viewer drops its lease.
    #[must_use]
    pub fn viewer_connected(self: &Arc<Self>, permissions: ClientPermissions) -> PrivacyLease {
        let lease = PrivacyLease {
            controller: Arc::clone(self),
            may_blank: permissions.screen_blanking,
            may_lock: permissions.local_input_lock,
        };
        let mut viewers = self.lock_viewers();
        viewers.may_blank += usize::from(lease.may_blank);
        viewers.may_lock += usize::from(lease.may_lock);
        self.refresh(&mut viewers);
        lease
    }

    /// A poisoned lock must not stop a release, or the host would stay locked.
    fn lock_viewers(&self) -> MutexGuard<'_, PrivacyViewers> {
        self.viewers.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn refresh(&self, viewers: &mut PrivacyViewers) {
        let cfg = self.config();
        viewers.want_blank = cfg.blank_screen && viewers.may_blank > 0;
        viewers.want_lock = cfg.lock_local_input && viewers.may_lock > 0;
        self.apply(viewers, &cfg);
    }

    /// Describes the parts of Privacy Mode that should be on but are not, because the operating
    /// system refused them.
    #[must_use]
    pub fn shortfall(&self) -> Option<String> {
        let viewers = self.lock_viewers();
        let status = self.status();
        let mut missing = Vec::new();
        if viewers.want_blank && !status.screen_blanked {
            missing.push("the screen could not be blanked and stays visible");
        }
        if viewers.want_lock && !status.local_input_locked {
            missing.push("the local keyboard and mouse could not be locked");
        }
        (!missing.is_empty()).then(|| missing.join("; "))
    }

    /// Returns the current [`PrivacyStatus`].
    #[must_use]
    pub fn status(&self) -> PrivacyStatus {
        PrivacyStatus {
            screen_blanked: self.screen_blanked.load(Ordering::SeqCst),
            local_input_locked: self.local_input_locked.load(Ordering::SeqCst),
            os_input_lock_active: self.os_input_lock_active.load(Ordering::SeqCst),
        }
    }

    /// Engages or disengages physical screen blanking and/or local input lock right away,
    /// regardless of connected viewers. The next viewer or configuration change overrides it.
    pub fn set_privacy(&self, blank_screen: bool, lock_local_input: bool) -> PrivacyStatus {
        let mut viewers = self.lock_viewers();
        viewers.want_blank = blank_screen;
        viewers.want_lock = lock_local_input;
        self.apply(&viewers, &self.config());
        self.status()
    }

    /// Brings the OS hooks in line with what is wanted. A part the OS refused is tried again at
    /// the next change. The caller holds the `viewers` lock.
    fn apply(&self, viewers: &PrivacyViewers, cfg: &PrivacyConfig) {
        let (blank, lock) = (viewers.want_blank, viewers.want_lock);
        if self.screen_blanked.load(Ordering::SeqCst) != blank {
            let on = if cfg.apply_os_hooks {
                self.apply_screen_blanking_os(blank, cfg)
            } else {
                blank
            };
            self.screen_blanked.store(on, Ordering::SeqCst);
        }
        if self.local_input_locked.load(Ordering::SeqCst) != lock {
            let on = if cfg.apply_os_hooks {
                apply_local_input_lock_os(lock) && lock
            } else {
                lock
            };
            self.local_input_locked.store(on, Ordering::SeqCst);
            self.os_input_lock_active
                .store(on && cfg.apply_os_hooks, Ordering::SeqCst);
            if lock && !on {
                tracing::warn!(target: "Privacy", "Local input could not be locked; administrator rights may be needed");
            }
        }
    }

    /// Immediately releases both screen blanking and local input lock (safe emergency release).
    pub fn release_all(&self) {
        let _ = self.set_privacy(false, false);
    }

    /// Shows or removes the curtain. Returns whether it is up.
    #[cfg(windows)]
    fn apply_screen_blanking_os(&self, enable: bool, cfg: &PrivacyConfig) -> bool {
        /// Longer than creating a window can take unless something is badly wrong.
        const START_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(3);

        let mut curtain = self
            .curtain_stop
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if let Some(previous) = curtain.take() {
            previous.store(true, Ordering::SeqCst);
        }
        if !enable {
            return false;
        }
        let curtain_rgb = cfg.curtain_rgb;
        let decoded_bgra = cfg.curtain_jpeg_path.as_deref().and_then(|p| {
            match load_privacy_jpeg_file_rgba(p) {
                Ok((w, h, rgba)) => {
                    let mut bgra = Vec::with_capacity(rgba.len());
                    for px in rgba.as_chunks::<4>().0 {
                        bgra.extend_from_slice(&[px[2], px[1], px[0], 255]);
                    }
                    Some((i32::from(w), i32::from(h), bgra))
                }
                Err(err) => {
                    tracing::warn!(target: "Privacy", path = %p.display(), %err, "Failed to load custom JPEG curtain; using solid colour");
                    None
                }
            }
        });
        let stop = Arc::new(AtomicBool::new(false));
        let (ready, started) = std::sync::mpsc::sync_channel(1);
        let stop_curtain = Arc::clone(&stop);
        let spawned = std::thread::Builder::new()
            .name("rfb-privacy-curtain".to_owned())
            .spawn(move || {
                run_windows_privacy_curtain(
                    &stop_curtain,
                    virtual_desktop(),
                    curtain_rgb,
                    decoded_bgra,
                    &ready,
                );
            });
        let result = spawned.map_err(|err| err.to_string()).and_then(|_| {
            started
                .recv_timeout(START_TIMEOUT)
                .unwrap_or_else(|err| Err(err.to_string()))
        });
        if let Err(reason) = result {
            // Also ends a curtain that comes up late.
            stop.store(true, Ordering::SeqCst);
            tracing::warn!(target: "Privacy", %reason, "The screen could not be blanked");
            return false;
        }
        *curtain = Some(stop);
        true
    }

    #[cfg(not(windows))]
    #[allow(clippy::unused_self)]
    fn apply_screen_blanking_os(&self, enable: bool, _cfg: &PrivacyConfig) -> bool {
        if enable {
            tracing::warn!(target: "Privacy", "Blanking the screen is only supported on Windows");
        }
        false
    }
}

/// Keeps Privacy Mode available to one connected viewer until dropped.
#[derive(Debug)]
pub struct PrivacyLease {
    controller: Arc<PrivacyController>,
    may_blank: bool,
    may_lock: bool,
}

impl Drop for PrivacyLease {
    fn drop(&mut self) {
        let mut viewers = self.controller.lock_viewers();
        viewers.may_blank -= usize::from(self.may_blank);
        viewers.may_lock -= usize::from(self.may_lock);
        self.controller.refresh(&mut viewers);
    }
}

impl Drop for PrivacyController {
    fn drop(&mut self) {
        self.release_all();
    }
}

#[cfg(windows)]
#[allow(unsafe_code)]
fn apply_local_input_lock_os(lock: bool) -> bool {
    use windows::Win32::UI::Input::KeyboardAndMouse::BlockInput;
    // Windows guarantees `Ctrl+Alt+Del` ALWAYS bypasses `BlockInput(TRUE)` as an emergency escape.
    // Only the thread that took the lock can release it, so both calls run on the same thread.
    crate::input::os_thread::run(move || {
        // SAFETY: `BlockInput` takes a plain `BOOL`.
        unsafe { BlockInput(lock).is_ok() }
    })
    .unwrap_or(false)
}

#[cfg(not(windows))]
fn apply_local_input_lock_os(_lock: bool) -> bool {
    false
}

/// Position and size of all monitors together.
#[cfg(windows)]
#[allow(unsafe_code)]
fn virtual_desktop() -> (i32, i32, i32, i32) {
    use windows::Win32::UI::WindowsAndMessaging::{
        GetSystemMetrics, SM_CXVIRTUALSCREEN, SM_CYVIRTUALSCREEN, SM_XVIRTUALSCREEN,
        SM_YVIRTUALSCREEN,
    };
    // SAFETY: `GetSystemMetrics` has no preconditions.
    unsafe {
        (
            GetSystemMetrics(SM_XVIRTUALSCREEN),
            GetSystemMetrics(SM_YVIRTUALSCREEN),
            GetSystemMetrics(SM_CXVIRTUALSCREEN).max(640),
            GetSystemMetrics(SM_CYVIRTUALSCREEN).max(480),
        )
    }
}

/// Shows a topmost Windows privacy curtain excluded from DXGI/GDI screen capture via
/// `SetWindowDisplayAffinity(WDA_EXCLUDEFROMCAPTURE)` so physical onlookers see a blank screen
/// (or custom `.jpg`/`.jpeg` curtain image) while remote admins continue viewing the live desktop.
///
/// Clicks pass through it, so viewers can use the windows underneath, and it never takes the
/// keyboard focus. Reports to `ready` whether the curtain is up, then runs until `stop`.
#[cfg(windows)]
#[allow(unsafe_code, clippy::too_many_lines)]
fn run_windows_privacy_curtain(
    stop: &AtomicBool,
    (left, top, width, height): (i32, i32, i32, i32),
    curtain_rgb: [u8; 3],
    custom_bgra: Option<(i32, i32, Vec<u8>)>,
    ready: &std::sync::mpsc::SyncSender<Result<(), String>>,
) {
    use windows::Win32::Foundation::{COLORREF, HWND, LPARAM, LRESULT, WPARAM};
    use windows::Win32::Graphics::Gdi::{
        BI_RGB, BITMAPINFO, BITMAPINFOHEADER, BeginPaint, CreateSolidBrush, DIB_RGB_COLORS,
        DeleteObject, EndPaint, PAINTSTRUCT, SRCCOPY, StretchDIBits,
    };
    use windows::Win32::System::LibraryLoader::GetModuleHandleW;
    use windows::Win32::UI::WindowsAndMessaging::{
        CreateWindowExW, DefWindowProcW, DestroyWindow, DispatchMessageW, GetClientRect, LWA_ALPHA,
        MSG, PM_REMOVE, PeekMessageW, RegisterClassW, SW_SHOWNOACTIVATE,
        SetLayeredWindowAttributes, SetWindowDisplayAffinity, ShowWindow, TranslateMessage,
        WDA_EXCLUDEFROMCAPTURE, WM_PAINT, WNDCLASSW, WS_EX_LAYERED, WS_EX_NOACTIVATE,
        WS_EX_TOOLWINDOW, WS_EX_TOPMOST, WS_EX_TRANSPARENT, WS_POPUP,
    };
    use windows::core::w;

    thread_local! {
        static CURTAIN_IMG: std::cell::RefCell<Option<(i32, i32, Vec<u8>)>> = const { std::cell::RefCell::new(None) };
    }

    unsafe extern "system" fn wnd_proc(
        hwnd: HWND,
        msg: u32,
        wparam: WPARAM,
        lparam: LPARAM,
    ) -> LRESULT {
        if msg == WM_PAINT {
            // SAFETY: Standard Win32 WM_PAINT BeginPaint/StretchDIBits/EndPaint sequence.
            unsafe {
                let mut ps = PAINTSTRUCT::default();
                let hdc = BeginPaint(hwnd, &raw mut ps);
                if !hdc.is_invalid() {
                    let mut rc = windows::Win32::Foundation::RECT::default();
                    let _ = GetClientRect(hwnd, &raw mut rc);
                    let dst_w = (rc.right - rc.left).max(1);
                    let dst_h = (rc.bottom - rc.top).max(1);
                    CURTAIN_IMG.with(|cell| {
                        if let Some((img_w, img_h, ref bgra)) = *cell.borrow() {
                            let bmi = BITMAPINFO {
                                bmiHeader: BITMAPINFOHEADER {
                                    biSize: u32::try_from(std::mem::size_of::<BITMAPINFOHEADER>())
                                        .unwrap_or(40),
                                    biWidth: img_w,
                                    biHeight: -img_h, // top-down DIB
                                    biPlanes: 1,
                                    biBitCount: 32,
                                    biCompression: BI_RGB.0,
                                    ..BITMAPINFOHEADER::default()
                                },
                                ..BITMAPINFO::default()
                            };
                            let _ = StretchDIBits(
                                hdc,
                                0,
                                0,
                                dst_w,
                                dst_h,
                                0,
                                0,
                                img_w,
                                img_h,
                                Some(bgra.as_ptr().cast()),
                                &raw const bmi,
                                DIB_RGB_COLORS,
                                SRCCOPY,
                            );
                        }
                    });
                    let _ = EndPaint(hwnd, &raw const ps);
                    return LRESULT(0);
                }
            }
        }
        // SAFETY: Delegates remaining messages directly to `DefWindowProcW`.
        unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) }
    }

    CURTAIN_IMG.with(|cell| {
        *cell.borrow_mut() = custom_bgra;
    });

    // SAFETY: All Win32 window handles and brushes are created and destroyed on this thread.
    unsafe {
        let hinstance = match GetModuleHandleW(None) {
            Ok(hinstance) => hinstance,
            Err(err) => {
                let _ = ready.send(Err(format!("no module handle: {err}")));
                return;
            }
        };
        let colorref = COLORREF(
            u32::from(curtain_rgb[0])
                | (u32::from(curtain_rgb[1]) << 8)
                | (u32::from(curtain_rgb[2]) << 16),
        );
        let brush = CreateSolidBrush(colorref);
        let class_name = w!("RustVncPrivacyCurtain");
        let wc = WNDCLASSW {
            lpfnWndProc: Some(wnd_proc),
            hInstance: hinstance.into(),
            hbrBackground: brush,
            lpszClassName: class_name,
            ..WNDCLASSW::default()
        };
        let _ = RegisterClassW(&raw const wc);

        let hwnd = match CreateWindowExW(
            WS_EX_TOPMOST
                | WS_EX_TOOLWINDOW
                | WS_EX_NOACTIVATE
                // Together these two let the mouse reach windows of other programs below.
                | WS_EX_LAYERED
                | WS_EX_TRANSPARENT,
            class_name,
            w!("RustVNC Privacy Mode"),
            WS_POPUP,
            left,
            top,
            width,
            height,
            None,
            None,
            Some(hinstance.into()),
            None,
        ) {
            Ok(hwnd) => hwnd,
            Err(err) => {
                let _ = DeleteObject(brush.into());
                let _ = ready.send(Err(format!("no curtain window: {err}")));
                return;
            }
        };

        // Exclude curtain from screen capture so the remote admin sees the live desktop underneath.
        // Without that viewers would only see the curtain, so it must not go up.
        let prepared = SetLayeredWindowAttributes(hwnd, COLORREF(0), 255, LWA_ALPHA)
            .and_then(|()| SetWindowDisplayAffinity(hwnd, WDA_EXCLUDEFROMCAPTURE));
        if let Err(err) = prepared {
            let _ = DestroyWindow(hwnd);
            let _ = DeleteObject(brush.into());
            let _ = ready.send(Err(format!("curtain cannot be hidden from viewers: {err}")));
            return;
        }
        let _ = ShowWindow(hwnd, SW_SHOWNOACTIVATE);
        let _ = ready.send(Ok(()));

        let mut msg = MSG::default();
        while !stop.load(Ordering::SeqCst) {
            while PeekMessageW(&raw mut msg, Some(hwnd), 0, 0, PM_REMOVE).as_bool() {
                let _ = TranslateMessage(&raw const msg);
                DispatchMessageW(&raw const msg);
            }
            std::thread::sleep(std::time::Duration::from_millis(25));
        }

        let _ = DestroyWindow(hwnd);
        let _ = DeleteObject(brush.into());
    }

    CURTAIN_IMG.with(|cell| {
        *cell.borrow_mut() = None;
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rbac::Role;

    fn minimal_1x1_jpeg() -> Vec<u8> {
        vec![
            0xFF, 0xD8, 0xFF, 0xE0, 0x00, 0x10, b'J', b'F', b'I', b'F', 0x00, 0x01, 0x01, 0x00,
            0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0xFF, 0xDB, 0x00, 0x43, 0x00, 1, 1, 1, 1, 1, 1, 1,
            1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
            1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
            0xFF, 0xC0, 0x00, 0x0B, 0x08, 0x00, 0x01, 0x00, 0x01, 0x01, 0x01, 0x11, 0x00, 0xFF,
            0xC4, 0x00, 0x14, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xFF, 0xC4, 0x00, 0x14, 0x10, 0x01, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0xFF, 0xDA, 0x00, 0x08, 0x01, 0x01, 0x00, 0x00, 0x3F, 0x00, 0x00, 0xFF, 0xD9,
        ]
    }

    #[test]
    fn privacy_controller_toggles_and_auto_releases_on_drop() {
        let ctrl = PrivacyController::new(PrivacyConfig {
            apply_os_hooks: false,
            ..PrivacyConfig::default()
        });
        assert!(!ctrl.status().screen_blanked);
        let st = ctrl.set_privacy(true, true);
        assert!(st.screen_blanked && st.local_input_locked);
        ctrl.release_all();
        assert!(!ctrl.status().screen_blanked && !ctrl.status().local_input_locked);
    }

    /// A 1x1 window outside every monitor, so the test never covers the screen.
    #[cfg(windows)]
    #[test]
    #[allow(unsafe_code)]
    fn curtain_is_hidden_from_capture_and_lets_clicks_through()
    -> Result<(), Box<dyn std::error::Error>> {
        use windows::Win32::UI::WindowsAndMessaging::{
            FindWindowW, GWL_EXSTYLE, GetWindowDisplayAffinity, GetWindowLongW,
            WDA_EXCLUDEFROMCAPTURE, WS_EX_LAYERED, WS_EX_NOACTIVATE, WS_EX_TRANSPARENT,
        };
        use windows::core::w;

        let stop = Arc::new(AtomicBool::new(false));
        let (ready, started) = std::sync::mpsc::sync_channel(1);
        let curtain = std::thread::spawn({
            let stop = Arc::clone(&stop);
            move || run_windows_privacy_curtain(&stop, (-32000, -32000, 1, 1), [0; 3], None, &ready)
        });
        started.recv_timeout(std::time::Duration::from_secs(10))??;
        // SAFETY: Read-only queries with a valid out pointer.
        let (affinity, style) = unsafe {
            let hwnd = FindWindowW(w!("RustVncPrivacyCurtain"), None)?;
            let mut affinity = 0;
            GetWindowDisplayAffinity(hwnd, &raw mut affinity)?;
            (affinity, GetWindowLongW(hwnd, GWL_EXSTYLE).cast_unsigned())
        };
        stop.store(true, Ordering::SeqCst);
        assert!(curtain.join().is_ok());
        assert_eq!(affinity, WDA_EXCLUDEFROMCAPTURE.0);
        let wanted = (WS_EX_TRANSPARENT | WS_EX_LAYERED | WS_EX_NOACTIVATE).0;
        assert_eq!(style & wanted, wanted);
        Ok(())
    }

    #[cfg(not(windows))]
    #[test]
    fn unsupported_privacy_mode_is_reported_instead_of_claimed() {
        let ctrl = Arc::new(PrivacyController::new(PrivacyConfig {
            blank_screen: true,
            lock_local_input: true,
            ..PrivacyConfig::default()
        }));
        assert_eq!(ctrl.shortfall(), None);
        let viewer = ctrl.viewer_connected(Role::Admin.default_permissions());
        assert_eq!(ctrl.status(), PrivacyStatus::default());
        assert!(ctrl.shortfall().is_some());
        drop(viewer);
        assert_eq!(ctrl.shortfall(), None);
    }

    #[test]
    fn privacy_follows_live_settings_only_while_a_permitted_viewer_is_connected() {
        let cfg = |blank_screen, lock_local_input| PrivacyConfig {
            blank_screen,
            lock_local_input,
            apply_os_hooks: false,
            ..PrivacyConfig::default()
        };
        let engaged = |status: PrivacyStatus| (status.screen_blanked, status.local_input_locked);
        let ctrl = Arc::new(PrivacyController::new(cfg(false, false)));

        // Turning it on with nobody connected must not touch the host.
        assert_eq!(engaged(ctrl.update_config(cfg(true, true))), (false, false));
        let observer = ctrl.viewer_connected(Role::ViewOnly.default_permissions());
        assert_eq!(engaged(ctrl.status()), (false, false));

        // The setting changed after startup applies, also for a viewer that is not the first.
        let admin = ctrl.viewer_connected(Role::Admin.default_permissions());
        assert_eq!(engaged(ctrl.status()), (true, true));
        assert_eq!(engaged(ctrl.update_config(cfg(true, false))), (true, false));
        assert_eq!(engaged(ctrl.update_config(cfg(true, true))), (true, true));

        let second = ctrl.viewer_connected(Role::Admin.default_permissions());
        drop(admin);
        assert_eq!(engaged(ctrl.status()), (true, true));
        drop(second);
        assert_eq!(engaged(ctrl.status()), (false, false));
        drop(observer);
        assert_eq!(engaged(ctrl.status()), (false, false));
    }

    #[test]
    fn blankable_pixel_buffer_decodes_and_scales_jpeg_curtain() -> Result<(), String> {
        let mut blanker = BlankablePixelBuffer::new([10, 20, 30]);
        let (w, h) = blanker.load_jpeg_bytes(&minimal_1x1_jpeg())?;
        assert_eq!((w, h), (1, 1));

        // Scales 1x1 JPEG cleanly up to 8x6 target framebuffer
        let frame = blanker.render_blank_frame(8, 6, OutputPixelOrder::Rgba8);
        assert_eq!(frame.pixels.len(), 8 * 6 * 4);
        assert_eq!(frame.pixels[3], 255);
        assert!(frame.pixels[0] >= 120 && frame.pixels[0] <= 136);

        // Rejects non-JPEG extensions per RealVNC `os_blankscreen_err_not_jpeg`
        assert!(blanker.load_jpeg_file(Path::new("curtain.png")).is_err());
        Ok(())
    }
}
