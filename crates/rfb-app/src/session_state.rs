//! Per-session UI state, scaling/zoom/bump-scroll geometry, multi-monitor cropping,
//! special key combos, chat history, and auto-reconnect backoff state.

use std::time::{Duration, Instant};

use rfb_client::{
    ClipboardConfig, CursorShape, QueueSender, SessionInfo, SessionInput, SessionStats,
    SharedFramebuffer,
};
use rfb_config::HistoryEntry;
use rfb_core::keysym::sym;
use rfb_core::{CloseReason, Screen, XvpCode};
use rfb_crypto::EncryptionLevel;
use rfb_decode::QualityMode;
use std::sync::Arc;
use tokio_util::sync::CancellationToken;
use zeroize::Zeroizing;

use crate::annotation::AnnotationState;
use crate::audio::AudioEngine;
use crate::file_manager::FileManagerState;
use crate::input::{KeyboardState, ScrollAccumulator, TranslatedKey};
use crate::launch::{EncodingPreset, LaunchOptions};
use crate::recorder::{RecorderConfig, ScreenRecorder};
use crate::viewer::CursorMode;

/// Viewport scaling modes supported by the session toolbar.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum ScalingMode {
    /// Fit entire remote desktop/monitor inside viewport preserving aspect ratio.
    Fit,
    /// Native 1:1 pixel scaling (100%) with pan/scrollbars and edge bump-scroll.
    Actual100,
    /// Fill entire viewport preserving aspect ratio (crops overflow, pan enabled).
    AspectFill,
    /// Custom zoom factor (`0.25..=4.0`).
    Custom(f32),
}

impl ScalingMode {
    /// Parses a stored bookmark scaling string (`Fit`, `Actual`, `Fill`, or percentage).
    #[must_use]
    pub fn from_bookmark_str(s: &str) -> Self {
        match s.trim().to_ascii_lowercase().as_str() {
            "actual" | "100%" | "actual100" => Self::Actual100,
            "fill" | "aspectfill" => Self::AspectFill,
            other => other
                .trim_end_matches('%')
                .parse::<f32>()
                .ok()
                .map_or(Self::Fit, |pct| {
                    Self::Custom((pct / 100.0).clamp(0.25, 4.0))
                }),
        }
    }

    /// Serializes this mode into a bookmark-friendly string.
    #[must_use]
    pub fn to_bookmark_str(self) -> String {
        match self {
            Self::Fit => "Fit".to_owned(),
            Self::Actual100 => "Actual".to_owned(),
            Self::AspectFill => "Fill".to_owned(),
            Self::Custom(z) => {
                #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
                let pct = (z * 100.0).round() as u32;
                format!("{pct}%")
            }
        }
    }
}

/// Selected remote monitor view (`All` virtual desktop or one specific screen).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum MonitorSelection {
    /// Show entire combined virtual desktop.
    #[default]
    All,
    /// Crop viewport & pointer mapping to `screens[index]`.
    Single(usize),
}

/// Special remote key combinations available from the toolbar and F8 menu.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SpecialKeyCombo {
    /// `Ctrl + Alt + Delete`
    CtrlAltDel,
    /// `Alt + Tab`
    AltTab,
    /// `Super / Windows` key tap
    WinSuper,
    /// `Print Screen`
    PrintScreen,
    /// `Ctrl + Shift + Esc` (Windows Task Manager)
    CtrlShiftEsc,
    /// `Alt + F4`
    AltF4,
}

impl SpecialKeyCombo {
    /// Returns the ordered `(down, keysym)` sequence for this key combination.
    #[must_use]
    pub fn key_sequence(self) -> Vec<(bool, u32)> {
        match self {
            Self::CtrlAltDel => vec![
                (true, sym::CONTROL_L),
                (true, sym::ALT_L),
                (true, sym::DELETE),
                (false, sym::DELETE),
                (false, sym::ALT_L),
                (false, sym::CONTROL_L),
            ],
            Self::AltTab => vec![
                (true, sym::ALT_L),
                (true, sym::TAB),
                (false, sym::TAB),
                (false, sym::ALT_L),
            ],
            Self::WinSuper => vec![(true, sym::SUPER_L), (false, sym::SUPER_L)],
            Self::PrintScreen => vec![(true, sym::PRINT), (false, sym::PRINT)],
            Self::CtrlShiftEsc => vec![
                (true, sym::CONTROL_L),
                (true, sym::SHIFT_L),
                (true, sym::ESCAPE),
                (false, sym::ESCAPE),
                (false, sym::SHIFT_L),
                (false, sym::CONTROL_L),
            ],
            Self::AltF4 => vec![
                (true, sym::ALT_L),
                (true, sym::F1 + 3),
                (false, sym::F1 + 3),
                (false, sym::ALT_L),
            ],
        }
    }
}

/// One message in the in-session chat transcript.
#[derive(Debug, Clone)]
pub struct ChatMessage {
    /// `true` if sent by local viewer, `false` if received from remote peer.
    pub from_local: bool,
    /// Message text.
    pub text: String,
    /// Local wall-clock label (`HH:MM:SS`).
    pub timestamp: String,
}

/// A connection that the server closed after at least this long without input was probably
/// closed for being idle. The shortest limit in common use is five minutes; the server measures
/// a little less than the viewer does.
const IDLE_CLOSE: Duration = Duration::from_secs(4 * 60 + 50);

/// Auto-reconnect exponential backoff state displayed when a session drops unexpectedly.
#[derive(Debug, Clone)]
pub struct ReconnectState {
    /// Attempt counter (`1`, `2`, `3`, ...).
    pub attempt: u32,
    /// Instant when the next reconnect attempt will automatically trigger. `None` waits for the
    /// user.
    pub next_attempt_at: Option<Instant>,
    /// Current delay in seconds (`2 -> 4 -> 8 -> 16 -> 30`).
    pub delay_secs: u64,
    /// Options of the new connection.
    pub options: LaunchOptions,
}

impl ReconnectState {
    /// Computes exponential backoff duration (`2s, 4s, 8s, 16s, capped at 30s`).
    #[must_use]
    pub const fn backoff_secs(attempt: u32) -> u64 {
        let shift = if attempt == 0 {
            0
        } else if attempt > 4 {
            4
        } else {
            attempt - 1
        };
        let secs = 2u64 << shift;
        if secs > 30 { 30 } else { secs }
    }

    /// The first attempt after `session` was closed.
    #[must_use]
    pub fn after_close(session: &SessionTab, reason: CloseReason) -> Self {
        let delay_secs = Self::backoff_secs(1);
        // Reconnecting by itself would keep a forgotten session open forever.
        let idle = reason == CloseReason::RemoteDisconnect
            && !session.view_only
            && session.last_input.elapsed() >= IDLE_CLOSE;
        Self {
            attempt: 1,
            next_attempt_at: (!idle).then(|| Instant::now() + Duration::from_secs(delay_secs)),
            delay_secs,
            options: LaunchOptions::from_session(session),
        }
    }

    /// Seconds until the next automatic attempt, if there will be one.
    #[must_use]
    pub fn remaining_secs(&self) -> Option<u64> {
        let next = self.next_attempt_at?;
        Some(next.saturating_duration_since(Instant::now()).as_secs())
    }
}

/// Computed GPU viewport geometry for rendering and pointer coordinate translation.
#[derive(Debug, Clone, Copy)]
pub struct ViewportLayout {
    /// On-screen `egui::Rect` where the visible remote region is drawn.
    pub image_rect: egui::Rect,
    /// Normalized texture UV rectangle `(min, max)` corresponding to `image_rect`.
    pub uv_rect: egui::Rect,
    /// Framebuffer pixel origin `(x, y)` of the top-left corner of `image_rect`.
    pub crop_origin: (f32, f32),
    /// Framebuffer pixel dimensions `(w, h)` mapped across `image_rect`.
    pub crop_size: (f32, f32),
    /// Maximum horizontal pan offset in logical pixels (0 when fully visible).
    pub max_pan_x: f32,
    /// Maximum vertical pan offset in logical pixels (0 when fully visible).
    pub max_pan_y: f32,
}

/// Computes the exact rendering rect, UV crop, and framebuffer mapping for `avail_rect` given
/// framebuffer size, active monitor crop, scaling mode, and current pan offset.
#[must_use]
pub fn compute_viewport_layout(
    avail_rect: egui::Rect,
    fb_w: u16,
    fb_h: u16,
    screens: &[Screen],
    monitor: MonitorSelection,
    scaling: ScalingMode,
    pan: &mut egui::Vec2,
) -> ViewportLayout {
    let total_w = f32::from(fb_w.max(1));
    let total_h = f32::from(fb_h.max(1));

    let (mon_x, mon_y, mon_w, mon_h) = match monitor {
        MonitorSelection::Single(idx) => {
            screens.get(idx).map_or((0.0, 0.0, total_w, total_h), |s| {
                let sx = f32::from(s.x).clamp(0.0, total_w - 1.0);
                let sy = f32::from(s.y).clamp(0.0, total_h - 1.0);
                let sw = f32::from(s.width.max(1)).min(total_w - sx).max(1.0);
                let sh = f32::from(s.height.max(1)).min(total_h - sy).max(1.0);
                (sx, sy, sw, sh)
            })
        }
        MonitorSelection::All => (0.0, 0.0, total_w, total_h),
    };

    let avail_w = avail_rect.width().max(1.0);
    let avail_h = avail_rect.height().max(1.0);

    let zoom = match scaling {
        ScalingMode::Fit => (avail_w / mon_w).min(avail_h / mon_h),
        ScalingMode::Actual100 => 1.0,
        ScalingMode::AspectFill => (avail_w / mon_w).max(avail_h / mon_h),
        ScalingMode::Custom(z) => z.clamp(0.25, 4.0),
    };

    let content_w = mon_w * zoom;
    let content_h = mon_h * zoom;

    let max_pan_x = (content_w - avail_w).max(0.0);
    let max_pan_y = (content_h - avail_h).max(0.0);
    pan.x = pan.x.clamp(0.0, max_pan_x);
    pan.y = pan.y.clamp(0.0, max_pan_y);

    // Visible rectangle on screen (centered when smaller than available area).
    let draw_w = content_w.min(avail_w);
    let draw_h = content_h.min(avail_h);
    let draw_x = avail_rect.left() + ((avail_w - draw_w) * 0.5).floor();
    let draw_y = avail_rect.top() + ((avail_h - draw_h) * 0.5).floor();
    let image_rect =
        egui::Rect::from_min_size(egui::pos2(draw_x, draw_y), egui::vec2(draw_w, draw_h));

    // Visible sub-region of the remote framebuffer (in framebuffer pixels).
    let vis_fb_x = mon_x + (pan.x / zoom);
    let vis_fb_y = mon_y + (pan.y / zoom);
    let vis_fb_w = (draw_w / zoom).min(mon_w);
    let vis_fb_h = (draw_h / zoom).min(mon_h);

    let uv_min = egui::pos2(
        (vis_fb_x / total_w).clamp(0.0, 1.0),
        (vis_fb_y / total_h).clamp(0.0, 1.0),
    );
    let uv_max = egui::pos2(
        ((vis_fb_x + vis_fb_w) / total_w).clamp(0.0, 1.0),
        ((vis_fb_y + vis_fb_h) / total_h).clamp(0.0, 1.0),
    );

    ViewportLayout {
        image_rect,
        uv_rect: egui::Rect::from_min_max(uv_min, uv_max),
        crop_origin: (vis_fb_x, vis_fb_y),
        crop_size: (vis_fb_w.max(1.0), vis_fb_h.max(1.0)),
        max_pan_x,
        max_pan_y,
    }
}

/// Maps a logical viewport pointer position onto exact remote framebuffer coordinates using `layout`.
#[must_use]
pub fn layout_viewport_to_framebuffer(
    pos: egui::Pos2,
    layout: &ViewportLayout,
    fb_w: u16,
    fb_h: u16,
) -> Option<(u16, u16)> {
    if !layout.image_rect.contains(pos) || fb_w == 0 || fb_h == 0 {
        return None;
    }
    let nx =
        ((pos.x - layout.image_rect.left()) / layout.image_rect.width().max(1.0)).clamp(0.0, 1.0);
    let ny =
        ((pos.y - layout.image_rect.top()) / layout.image_rect.height().max(1.0)).clamp(0.0, 1.0);
    let fx = layout.crop_origin.0 + nx * layout.crop_size.0;
    let fy = layout.crop_origin.1 + ny * layout.crop_size.1;
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    let x = (fx.floor() as u16).min(fb_w.saturating_sub(1));
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    let y = (fy.floor() as u16).min(fb_h.saturating_sub(1));
    Some((x, y))
}

/// Maps a remote framebuffer coordinate onto a logical viewport position using `layout`.
#[must_use]
pub fn layout_framebuffer_to_viewport(
    fb_x: u16,
    fb_y: u16,
    layout: &ViewportLayout,
) -> Option<egui::Pos2> {
    let fx = f32::from(fb_x) + 0.5;
    let fy = f32::from(fb_y) + 0.5;
    if fx < layout.crop_origin.0
        || fy < layout.crop_origin.1
        || fx > layout.crop_origin.0 + layout.crop_size.0
        || fy > layout.crop_origin.1 + layout.crop_size.1
    {
        return None;
    }
    let u = (fx - layout.crop_origin.0) / layout.crop_size.0.max(1.0);
    let v = (fy - layout.crop_origin.1) / layout.crop_size.1.max(1.0);
    Some(egui::pos2(
        layout.image_rect.left() + u * layout.image_rect.width(),
        layout.image_rect.top() + v * layout.image_rect.height(),
    ))
}

/// Applies smooth edge bump-scrolling when the pointer approaches viewport boundaries while zoomed.
pub fn apply_bump_scroll(
    cursor: egui::Pos2,
    avail_rect: egui::Rect,
    layout: &ViewportLayout,
    pan: &mut egui::Vec2,
    speed: f32,
) -> bool {
    if layout.max_pan_x <= 0.5 && layout.max_pan_y <= 0.5 {
        return false;
    }
    let margin = 24.0;
    let mut moved = false;
    if layout.max_pan_x > 0.5 {
        if cursor.x <= avail_rect.left() + margin {
            pan.x = (pan.x - speed).max(0.0);
            moved = true;
        } else if cursor.x >= avail_rect.right() - margin {
            pan.x = (pan.x + speed).min(layout.max_pan_x);
            moved = true;
        }
    }
    if layout.max_pan_y > 0.5 {
        if cursor.y <= avail_rect.top() + margin {
            pan.y = (pan.y - speed).max(0.0);
            moved = true;
        } else if cursor.y >= avail_rect.bottom() - margin {
            pan.y = (pan.y + speed).min(layout.max_pan_y);
            moved = true;
        }
    }
    moved
}

/// Pending server-initiated `ClientRedirect (-311)` destination awaiting user confirmation.
#[derive(Debug, Clone)]
pub struct PendingRedirect {
    /// Redirect destination hostname or IP.
    pub host: String,
    /// Redirect destination TCP port.
    pub port: u16,
    /// Optional expected TLS X.509 certificate subject.
    pub x509_subject: String,
}

/// Complete state of one active (or auto-reconnecting) VNC viewer session.
#[allow(clippy::struct_excessive_bools)]
pub struct SessionTab {
    /// Monotonic session identifier shared with `rfb-ipc`.
    pub id: u64,
    /// Generation counter incremented whenever the tab's underlying connection is replaced
    /// (redirect or reconnect) so late events from a prior connection are ignored.
    pub connection_gen: u64,
    /// Original target string (`host:port`).
    pub target: String,
    /// Username used for this session.
    pub username: String,
    /// Encryption policy used for reconnect.
    pub encryption: EncryptionLevel,
    /// Proxy string used for reconnect.
    pub proxy_setting: String,
    /// Shared flag used for reconnect.
    pub shared: bool,
    /// Encoding preset used for reconnect.
    pub encoding: EncodingPreset,
    /// Negotiated RFB handshake metadata.
    pub info: SessionInfo,
    /// Shared front buffer written by the CPU decoder thread.
    pub framebuffer: Arc<SharedFramebuffer>,
    /// Channel sending inputs into the session engine.
    pub input_tx: QueueSender<SessionInput>,
    /// Cancellation token for this session.
    pub cancel: CancellationToken,
    /// Async session task handle.
    pub task: Option<tokio::task::JoinHandle<CloseReason>>,
    /// Remote screens from `ExtendedDesktopSize` (empty -> single virtual desktop).
    pub screens: Vec<Screen>,
    /// Selected monitor view (`All` or `Single(idx)`).
    pub monitor_selection: MonitorSelection,
    /// Viewport scaling mode (`Fit`, `Actual100`, `AspectFill`, `Custom`).
    pub scaling: ScalingMode,
    /// Pan offset in logical pixels when zoomed beyond viewport.
    pub pan: egui::Vec2,
    /// Edge bump-scroll speed in logical px/frame.
    pub bump_scroll_speed: f32,
    /// Most recently computed viewport layout for pointer mapping & overlays.
    pub last_layout: Option<ViewportLayout>,
    /// Space of the window taken by bars around the remote picture, in points.
    pub chrome: egui::Vec2,
    /// `egui::LayerId` of the remote desktop `CentralPanel` (used for exact pointer hit-testing
    /// so clicks on the remote desktop are never swallowed by `is_pointer_over_area()`).
    pub viewport_layer_id: Option<egui::LayerId>,
    /// Floating toolbar pinned state (keeps toolbar visible permanently when true).
    pub toolbar_pinned: bool,
    /// Hover reveal timer for auto-hide toolbar.
    pub toolbar_revealed_until: Option<Instant>,
    /// Whether the F8 quick menu popup is open.
    pub f8_menu_open: bool,
    /// Whether keyboard grab is active (auto-enabled in fullscreen, toggleable).
    pub keyboard_grab: bool,
    /// Whether this session window is in fullscreen mode.
    pub fullscreen: bool,
    /// Whether the detailed Session Info panel is open.
    pub info_panel_open: bool,
    /// View-only / local input lock flag.
    pub view_only: bool,
    /// Active mouse button bitmask (bits 0..=6).
    pub button_mask: u8,
    /// Extended mouse button bitmask (Back/Forward).
    pub extended_button_mask: u8,
    /// Most recent logical cursor position in this session's window.
    pub last_cursor_logical: Option<egui::Pos2>,
    /// Remote cursor overlay mode (`Remote`, `Dot`, `Local`).
    pub cursor_mode: CursorMode,
    /// Last locally tracked framebuffer cursor position.
    pub remote_cursor_pos: Option<(u16, u16)>,
    /// Last server-reported `PointerPos` position.
    pub server_cursor_pos: Option<(u16, u16)>,
    /// Latest decoded remote cursor bitmap.
    pub remote_cursor_shape: Option<CursorShape>,
    /// Cached `egui` texture for the remote cursor (per window context ID).
    pub cursor_texture: Option<egui::TextureHandle>,
    /// Active quality mode.
    pub quality_mode: QualityMode,
    /// Bidirectional clipboard settings.
    pub clipboard_config: ClipboardConfig,
    /// Session password (zeroized on drop; used for `TypePassword` and auto-reconnect).
    pub session_password: Option<Zeroizing<String>>,
    /// Whether server supports `ExtendedDesktopSize` / `SetDesktopSize`.
    pub extended_desktop_supported: bool,
    /// Debounced auto-resize toggle.
    pub auto_resize: bool,
    /// Pending debounced resize request.
    pub pending_resize: Option<(u16, u16, Instant)>,
    /// Server-reported `QEMU LED State (-261)` bitmask.
    pub led_state: u8,
    /// Latest telemetry snapshot.
    pub stats: Option<SessionStats>,
    /// Active visual bell highlight deadline.
    pub bell_until: Option<Instant>,
    /// Per-session keyboard translation & held-key tracker (`NumLock`, `AltGr`, focus release).
    pub keyboard: KeyboardState,
    /// Fractional scroll wheel accumulator for touchpads and multi-line scroll wheels.
    pub scroll: ScrollAccumulator,
    /// Transient status note shown in info/toast bar.
    pub status_note: Option<String>,
    /// Terminal close reason if disconnected.
    pub closed_reason: Option<CloseReason>,
    /// Auto-reconnect backoff state when disconnected unexpectedly.
    pub reconnect: Option<ReconnectState>,
    /// In-session chat drawer open flag.
    pub chat_open: bool,
    /// Automatically open chat drawer on incoming remote message (`AutoLaunchChat`).
    pub auto_launch_chat: bool,
    /// Chat transcript.
    pub chat_messages: Vec<ChatMessage>,
    /// Unsent chat input draft.
    pub chat_draft: String,
    /// Count of unread incoming chat messages.
    pub chat_unread: usize,
    /// `QEMU Audio (-259)` playback & volume state.
    pub audio: AudioEngine,
    /// Dual-pane File Manager state (`FileTransfer 7`).
    pub file_manager: FileManagerState,
    /// On-screen ephemeral annotation state.
    pub annotation: AnnotationState,
    /// Active background screen recorder, if recording.
    pub recorder: Option<ScreenRecorder>,
    /// Screen recorder configuration.
    pub recorder_config: RecorderConfig,
    /// Pending confirmation modal for `xvp (250)` power action.
    pub pending_xvp_confirm: Option<XvpCode>,
    /// Pending server-initiated `ClientRedirect (-311)` prompt awaiting user approval.
    pub pending_redirect: Option<PendingRedirect>,
    /// Whether we already saved a fresh thumbnail to SQLite for this session.
    pub thumbnail_saved: bool,
    /// When the session became connected (used to wait ~1.5s before snapping thumbnail).
    pub connected_at: Instant,
    /// Start of the connection as UTC unix timestamp, until it is in the history.
    pub started_unix: Option<i64>,
    /// When a key or the mouse was last used in this session.
    pub last_input: Instant,
    /// Detached window ID (`None` = docked as a tab in main window).
    pub detached_window: Option<winit::window::WindowId>,
}

impl SessionTab {
    /// Returns `true` while the visual `Bell (2)` flash is active.
    #[must_use]
    pub fn bell_flash_active(&self) -> bool {
        self.bell_until.is_some_and(|until| Instant::now() < until)
    }

    /// Returns `true` if the floating session toolbar should currently be visible.
    #[must_use]
    pub fn is_toolbar_visible(&self) -> bool {
        self.toolbar_pinned
            || self.closed_reason.is_some()
            || self
                .toolbar_revealed_until
                .is_some_and(|until| Instant::now() < until)
    }

    /// Whether the remote side still sees a key or mouse button as pressed.
    #[must_use]
    pub fn has_held_input(&self) -> bool {
        self.button_mask != 0 || self.extended_button_mask != 0 || self.keyboard.has_pressed_keys()
    }

    /// Releases every key and mouse button that is still pressed on the remote side.
    pub fn release_input(&mut self) {
        self.scroll.reset();
        for tk in self.keyboard.release_all() {
            self.send_key(tk);
        }
        if self.button_mask != 0 || self.extended_button_mask != 0 {
            self.button_mask = 0;
            self.extended_button_mask = 0;
            // A button can only be pressed at a known position.
            if let Some((x, y)) = self.remote_cursor_pos {
                let _ = self.input_tx.send(SessionInput::ExtendedPointerEvent {
                    button_mask: 0,
                    extended_buttons: 0,
                    x,
                    y,
                });
            }
        }
    }

    /// The connection for the history once it has ended. `None` if it is already there.
    pub fn take_history(&mut self) -> Option<HistoryEntry> {
        Some(HistoryEntry {
            incoming: false,
            started_unix: self.started_unix.take()?,
            ended_unix: unix_now(),
            peer: self.target.clone(),
            user: Some(self.username.trim().to_owned()).filter(|user| !user.is_empty()),
            security: self.info.security_detail.clone(),
        })
    }

    /// Queues a translated key event for the remote side.
    pub fn send_key(&mut self, key: TranslatedKey) {
        self.last_input = Instant::now();
        let _ = self.input_tx.send(SessionInput::ExtendedKeyEvent {
            down: key.down,
            keysym: key.keysym,
            keycode: key.keycode,
        });
    }

    /// Reveals the auto-hide toolbar for a short grace period.
    pub fn reveal_toolbar(&mut self) {
        self.toolbar_revealed_until = Some(Instant::now() + Duration::from_millis(1800));
    }

    /// Pixels the remote picture can use in a window of `size`, within the limits of the server
    /// resolution that is worth asking for.
    #[must_use]
    pub fn viewport_pixels(&self, size: winit::dpi::PhysicalSize<u32>, scale: f64) -> (u16, u16) {
        #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
        let pixels = |full: u32, bars: f32, min: u32, max: u32| {
            let bars = (f64::from(bars) * scale).round() as u32;
            full.saturating_sub(bars).clamp(min, max) as u16
        };
        (
            pixels(size.width, self.chrome.x, 320, 7680),
            pixels(size.height, self.chrome.y, 240, 4320),
        )
    }

    /// Returns a compact tab title (desktop name or target host).
    #[must_use]
    pub fn display_title(&self) -> &str {
        if self.info.desktop_name.is_empty() {
            &self.target
        } else {
            &self.info.desktop_name
        }
    }
}

/// The current time as UTC unix timestamp.
#[must_use]
pub fn unix_now() -> i64 {
    time::OffsetDateTime::now_utc().unix_timestamp()
}

/// Formats local current `HH:MM:SS` timestamp for chat messages (falling back to UTC only if
/// the OS local timezone offset is unavailable).
#[must_use]
pub fn current_hms_string() -> String {
    let now = time::OffsetDateTime::now_local().unwrap_or_else(|_| time::OffsetDateTime::now_utc());
    format!("{:02}:{:02}:{:02}", now.hour(), now.minute(), now.second())
}
