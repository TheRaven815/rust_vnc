//! Headless RFB 3.3 / 3.7 / 3.8 client session engine with dedicated CPU decoder thread
//! pipeline, `Fence` RTT measurement, `ContinuousUpdates`, `ExtendedDesktopSize`/`SetDesktopSize`,
//! `DesktopName`, `QEMU` scancodes & LEDs, `ExtendedMouseButtons`, `QualSelector`,
//! `PointerEventInterval` coalescing, and bidirectional (`Extended`) clipboard.

use std::collections::VecDeque;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use bytes::BytesMut;
use rfb_core::protocol::{
    MAX_AUDIO_PACKET_LEN, MAX_CHAT_TEXT_LEN, MAX_COLOUR_MAP_ENTRIES, MAX_CUT_TEXT_LEN,
    MAX_DESKTOP_NAME_LEN, MAX_EXTENDED_DESKTOP_SCREENS, MAX_FENCE_PAYLOAD_LEN,
    MAX_FILE_TRANSFER_LEN, MAX_SECURITY_REASON_LEN,
};
use rfb_core::{
    ClientInit, ClientMessage, CloseReason, ColourMapEntry, Encoding, EncodingId, FileTransferOp,
    HandshakeMachine, PixelFormat, ProtoHandler, PseudoEncoding, QemuAudioSampleFormat, Rect,
    RectHeader, RfbError, RfbVersion, Screen, SecurityTypeId, ServerInit, ServerMessage,
    ServerMessageType, TEXT_CHAT_CLOSE, TEXT_CHAT_FINISHED, TEXT_CHAT_OPEN, TextChatPayload,
    XvpCode, branding, fence_flags, text_to_keystrokes,
};
use rfb_crypto::{
    Credentials, HostFingerprint, Ra2Variant, SecTypeArd, SecTypeNone, SecTypeVncAuth, SecVerifier,
    SecurityPolicy, SecurityType, complete_security_result, negotiate_ra2, negotiate_vencrypt,
};
use rfb_decode::{QualSelector, QualityMode, QualityProfile, QualityTier, read_rect_payload};
use rfb_framebuffer::{
    ColourMap, FullFramePixelBuffer, OutputPixelOrder, Region, WritableFramebuffer,
};
use rfb_transport::{
    BoxedStream, BufferedStream, ProxyConfig, TcpConfig, connect_via_proxy, parse_target,
};
use tokio_util::sync::CancellationToken;
use zeroize::Zeroizing;

use crate::clipboard::{ClipboardConfig, ClipboardManager};
use crate::cursor::{
    CursorShape, decode_cursor_rect, decode_cursor_with_alpha_rect, decode_xcursor_rect,
};
use crate::pipeline::{DecodeJob, DecoderPipeline};
use crate::queue::{QueueReceiver, QueueSender, queue};

/// Default minimum interval between consecutive move-only `PointerEvent` messages (~60 Hz).
pub const DEFAULT_POINTER_EVENT_INTERVAL: Duration = Duration::from_millis(16);

/// Longest time a cancelled session may use to release keys and buttons on the server.
const RELEASE_TIMEOUT: Duration = Duration::from_millis(150);

/// Pseudo-encodings supported by `rfb-client` and advertised in `SetEncodings`.
#[must_use]
pub fn default_pseudo_encodings() -> Vec<EncodingId> {
    vec![
        EncodingId::Pseudo(PseudoEncoding::CursorWithAlpha),
        EncodingId::Pseudo(PseudoEncoding::Cursor),
        EncodingId::Pseudo(PseudoEncoding::XCursor),
        EncodingId::Pseudo(PseudoEncoding::PointerPos),
        EncodingId::Pseudo(PseudoEncoding::DesktopName),
        EncodingId::Pseudo(PseudoEncoding::ExtendedDesktopSize),
        EncodingId::Pseudo(PseudoEncoding::DesktopSize),
        EncodingId::Pseudo(PseudoEncoding::Fence),
        EncodingId::Pseudo(PseudoEncoding::ContinuousUpdates),
        EncodingId::Pseudo(PseudoEncoding::QemuExtendedKeyEvent),
        EncodingId::Pseudo(PseudoEncoding::QemuAudio),
        EncodingId::Pseudo(PseudoEncoding::QemuLedState),
        EncodingId::Pseudo(PseudoEncoding::Xvp),
        EncodingId::Pseudo(PseudoEncoding::ClientRedirect),
        EncodingId::Pseudo(PseudoEncoding::ExtendedMouseButtons),
        EncodingId::Pseudo(PseudoEncoding::ClipboardAvailability),
        EncodingId::Pseudo(PseudoEncoding::ExtendedClipboard),
        EncodingId::Pseudo(PseudoEncoding::FileTransfer),
        EncodingId::Pseudo(PseudoEncoding::TextChat),
        EncodingId::Pseudo(PseudoEncoding::LastRect),
    ]
}

/// Configuration for establishing an RFB viewer session.
#[derive(Clone)]
pub struct SessionConfig {
    /// Target host string (`host`, `host:port`, `host:display`, `[::1]:5900`).
    pub target: String,
    /// Optional username for `RA2`/`RA256`, `VeNCrypt` `*Plain`, and Apple `ARD`.
    pub username: Option<String>,
    /// Optional password for `VncAuth`, `RA2`/`RA256`, `VeNCrypt`, or Apple `ARD` (zeroized on drop).
    pub password: Option<Zeroizing<String>>,
    /// Encryption & security type negotiation policy (`AlwaysMaximum`, `PreferOn`, etc.).
    pub security_policy: SecurityPolicy,
    /// TOFU host identity and unencrypted-session verifier.
    pub verifier: SecVerifier,
    /// Outbound proxy configuration (`Direct`, `System`, `HttpConnect`, `Socks5`).
    pub proxy: ProxyConfig,
    /// Request a shared desktop session in `ClientInit`.
    pub shared: bool,
    /// View-only mode: ignores local keyboard and pointer input commands.
    pub view_only: bool,
    /// Preferred encoding order advertised in `SetEncodings`.
    pub encodings: Vec<EncodingId>,
    /// Adaptive quality selection mode (`Auto`, `High`, `Medium`, `Low`, `Custom`).
    pub quality_mode: QualityMode,
    /// Minimum interval between move-only `PointerEvent`s (`PointerEventInterval`, default 16 ms).
    pub pointer_event_interval: Duration,
    /// Bidirectional clipboard settings (`SendClipboard`, `AcceptClipboard`, UTF-8 fallback).
    pub clipboard: ClipboardConfig,
    /// Whether to forward server `Bell (2)` notifications to the UI.
    pub accept_bell: bool,
    /// Target 32-bit pixel order for the local framebuffer & GPU texture.
    pub output_order: OutputPixelOrder,
    /// Maximum RFB protocol version to negotiate (defaults to `3.8`).
    pub max_version: RfbVersion,
    /// Underlying TCP socket parameters (`TCP_NODELAY`, keepalive, connect timeout).
    pub tcp: TcpConfig,
    /// Maximum duration allowed for the initial handshake.
    pub handshake_timeout: Duration,
}

impl std::fmt::Debug for SessionConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SessionConfig")
            .field("target", &self.target)
            .field("username", &self.username)
            .field("password", &self.password.as_ref().map(|_| "[REDACTED]"))
            .field("security_policy", &self.security_policy)
            .field("verifier", &self.verifier)
            .field("proxy", &self.proxy)
            .field("shared", &self.shared)
            .field("view_only", &self.view_only)
            .field("encodings", &self.encodings)
            .field("quality_mode", &self.quality_mode)
            .field("pointer_event_interval", &self.pointer_event_interval)
            .field("clipboard", &self.clipboard)
            .field("accept_bell", &self.accept_bell)
            .field("output_order", &self.output_order)
            .field("max_version", &self.max_version)
            .field("tcp", &self.tcp)
            .field("handshake_timeout", &self.handshake_timeout)
            .finish()
    }
}

impl SessionConfig {
    /// Builds a default configuration targeting `target` with `PreferOn` encryption, TOFU,
    /// modern P3 encodings (`Tight`, `ZRLE`, `CopyRect`, `Hextile`, `Zlib`, `TRLE`, `JPEG`, `Raw`),
    /// `Auto` adaptive quality, 16 ms pointer coalescing, and bidirectional clipboard.
    #[must_use]
    pub fn new(target: impl Into<String>) -> Self {
        let encodings = QualityProfile::for_tier(QualityTier::High)
            .to_set_encodings(&default_pseudo_encodings());
        Self {
            target: target.into(),
            username: None,
            password: None,
            security_policy: SecurityPolicy::default(),
            verifier: SecVerifier::default_tofu(),
            proxy: ProxyConfig::Direct,
            shared: true,
            view_only: false,
            encodings,
            quality_mode: QualityMode::Auto,
            pointer_event_interval: DEFAULT_POINTER_EVENT_INTERVAL,
            clipboard: ClipboardConfig::default(),
            accept_bell: true,
            output_order: OutputPixelOrder::Rgba8,
            max_version: RfbVersion::V3_8,
            tcp: TcpConfig::default(),
            handshake_timeout: Duration::from_secs(30),
        }
    }
}

/// Metadata emitted once the RFB handshake and `ServerInit` succeed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionInfo {
    /// Remote desktop title from `ServerInit`.
    pub desktop_name: String,
    /// Initial framebuffer width.
    pub width: u16,
    /// Initial framebuffer height.
    pub height: u16,
    /// Negotiated RFB protocol version (`3.3`, `3.7`, or `3.8`).
    pub version: RfbVersion,
    /// Negotiated top-level security type.
    pub security_type: SecurityTypeId,
    /// Human-readable security/cipher detail (e.g., `"RA256 (AES-256-EAX)"`, `"VeNCrypt / X509Plain"`).
    pub security_detail: String,
    /// `true` if the post-handshake RFB stream is transport-encrypted (`RA2`, `RA256`, `VeNCrypt` TLS/X509).
    pub encrypted: bool,
    /// Verified server cryptographic fingerprint (for `RA2`/`RA256` or `VeNCrypt` TLS/X.509).
    pub host_fingerprint: Option<HostFingerprint>,
    /// Active pixel format used on the wire.
    pub pixel_format: PixelFormat,
}

/// Periodic live telemetry & negotiated extension status emitted by the session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(clippy::struct_excessive_bools)]
pub struct SessionStats {
    /// Smoothed incoming throughput in kilobits per second.
    pub bandwidth_kbps: u32,
    /// Measured `Fence` round-trip latency in milliseconds, if supported by server.
    pub rtt_ms: Option<u32>,
    /// Current adaptive quality tier.
    pub quality_tier: QualityTier,
    /// Active quality mode.
    pub quality_mode: QualityMode,
    /// Last pixel encoding received from server.
    pub last_encoding: Option<Encoding>,
    /// Whether `ContinuousUpdates (-313)` streaming is currently active.
    pub continuous_updates: bool,
    /// Whether `ExtendedDesktopSize (-308)` / `SetDesktopSize (251)` is supported by server.
    pub extended_desktop_size: bool,
    /// Whether `Extended Clipboard (0xC0A1E5CE)` was negotiated.
    pub extended_clipboard: bool,
    /// Whether `QEMU Extended Key Event (-258)` scancodes are active.
    pub qemu_extended_keys: bool,
    /// Last server-reported `QEMU LED State (-261)` bitmask.
    pub led_state: u8,
    /// Measured remote frame updates per second multiplied by 10 (e.g. `245` = `24.5 FPS`).
    pub fps_tenths: u16,
    /// Whether `xvp (250)` power controls have been initialized by the server.
    pub xvp_supported: bool,
    /// Whether `QEMU Audio (-259)` streaming is currently active.
    pub audio_active: bool,
    /// Whether `FileTransfer (-320 / 7)` has been negotiated by the server.
    pub file_transfer_supported: bool,
}

/// Input commands accepted by an active RFB session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SessionInput {
    /// Legacy keyboard press or release with X11 `KeySym`.
    KeyEvent {
        /// `true` for key press, `false` for release.
        down: bool,
        /// X11 `KeySym`.
        keysym: u32,
    },
    /// Extended keyboard event carrying both X11 `KeySym` and optional XT Set 1 scancode.
    ///
    /// Automatically uses `QEMU Extended Key Event (255/0)` if negotiated, otherwise falls back
    /// to standard RFC 6143 `KeyEvent (4)`.
    ExtendedKeyEvent {
        /// `true` for key press, `false` for release.
        down: bool,
        /// X11 `KeySym`.
        keysym: u32,
        /// Optional RFB/XT Set 1 scancode (`-258`).
        keycode: Option<u32>,
    },
    /// Standard pointer move / button / scroll event in framebuffer coordinates.
    PointerEvent {
        /// RFC 6143 button bitmask (bits 0..=6).
        button_mask: u8,
        /// Framebuffer X coordinate.
        x: u16,
        /// Framebuffer Y coordinate.
        y: u16,
    },
    /// Extended pointer event with extra mouse buttons (`ExtendedMouseButtons -316`, Back/Forward).
    ExtendedPointerEvent {
        /// Standard button bitmask (bits 0..=6).
        button_mask: u8,
        /// Extra button bitmask for buttons 8..=15 (`EXT_BACK`, `EXT_FORWARD`).
        extended_buttons: u8,
        /// Framebuffer X coordinate.
        x: u16,
        /// Framebuffer Y coordinate.
        y: u16,
    },
    /// Raw legacy clipboard bytes (`ClientCutText`).
    ClientCutText(Vec<u8>),
    /// High-level UTF-8 clipboard text update (uses Extended Clipboard or legacy ISO-8859-1).
    SetClipboardText(String),
    /// Dynamically updates clipboard send/accept/UTF-8 settings.
    SetClipboardConfig(ClipboardConfig),
    /// Injects text (e.g. clipboard or password) as remote keystrokes (`SendClipboardKeystrokes`).
    TypeText(Zeroizing<String>),
    /// Requests a dynamic remote desktop resolution change (`SetDesktopSize 251`).
    RequestDesktopSize {
        /// Desired remote desktop width.
        width: u16,
        /// Desired remote desktop height.
        height: u16,
    },
    /// Switches adaptive quality mode dynamically during an active session.
    SetQualityMode(QualityMode),
    /// Dynamically toggle view-only mode for the active session.
    SetViewOnly(bool),
    /// Send an `xvp (250)` power control request (`Shutdown`, `Reboot`, `Reset`).
    SendXvp(XvpCode),
    /// Enable/disable `QEMU Audio (-259)` and negotiate PCM format.
    SetAudio {
        /// `true` to start streaming audio from server.
        enabled: bool,
        /// Channel count (`1` or `2`).
        channels: u8,
        /// Sample rate in Hz (e.g. `44_100`).
        frequency: u32,
    },
    /// Send a `TextChat (11)` message or control sentinel.
    SendChat(TextChatPayload),
    /// Send an `UltraVNC` `rfbFileTransfer (7)` command packet.
    SendFileTransfer {
        /// `UltraVNC` `contentType` operation code.
        op: FileTransferOp,
        /// `UltraVNC` `contentParam` sub-parameter.
        param: u8,
        /// `UltraVNC` 32-bit `size` field.
        size: u32,
        /// Binary payload.
        payload: Vec<u8>,
    },
    /// Explicitly request a full non-incremental framebuffer refresh.
    RequestFullRefresh,
    /// Cleanly terminate the session.
    Disconnect,
}

/// Events emitted by an active RFB session to the UI or headless caller.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SessionEvent {
    /// Handshake completed and framebuffer is initialized.
    Connected(SessionInfo),
    /// One or more rectangles have been decoded into [`SharedFramebuffer`].
    FrameUpdated {
        /// Total rectangles decoded in this update.
        rect_count: usize,
    },
    /// Server sent a new remote cursor bitmap (`Cursor`, `XCursor`, or `CursorWithAlpha`).
    CursorShapeUpdated(CursorShape),
    /// Server reported a remote pointer position update (`PointerPos -232`).
    CursorPositionUpdated {
        /// Remote cursor X coordinate in framebuffer pixels.
        x: u16,
        /// Remote cursor Y coordinate in framebuffer pixels.
        y: u16,
    },
    /// Server changed the remote desktop title (`DesktopName -307`).
    DesktopNameChanged(String),
    /// Server resized the remote desktop (`DesktopSize -223` or `ExtendedDesktopSize -308`).
    DesktopResized {
        /// New framebuffer width.
        width: u16,
        /// New framebuffer height.
        height: u16,
    },
    /// Server sent an `ExtendedDesktopSize (-308)` multi-screen update.
    ExtendedDesktopResized {
        /// Total virtual desktop width.
        width: u16,
        /// Total virtual desktop height.
        height: u16,
        /// Reason code (`0` = server, `1` = this client, `2` = other client).
        reason: u16,
        /// Status code (`0` = ok, `1` = prohibited, `2` = out of resources, `3` = invalid).
        status: u16,
        /// Screen layout list.
        screens: Vec<Screen>,
    },
    /// Server reported a keyboard LED state change (`QEMU LED State -261`).
    LedStateChanged(u8),
    /// Periodic network telemetry & negotiated extension snapshot.
    StatsUpdated(SessionStats),
    /// Server requested a bell notification (`Bell 2`).
    Bell,
    /// Raw legacy `ServerCutText` bytes (retained for backward compatibility).
    ServerCutText(Vec<u8>),
    /// Decoded UTF-8 clipboard text from server (legacy or `Extended Clipboard`).
    ClipboardText(String),
    /// Server sent an `xvp (250)` status (`Init` or `Fail`).
    XvpStatus(XvpCode),
    /// Server started or ended a `QEMU Audio (-259)` stream.
    AudioState {
        /// `true` on `AudioBegin`, `false` on `AudioEnd`.
        active: bool,
    },
    /// Server delivered raw PCM audio bytes (`QEMU Audio -259`).
    AudioData {
        /// Negotiated sample format.
        sample_format: QemuAudioSampleFormat,
        /// Channel count.
        channels: u8,
        /// Sample rate in Hz.
        frequency: u32,
        /// Raw PCM sample bytes.
        pcm: Vec<u8>,
    },
    /// Server delivered a `TextChat (11)` message or control event.
    ChatReceived(TextChatPayload),
    /// Server delivered an `UltraVNC` `rfbFileTransfer (7)` packet.
    FileTransferReceived {
        /// `UltraVNC` `contentType` operation code.
        op: FileTransferOp,
        /// `UltraVNC` `contentParam` sub-parameter.
        param: u8,
        /// `UltraVNC` 32-bit `size` field.
        size: u32,
        /// Binary payload.
        payload: Vec<u8>,
    },
    /// Server requested redirecting this viewer to another host (`ClientRedirect -311`).
    ServerRedirect {
        /// Target redirect hostname or IP.
        host: String,
        /// Target redirect TCP port.
        port: u16,
        /// Optional expected TLS X.509 subject.
        x509_subject: String,
    },
    /// Session ended with a terminal [`CloseReason`].
    Closed {
        /// Semantic close reason.
        reason: CloseReason,
        /// Optional human-readable detail.
        detail: Option<String>,
    },
}

/// Number of recent per-generation dirty regions retained so multiple GPU windows viewing
/// the same session can independently upload incremental patches without starving one another.
const DIRTY_HISTORY_LIMIT: usize = 64;

#[derive(Debug)]
struct DirtyHistoryEntry {
    generation: u64,
    region: Region,
}

#[inline]
const fn next_generation(current: u64) -> u64 {
    let next = current.wrapping_add(1);
    if next == 0 { 1 } else { next }
}

/// Thread-safe front buffer shared between the dedicated CPU decoder thread and the GPU UI.
///
/// Lock hold times are strictly bounded to fast in-memory copies (never held across `.await`).
#[derive(Debug)]
pub struct SharedFramebuffer {
    inner: Mutex<SharedFramebufferState>,
}

#[derive(Debug)]
struct SharedFramebufferState {
    width: u16,
    height: u16,
    order: OutputPixelOrder,
    pixels: Vec<u8>,
    dirty: Region,
    history: VecDeque<DirtyHistoryEntry>,
    generation: u64,
}

impl SharedFramebuffer {
    /// Creates a new shared front buffer sized `(width, height)`.
    #[must_use]
    pub fn new(width: u16, height: u16, order: OutputPixelOrder) -> Self {
        let len = usize::from(width) * usize::from(height) * 4;
        let mut pixels = vec![0u8; len];
        for px in pixels.as_chunks_mut::<4>().0 {
            px[3] = 0xFF;
        }
        let mut dirty = Region::new();
        dirty.add_rect(Rect::new(0, 0, width, height));
        Self {
            inner: Mutex::new(SharedFramebufferState {
                width,
                height,
                order,
                pixels,
                dirty,
                history: VecDeque::with_capacity(DIRTY_HISTORY_LIMIT),
                generation: 1,
            }),
        }
    }

    /// Copies only the rectangles in `dirty` from `src` into the shared buffer and advances
    /// the frame generation counter.
    pub fn publish_dirty(&self, src: &FullFramePixelBuffer, dirty: &Region) {
        if dirty.is_empty() {
            return;
        }
        let Ok(mut guard) = self.inner.lock() else {
            return;
        };

        let resized = guard.width != src.width() || guard.height != src.height();
        if resized {
            guard.width = src.width();
            guard.height = src.height();
            guard.order = src.output_order();
            guard.pixels.clear();
            guard.pixels.extend_from_slice(src.as_bytes());
            guard.dirty.clear();
            guard
                .dirty
                .add_rect(Rect::new(0, 0, src.width(), src.height()));
            guard.history.clear();
            guard.generation = next_generation(guard.generation);
            return;
        }

        let stride = src.stride_bytes();
        let src_bytes = src.as_bytes();
        let mut entry_region = Region::new();
        for &rect in dirty.rects() {
            let row_bytes = usize::from(rect.width) * 4;
            for row in 0..usize::from(rect.height) {
                let off = (usize::from(rect.y) + row) * stride + usize::from(rect.x) * 4;
                let end = off + row_bytes;
                if end <= src_bytes.len() && end <= guard.pixels.len() {
                    guard.pixels[off..end].copy_from_slice(&src_bytes[off..end]);
                }
            }
            guard.dirty.add_rect(rect);
            entry_region.add_rect(rect);
        }
        guard.generation = next_generation(guard.generation);
        let generation = guard.generation;
        if guard.history.len() >= DIRTY_HISTORY_LIMIT {
            guard.history.pop_front();
        }
        guard.history.push_back(DirtyHistoryEntry {
            generation,
            region: entry_region,
        });
    }

    /// Visits the framebuffer for a consumer whose GPU texture is up to date through
    /// `since_generation` (pass `0` for an initial full upload).
    ///
    /// Invokes `f(width, height, order, pixels, dirty_opt, current_generation)` while holding
    /// the buffer lock without clearing dirty state for other windows:
    /// - `Some(region)` with `region.is_empty()` means nothing changed since `since_generation`.
    /// - `Some(region)` with rectangles means only those rectangles changed since `since_generation`.
    /// - `None` means a full-frame upload is required (first sync, resize, or history overflow).
    pub fn sync_since<R>(
        &self,
        since_generation: u64,
        f: impl FnOnce(u16, u16, OutputPixelOrder, &[u8], Option<&Region>, u64) -> R,
    ) -> Option<R> {
        let guard = self.inner.lock().ok()?;
        let cur_gen = guard.generation;
        if since_generation == cur_gen {
            let empty = Region::new();
            return Some(f(
                guard.width,
                guard.height,
                guard.order,
                &guard.pixels,
                Some(&empty),
                cur_gen,
            ));
        }

        if since_generation != 0
            && let Some(pos) = guard
                .history
                .iter()
                .position(|entry| entry.generation == next_generation(since_generation))
        {
            if pos + 1 == guard.history.len() {
                let single = &guard.history[pos].region;
                return Some(f(
                    guard.width,
                    guard.height,
                    guard.order,
                    &guard.pixels,
                    Some(single),
                    cur_gen,
                ));
            }
            let mut merged = Region::new();
            for entry in guard.history.iter().skip(pos) {
                for &rect in entry.region.rects() {
                    merged.add_rect(rect);
                }
            }
            return Some(f(
                guard.width,
                guard.height,
                guard.order,
                &guard.pixels,
                Some(&merged),
                cur_gen,
            ));
        }

        Some(f(
            guard.width,
            guard.height,
            guard.order,
            &guard.pixels,
            None,
            cur_gen,
        ))
    }

    /// Invokes `f` while holding the buffer lock, providing `(width, height, order, pixels, dirty)`
    /// and clearing the dirty region after the callback finishes (for GPU partial upload).
    pub fn consume_dirty<R>(
        &self,
        f: impl FnOnce(u16, u16, OutputPixelOrder, &[u8], &Region) -> R,
    ) -> Option<R> {
        let mut guard = self.inner.lock().ok()?;
        let res = f(
            guard.width,
            guard.height,
            guard.order,
            &guard.pixels,
            &guard.dirty,
        );
        guard.dirty.clear();
        Some(res)
    }

    /// Returns a cloned RGBA8 snapshot `(width, height, rgba_bytes)` for thumbnail generation
    /// or background screen recording without holding the lock during I/O.
    #[must_use]
    pub fn snapshot_rgba(&self) -> Option<(u16, u16, Vec<u8>)> {
        let guard = self.inner.lock().ok()?;
        let mut rgba = guard.pixels.clone();
        if guard.order == OutputPixelOrder::Bgra8 {
            for px in rgba.as_chunks_mut::<4>().0 {
                px.swap(0, 2);
            }
        }
        Some((guard.width, guard.height, rgba))
    }

    /// Reads a snapshot of a single pixel at `(x, y)` (primarily for tests and diagnostics).
    #[must_use]
    pub fn pixel_at(&self, x: u16, y: u16) -> Option<[u8; 4]> {
        let guard = self.inner.lock().ok()?;
        if x >= guard.width || y >= guard.height {
            return None;
        }
        let off = (usize::from(y) * usize::from(guard.width) + usize::from(x)) * 4;
        Some([
            guard.pixels[off],
            guard.pixels[off + 1],
            guard.pixels[off + 2],
            guard.pixels[off + 3],
        ])
    }

    /// Returns current `(width, height, generation)`.
    #[must_use]
    pub fn dimensions_and_generation(&self) -> (u16, u16, u64) {
        self.inner
            .lock()
            .map_or((0, 0, 0), |g| (g.width, g.height, g.generation))
    }
}

/// Handle returned to callers controlling a running RFB session.
#[derive(Debug)]
pub struct SessionHandle {
    /// Remote session metadata negotiated during handshake.
    pub info: SessionInfo,
    /// Shared 32-bit front buffer updated as frames arrive.
    pub framebuffer: Arc<SharedFramebuffer>,
    /// Channel for sending keyboard/pointer/clipboard/resize/quality/disconnect commands.
    pub input_tx: QueueSender<SessionInput>,
    /// Channel receiving asynchronous session events (`FrameUpdated`, `StatsUpdated`, `Closed`, etc.).
    pub event_rx: QueueReceiver<SessionEvent>,
    /// Token that cleanly cancels the background network task.
    pub cancel: CancellationToken,
    /// Background task join handle.
    pub task: tokio::task::JoinHandle<CloseReason>,
}

/// Establishes a TCP (or proxied) connection to `config.target`, performs the RFB handshake,
/// and spawns the background session I/O loop and dedicated CPU decoder thread.
pub async fn connect(config: SessionConfig) -> Result<SessionHandle, RfbError> {
    let fallback = config
        .security_policy
        .without_vencrypt(config.password.is_some())
        .map(|security_policy| SessionConfig {
            security_policy,
            ..config.clone()
        });
    let anonymous_tls = match open_connection(config).await {
        Err(err @ RfbError::AnonymousTlsOnly { .. }) => err,
        other => return other,
    };
    let Some(fallback) = fallback else {
        return Err(anonymous_tls);
    };
    // Selecting VeNCrypt cannot be undone, so the other types need a new connection. The user
    // is still asked before an unencrypted one is used.
    tracing::info!(target: "RfbClient", "Server only offers anonymous TLS, trying other security types");
    match open_connection(fallback).await {
        Err(RfbError::NoSecurityTypes { .. }) => Err(anonymous_tls),
        other => other,
    }
}

async fn open_connection(config: SessionConfig) -> Result<SessionHandle, RfbError> {
    let (host, port) = parse_target(&config.target, branding::DEFAULT_RFB_PORT)?;
    let (stream, peer_addr) = connect_via_proxy(&host, port, &config.tcp, &config.proxy).await?;
    tracing::info!(target: "RfbClient", %host, port, %peer_addr, "Starting RFB handshake");
    connect_with_stream(stream, config).await
}

/// Performs the RFB handshake over an already-established [`BoxedStream`] (TCP, TLS, Reverse VNC,
/// or in-memory `tokio::io::duplex` for tests) and spawns the background session loop.
pub async fn connect_with_stream(
    stream: BoxedStream,
    config: SessionConfig,
) -> Result<SessionHandle, RfbError> {
    let buffered = BufferedStream::new(stream).with_timeouts(
        Some(config.handshake_timeout),
        Some(config.handshake_timeout),
    );

    let (mut buffered, info, local_fb) = perform_handshake(buffered, &config).await?;
    // Disable short handshake read timeout during normal interactive viewing.
    buffered.set_read_timeout(None);

    let shared_fb = Arc::new(SharedFramebuffer::new(
        info.width,
        info.height,
        config.output_order,
    ));
    let (input_tx, input_rx) = queue();
    let (event_tx, event_rx) = queue();
    let cancel = CancellationToken::new();

    let _ = event_tx.send(SessionEvent::Connected(info.clone()));

    let pipeline = DecoderPipeline::spawn(local_fb, Arc::clone(&shared_fb), event_tx.clone())?;

    let task = tokio::spawn(run_session_loop(
        buffered,
        pipeline,
        info.clone(),
        config,
        input_rx,
        event_tx,
        cancel.clone(),
    ));

    Ok(SessionHandle {
        info,
        framebuffer: shared_fb,
        input_tx,
        event_rx,
        cancel,
        task,
    })
}

struct AuthOutcome {
    stream: BufferedStream,
    security_type: SecurityTypeId,
    security_detail: String,
    encrypted: bool,
    fingerprint: Option<HostFingerprint>,
}

async fn perform_handshake(
    mut stream: BufferedStream,
    config: &SessionConfig,
) -> Result<(BufferedStream, SessionInfo, FullFramePixelBuffer), RfbError> {
    let allowed = config
        .security_policy
        .allowed_security_types(config.password.is_some());
    let mut machine = HandshakeMachine::new(config.max_version, allowed);

    // 1. ProtocolVersion handshake
    let mut server_banner = [0u8; RfbVersion::WIRE_LEN];
    stream.read_exact(&mut server_banner).await?;
    let client_banner = machine.on_server_version(&server_banner)?;
    stream.write_and_flush(&client_banner).await?;
    let negotiated_ver = machine.negotiated_version().unwrap_or(RfbVersion::V3_8);
    tracing::info!(target: "RfbClient", %negotiated_ver, "RFB version negotiated");

    // 2–4. Security negotiation, authentication (with optional TLS/AES-EAX upgrade), and SecurityResult
    let auth = negotiate_and_authenticate(stream, &mut machine, negotiated_ver, config).await?;
    let mut stream = auth.stream;

    // 5. ClientInit
    let mut init_buf = BytesMut::with_capacity(1);
    ClientInit {
        shared: config.shared,
    }
    .encode(&mut init_buf);
    stream.write_and_flush(&init_buf).await?;

    // 6. ServerInit
    let server_init = read_server_init(&mut stream).await?;
    machine.on_server_init(server_init.clone())?;

    // 7. Keep server's native 32-bit BGRA8/RGBA8 format when possible so low-power servers
    //    (e.g. Raspberry Pi / WayVNC) skip remote-CPU pixel swizzling; our ColorConverter
    //    handles BGRA<->RGBA at >440 Mpx/s locally. Still send SetPixelFormat(target_pf)
    //    explicitly for maximum RFB server interoperability.
    let server_pf = server_init.pixel_format;
    let is_fast_server_pf = server_pf == PixelFormat::bgra8888()
        || server_pf == PixelFormat::rgba8888()
        || server_pf == config.output_order.native_rfb_format();
    let target_pf = if is_fast_server_pf {
        server_pf
    } else {
        config.output_order.native_rfb_format()
    };
    let mut setup_buf = BytesMut::with_capacity(128);
    ClientMessage::SetPixelFormat(target_pf).encode(&mut setup_buf)?;
    ClientMessage::SetEncodings(config.encodings.clone()).encode(&mut setup_buf)?;
    ClientMessage::FramebufferUpdateRequest {
        incremental: false,
        rect: Rect::new(
            0,
            0,
            server_init.framebuffer_width,
            server_init.framebuffer_height,
        ),
    }
    .encode(&mut setup_buf)?;
    stream.write_and_flush(&setup_buf).await?;

    let local_fb = FullFramePixelBuffer::new(
        server_init.framebuffer_width,
        server_init.framebuffer_height,
        target_pf,
        config.output_order,
    )?;

    let info = SessionInfo {
        desktop_name: server_init.desktop_name,
        width: server_init.framebuffer_width,
        height: server_init.framebuffer_height,
        version: negotiated_ver,
        security_type: auth.security_type,
        security_detail: auth.security_detail,
        encrypted: auth.encrypted,
        host_fingerprint: auth.fingerprint,
        pixel_format: target_pf,
    };

    tracing::info!(
        target: "RfbClient",
        desktop = %info.desktop_name,
        width = info.width,
        height = info.height,
        security = %info.security_detail,
        encrypted = info.encrypted,
        "RFB session initialized"
    );

    Ok((stream, info, local_fb))
}

async fn negotiate_and_authenticate(
    mut stream: BufferedStream,
    machine: &mut HandshakeMachine,
    negotiated_ver: RfbVersion,
    config: &SessionConfig,
) -> Result<AuthOutcome, RfbError> {
    let chosen_sec = if negotiated_ver == RfbVersion::V3_3 {
        let raw_type = stream.read_u32_be().await?;
        if raw_type == 0 {
            let reason = stream
                .read_reason_string(MAX_SECURITY_REASON_LEN, "Security33.reason")
                .await?;
            return Err(machine.on_security_rejected(reason));
        }
        machine.on_security_type_v33(raw_type)?
    } else {
        let count = stream.read_u8().await?;
        if count == 0 {
            let reason = stream
                .read_reason_string(MAX_SECURITY_REASON_LEN, "SecurityTypes.reason")
                .await?;
            return Err(machine.on_security_rejected(reason));
        }
        let offered = stream
            .read_vec_bounded(usize::from(count), 255, "SecurityTypes.list")
            .await?;
        let chosen = machine.on_security_types_offered(&offered)?;
        stream.write_and_flush(&[u8::from(chosen)]).await?;
        chosen
    };

    tracing::info!(target: "RfbClient", security_type = ?chosen_sec, "Selected security type");

    let (sni_host, host_id) = match parse_target(&config.target, branding::DEFAULT_RFB_PORT) {
        Ok((h, p)) => (h.clone(), format!("{h}:{p}")),
        Err(_) => (config.target.clone(), config.target.clone()),
    };
    let credentials = Credentials {
        username: config.username.clone(),
        password: config.password.clone(),
    };

    let (mut stream, security_detail, encrypted, fingerprint) = execute_security_handshake(
        stream,
        chosen_sec,
        &host_id,
        &sni_host,
        &credentials,
        config,
    )
    .await?;

    complete_security_result(&mut stream, machine).await?;
    if encrypted {
        config.verifier.record_encrypted_session(&host_id);
    }
    Ok(AuthOutcome {
        stream,
        security_type: chosen_sec,
        security_detail,
        encrypted,
        fingerprint,
    })
}

async fn execute_security_handshake(
    mut stream: BufferedStream,
    chosen_sec: SecurityTypeId,
    host_id: &str,
    sni_host: &str,
    credentials: &Credentials,
    config: &SessionConfig,
) -> Result<(BufferedStream, String, bool, Option<HostFingerprint>), RfbError> {
    match chosen_sec {
        SecurityTypeId::None => {
            config
                .verifier
                .verify_unencrypted(host_id, SecurityTypeId::None)?;
            let mut sec = SecTypeNone;
            sec.handshake(&mut stream).await?;
            Ok((stream, "None (Unencrypted)".to_owned(), false, None))
        }
        SecurityTypeId::VncAuth => {
            config
                .verifier
                .verify_unencrypted(host_id, SecurityTypeId::VncAuth)?;
            let Some(password) = config.password.clone() else {
                return Err(RfbError::AuthFailed {
                    reason: "server requires VncAuth password, but none was provided".to_owned(),
                });
            };
            let mut sec = SecTypeVncAuth::new(password);
            sec.handshake(&mut stream).await?;
            Ok((stream, "VncAuth (Unencrypted)".to_owned(), false, None))
        }
        SecurityTypeId::Dh => {
            config
                .verifier
                .verify_unencrypted(host_id, SecurityTypeId::Dh)?;
            let mut sec = SecTypeArd::new(credentials.clone());
            sec.handshake(&mut stream).await?;
            Ok((stream, "Apple ARD (DH Auth)".to_owned(), false, None))
        }
        SecurityTypeId::VeNCrypt => {
            let outcome = negotiate_vencrypt(
                stream,
                host_id,
                sni_host,
                credentials,
                &config.security_policy,
                &config.verifier,
            )
            .await?;
            let upgraded = outcome.stream.with_timeouts(
                Some(config.handshake_timeout),
                Some(config.handshake_timeout),
            );
            let enc = outcome.subtype.uses_tls();
            let detail = format!("VeNCrypt / {:?}", outcome.subtype);
            Ok((upgraded, detail, enc, outcome.fingerprint))
        }
        SecurityTypeId::Ra2
        | SecurityTypeId::Ra2ne
        | SecurityTypeId::Ra256
        | SecurityTypeId::Ra2ne256 => {
            let variant = Ra2Variant::from_security_type(chosen_sec).unwrap_or(Ra2Variant::Ra256);
            let outcome =
                negotiate_ra2(stream, variant, host_id, credentials, &config.verifier).await?;
            let upgraded = outcome.stream.with_timeouts(
                Some(config.handshake_timeout),
                Some(config.handshake_timeout),
            );
            let enc = variant.keeps_encryption();
            let detail = match variant {
                Ra2Variant::Ra256 => "RA256 (AES-256-EAX)".to_owned(),
                Ra2Variant::Ra2 => "RA2 (AES-128-EAX)".to_owned(),
                Ra2Variant::Ra2ne256 => "RA2ne256 (Unencrypted)".to_owned(),
                Ra2Variant::Ra2ne => "RA2ne (Unencrypted)".to_owned(),
            };
            Ok((upgraded, detail, enc, Some(outcome.fingerprint)))
        }
        other => Err(RfbError::NoSecurityTypes {
            reason: format!("security type {other:?} is not supported"),
        }),
    }
}

async fn read_server_init(stream: &mut BufferedStream) -> Result<ServerInit, RfbError> {
    let mut hdr = [0u8; ServerInit::HEADER_LEN];
    stream.read_exact(&mut hdr).await?;

    let width = u16::from_be_bytes([hdr[0], hdr[1]]);
    let height = u16::from_be_bytes([hdr[2], hdr[3]]);
    let mut pf_slice: &[u8] = &hdr[4..20];
    let pixel_format = PixelFormat::decode(&mut pf_slice)?;
    let name_len = usize::try_from(u32::from_be_bytes([hdr[20], hdr[21], hdr[22], hdr[23]]))
        .map_err(|_| RfbError::LimitExceeded {
            context: "ServerInit.desktop_name",
            actual: usize::MAX,
            limit: MAX_DESKTOP_NAME_LEN,
        })?;
    let name_bytes = stream
        .read_vec_bounded(name_len, MAX_DESKTOP_NAME_LEN, "ServerInit.desktop_name")
        .await?;
    let desktop_name = String::from_utf8_lossy(&name_bytes).into_owned();

    let init = ServerInit {
        framebuffer_width: width,
        framebuffer_height: height,
        pixel_format,
        desktop_name,
    };
    init.validate()?;
    Ok(init)
}

/// Capabilities confirmed by the remote server during the session.
#[derive(Debug, Default)]
#[allow(clippy::struct_excessive_bools)]
struct ServerCapabilities {
    extended_desktop_size: bool,
    fence: bool,
    continuous_updates: bool,
    continuous_updates_active: bool,
    qemu_extended_key_event: bool,
    extended_mouse_buttons: bool,
    xvp_supported: bool,
    audio_active: bool,
    file_transfer_supported: bool,
    screens: Vec<Screen>,
    led_state: u8,
}

/// Mutable state owned exclusively by the async session network loop.
struct SessionRuntimeState {
    fb_width: u16,
    fb_height: u16,
    active_pf: PixelFormat,
    full_color_pf: PixelFormat,
    pending_pf: Option<PixelFormat>,
    /// Number of outstanding `FramebufferUpdateRequest`s in flight (non-continuous mode).
    /// Prevents `RequestFullRefresh` from inflating in-flight requests and ensures
    /// `SetPixelFormat` is only sent once all in-flight updates have arrived.
    in_flight_fbur: usize,
    /// Coalesced full-refresh request queued while a `FramebufferUpdateRequest` is in flight.
    pending_full_refresh: bool,
    colour_map: ColourMap,
    caps: ServerCapabilities,
    clipboard: ClipboardManager,
    qual_selector: QualSelector,
    last_encoding: Option<Encoding>,
    fence_seq: u64,
    in_flight_fence: Option<(u64, Instant)>,
    last_pointer_move_sent: Option<Instant>,
    last_pointer_mask: (u8, u8),
    deferred_move: Option<(u8, u8, u16, u16)>,
    output_order: OutputPixelOrder,
    view_only: bool,
    accept_bell: bool,
    pointer_event_interval: Duration,
    audio_format: QemuAudioSampleFormat,
    audio_channels: u8,
    audio_frequency: u32,
    frames_since_tick: u32,
    last_fps_tick: Instant,
}

impl SessionRuntimeState {
    fn new(info: &SessionInfo, config: &SessionConfig) -> Self {
        Self {
            fb_width: info.width,
            fb_height: info.height,
            active_pf: info.pixel_format,
            full_color_pf: info.pixel_format,
            pending_pf: None,
            // `connect_with_stream` sends the initial non-incremental `FramebufferUpdateRequest`.
            in_flight_fbur: 1,
            pending_full_refresh: false,
            colour_map: ColourMap::new(),
            caps: ServerCapabilities::default(),
            clipboard: ClipboardManager::new(config.clipboard.clone()),
            qual_selector: QualSelector::new(config.quality_mode),
            last_encoding: None,
            fence_seq: 0,
            in_flight_fence: None,
            last_pointer_move_sent: None,
            last_pointer_mask: (0, 0),
            deferred_move: None,
            output_order: config.output_order,
            view_only: config.view_only,
            accept_bell: config.accept_bell,
            pointer_event_interval: config.pointer_event_interval,
            audio_format: QemuAudioSampleFormat::S16,
            audio_channels: 2,
            audio_frequency: 44_100,
            frames_since_tick: 0,
            last_fps_tick: Instant::now(),
        }
    }

    fn snapshot_stats(&mut self, now: Instant) -> SessionStats {
        let elapsed_ms = now
            .saturating_duration_since(self.last_fps_tick)
            .as_millis()
            .max(1);
        let fps_tenths_u128 = (u128::from(self.frames_since_tick) * 10_000) / elapsed_ms;
        let fps_tenths = u16::try_from(fps_tenths_u128).unwrap_or(u16::MAX);
        self.frames_since_tick = 0;
        self.last_fps_tick = now;

        SessionStats {
            bandwidth_kbps: self.qual_selector.bandwidth_kbps_at(now),
            rtt_ms: self.qual_selector.rtt_ms(),
            quality_tier: self.qual_selector.current_profile().tier,
            quality_mode: self.qual_selector.mode(),
            last_encoding: self.last_encoding,
            continuous_updates: self.caps.continuous_updates_active,
            extended_desktop_size: self.caps.extended_desktop_size,
            extended_clipboard: self.clipboard.server_supports_extended(),
            qemu_extended_keys: self.caps.qemu_extended_key_event,
            led_state: self.caps.led_state,
            fps_tenths,
            xvp_supported: self.caps.xvp_supported,
            audio_active: self.caps.audio_active,
            file_transfer_supported: self.caps.file_transfer_supported,
        }
    }
}

#[allow(clippy::too_many_lines)]
async fn run_session_loop(
    mut stream: BufferedStream,
    pipeline: DecoderPipeline,
    info: SessionInfo,
    config: SessionConfig,
    mut input_rx: QueueReceiver<SessionInput>,
    event_tx: QueueSender<SessionEvent>,
    cancel: CancellationToken,
) -> CloseReason {
    let mut state = SessionRuntimeState::new(&info, &config);
    let mut out_buf = BytesMut::with_capacity(512);
    let mut pending_input: Option<SessionInput> = None;

    let mut telemetry_tick = tokio::time::interval(Duration::from_secs(1));
    telemetry_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    // Consume the immediate initial tick.
    let _ = telemetry_tick.tick().await;

    let pointer_sleep = tokio::time::sleep(Duration::from_secs(3600));
    tokio::pin!(pointer_sleep);
    let mut pointer_timer_armed = false;

    let (close_reason, detail) = loop {
        if let Err(err) = pipeline.check_error() {
            let reason = err.close_reason();
            break (reason, Some(err.to_string()));
        }

        if let Some(queued) = pending_input.take() {
            match queued {
                SessionInput::Disconnect => break (CloseReason::UserDisconnect, None),
                other => {
                    let (to_send, next_pending) =
                        coalesce_pointer_moves(other, state.last_pointer_mask, &mut input_rx);
                    pending_input = next_pending;
                    if let Err(err) = process_input_with_interval(
                        to_send,
                        &mut state,
                        &mut out_buf,
                        &mut stream,
                        pointer_sleep.as_mut(),
                        &mut pointer_timer_armed,
                    )
                    .await
                    {
                        let reason = err.close_reason();
                        break (reason, Some(err.to_string()));
                    }
                    continue;
                }
            }
        }

        tokio::select! {
            biased;
            () = cancel.cancelled() => {
                break (CloseReason::Cancelled, None);
            }
            () = &mut pointer_sleep, if pointer_timer_armed => {
                pointer_timer_armed = false;
                if let Err(err) = flush_deferred_pointer(&mut state, &mut out_buf, &mut stream).await {
                    let reason = err.close_reason();
                    break (reason, Some(err.to_string()));
                }
            }
            maybe_input = input_rx.recv() => {
                match maybe_input {
                    Some(SessionInput::Disconnect) | None => {
                        break (CloseReason::UserDisconnect, None);
                    }
                    Some(input) => {
                        let (to_send, next_pending) =
                            coalesce_pointer_moves(input, state.last_pointer_mask, &mut input_rx);
                        pending_input = next_pending;
                        if let Err(err) = process_input_with_interval(
                            to_send,
                            &mut state,
                            &mut out_buf,
                            &mut stream,
                            pointer_sleep.as_mut(),
                            &mut pointer_timer_armed,
                        )
                        .await
                        {
                            let reason = err.close_reason();
                            break (reason, Some(err.to_string()));
                        }
                    }
                }
            }
            _ = telemetry_tick.tick() => {
                if let Err(err) = handle_telemetry_tick(&mut state, &mut out_buf, &mut stream, &event_tx).await {
                    let reason = err.close_reason();
                    break (reason, Some(err.to_string()));
                }
            }
            msg_byte_res = stream.read_u8() => {
                match msg_byte_res {
                    Ok(msg_byte) => {
                        if let Err(err) = handle_server_message(
                            msg_byte,
                            &mut stream,
                            &pipeline,
                            &mut state,
                            &mut out_buf,
                            &event_tx,
                        ).await {
                            let reason = err.close_reason();
                            break (reason, Some(err.to_string()));
                        }
                    }
                    Err(err) => {
                        let reason = err.close_reason();
                        break (reason, Some(err.to_string()));
                    }
                }
            }
        }
    };

    if close_reason == CloseReason::Cancelled {
        // Without the queued releases, keys and buttons would stay pressed on the server.
        let _ = tokio::time::timeout(
            RELEASE_TIMEOUT,
            send_queued_releases(
                pending_input,
                &mut input_rx,
                &mut state,
                &mut out_buf,
                &mut stream,
            ),
        )
        .await;
    }

    // Ensure the CPU decoder thread shuts down cleanly before announcing closure.
    drop(pipeline);
    let _ = stream.shutdown().await;
    tracing::info!(target: "RfbClient", %close_reason, ?detail, "RFB session closed");
    let _ = event_tx.send(SessionEvent::Closed {
        reason: close_reason,
        detail,
    });
    close_reason
}

/// Sends the key and button events that were queued before the session was cancelled.
/// Anything else that is still queued no longer matters.
async fn send_queued_releases(
    pending: Option<SessionInput>,
    input_rx: &mut QueueReceiver<SessionInput>,
    state: &mut SessionRuntimeState,
    out_buf: &mut BytesMut,
    stream: &mut BufferedStream,
) -> Result<(), RfbError> {
    let mut next = pending;
    while let Some(input) = next.take().or_else(|| input_rx.try_recv().ok()) {
        match input {
            SessionInput::KeyEvent { down: false, .. }
            | SessionInput::ExtendedKeyEvent { down: false, .. } => {
                handle_non_pointer_input(input, state, out_buf, stream).await?;
            }
            SessionInput::PointerEvent {
                button_mask: 0,
                x,
                y,
            }
            | SessionInput::ExtendedPointerEvent {
                button_mask: 0,
                extended_buttons: 0,
                x,
                y,
            } if state.last_pointer_mask != (0, 0) && !state.view_only => {
                let x = x.min(state.fb_width.saturating_sub(1));
                let y = y.min(state.fb_height.saturating_sub(1));
                send_pointer_wire(0, 0, x, y, state, out_buf, stream).await?;
            }
            SessionInput::Disconnect => break,
            _ => {}
        }
    }
    Ok(())
}

/// Drains consecutive queued move-only `PointerEvent`s / `ExtendedPointerEvent`s that share
/// the already-active button mask so rapid mouse motion never builds up queue lag, while
/// preserving every click, release, scroll pulse, keyboard, and clipboard event at its exact
/// coordinates and in exact order.
fn coalesce_pointer_moves(
    first: SessionInput,
    last_pointer_mask: (u8, u8),
    input_rx: &mut QueueReceiver<SessionInput>,
) -> (SessionInput, Option<SessionInput>) {
    const WHEEL_BITS: u8 = rfb_core::pointer_buttons::WHEEL_UP
        | rfb_core::pointer_buttons::WHEEL_DOWN
        | rfb_core::pointer_buttons::WHEEL_LEFT
        | rfb_core::pointer_buttons::WHEEL_RIGHT;

    let (button_mask, ext_buttons, mut x, mut y, is_extended) = match first {
        SessionInput::PointerEvent { button_mask, x, y } => (button_mask, 0u8, x, y, false),
        SessionInput::ExtendedPointerEvent {
            button_mask,
            extended_buttons,
            x,
            y,
        } => (button_mask, extended_buttons, x, y, true),
        other => return (other, None),
    };

    // Never coalesce a button state transition (click / release) or scroll pulse with later
    // drag moves — doing so would shift the click position to the later move's coordinates.
    if (button_mask, ext_buttons) != last_pointer_mask || (button_mask & WHEEL_BITS) != 0 {
        return (
            build_pointer_input(button_mask, ext_buttons, x, y, is_extended),
            None,
        );
    }

    loop {
        match input_rx.try_recv() {
            Ok(SessionInput::PointerEvent {
                button_mask: next_mask,
                x: nx,
                y: ny,
            }) if !is_extended && next_mask == button_mask => {
                x = nx;
                y = ny;
            }
            Ok(SessionInput::ExtendedPointerEvent {
                button_mask: next_mask,
                extended_buttons: next_ext,
                x: nx,
                y: ny,
            }) if next_mask == button_mask && next_ext == ext_buttons => {
                x = nx;
                y = ny;
            }
            Ok(other) => {
                let merged = build_pointer_input(button_mask, ext_buttons, x, y, is_extended);
                return (merged, Some(other));
            }
            Err(_) => {
                let merged = build_pointer_input(button_mask, ext_buttons, x, y, is_extended);
                return (merged, None);
            }
        }
    }
}

const fn build_pointer_input(
    button_mask: u8,
    ext_buttons: u8,
    x: u16,
    y: u16,
    is_extended: bool,
) -> SessionInput {
    if is_extended {
        SessionInput::ExtendedPointerEvent {
            button_mask,
            extended_buttons: ext_buttons,
            x,
            y,
        }
    } else {
        SessionInput::PointerEvent { button_mask, x, y }
    }
}

async fn process_input_with_interval(
    input: SessionInput,
    state: &mut SessionRuntimeState,
    out_buf: &mut BytesMut,
    stream: &mut BufferedStream,
    pointer_sleep: std::pin::Pin<&mut tokio::time::Sleep>,
    pointer_timer_armed: &mut bool,
) -> Result<(), RfbError> {
    match input {
        SessionInput::PointerEvent { button_mask, x, y } => {
            handle_pointer_event_throttled(
                button_mask,
                0,
                x,
                y,
                state,
                out_buf,
                stream,
                pointer_sleep,
                pointer_timer_armed,
            )
            .await
        }
        SessionInput::ExtendedPointerEvent {
            button_mask,
            extended_buttons,
            x,
            y,
        } => {
            handle_pointer_event_throttled(
                button_mask,
                extended_buttons,
                x,
                y,
                state,
                out_buf,
                stream,
                pointer_sleep,
                pointer_timer_armed,
            )
            .await
        }
        other => {
            // Flush any deferred mouse position right before keyboard/click/clipboard commands
            // so the remote cursor is always up-to-date.
            if *pointer_timer_armed {
                *pointer_timer_armed = false;
                flush_deferred_pointer(state, out_buf, stream).await?;
            }
            handle_non_pointer_input(other, state, out_buf, stream).await
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn handle_pointer_event_throttled(
    button_mask: u8,
    ext_buttons: u8,
    x: u16,
    y: u16,
    state: &mut SessionRuntimeState,
    out_buf: &mut BytesMut,
    stream: &mut BufferedStream,
    pointer_sleep: std::pin::Pin<&mut tokio::time::Sleep>,
    pointer_timer_armed: &mut bool,
) -> Result<(), RfbError> {
    if state.view_only {
        return Ok(());
    }
    let clamped_x = x.min(state.fb_width.saturating_sub(1));
    let clamped_y = y.min(state.fb_height.saturating_sub(1));
    let mask_pair = (button_mask, ext_buttons);
    let is_move_only = mask_pair == state.last_pointer_mask;

    if is_move_only && !state.pointer_event_interval.is_zero() {
        let now = Instant::now();
        if let Some(last_sent) = state.last_pointer_move_sent {
            let elapsed = now.saturating_duration_since(last_sent);
            if elapsed < state.pointer_event_interval {
                state.deferred_move = Some((button_mask, ext_buttons, clamped_x, clamped_y));
                if !*pointer_timer_armed {
                    let remaining = state.pointer_event_interval.saturating_sub(elapsed);
                    pointer_sleep.reset(tokio::time::Instant::now() + remaining);
                    *pointer_timer_armed = true;
                }
                return Ok(());
            }
        }
    }

    // Immediate delivery for clicks, releases, scroll pulses, or moves past the interval.
    state.deferred_move = None;
    *pointer_timer_armed = false;
    send_pointer_wire(
        button_mask,
        ext_buttons,
        clamped_x,
        clamped_y,
        state,
        out_buf,
        stream,
    )
    .await
}

async fn flush_deferred_pointer(
    state: &mut SessionRuntimeState,
    out_buf: &mut BytesMut,
    stream: &mut BufferedStream,
) -> Result<(), RfbError> {
    if let Some((mask, ext, x, y)) = state.deferred_move.take() {
        send_pointer_wire(mask, ext, x, y, state, out_buf, stream).await?;
    }
    Ok(())
}

async fn send_pointer_wire(
    button_mask: u8,
    ext_buttons: u8,
    x: u16,
    y: u16,
    state: &mut SessionRuntimeState,
    out_buf: &mut BytesMut,
    stream: &mut BufferedStream,
) -> Result<(), RfbError> {
    out_buf.clear();
    let msg = if state.caps.extended_mouse_buttons && ext_buttons != 0 {
        ClientMessage::ExtendedPointerEvent {
            button_mask,
            extended_buttons: ext_buttons,
            x,
            y,
        }
    } else {
        ClientMessage::PointerEvent { button_mask, x, y }
    };
    msg.encode(out_buf)?;
    stream.write_and_flush(out_buf).await?;
    state.last_pointer_mask = (button_mask, ext_buttons);
    state.last_pointer_move_sent = Some(Instant::now());
    Ok(())
}

#[allow(clippy::too_many_lines)]
async fn handle_non_pointer_input(
    input: SessionInput,
    state: &mut SessionRuntimeState,
    out_buf: &mut BytesMut,
    stream: &mut BufferedStream,
) -> Result<(), RfbError> {
    out_buf.clear();
    match input {
        SessionInput::KeyEvent { down, keysym } => {
            if state.view_only {
                return Ok(());
            }
            ClientMessage::KeyEvent { down, key: keysym }.encode(out_buf)?;
            stream.write_and_flush(out_buf).await
        }
        SessionInput::ExtendedKeyEvent {
            down,
            keysym,
            keycode,
        } => {
            if state.view_only {
                return Ok(());
            }
            if state.caps.qemu_extended_key_event
                && let Some(code) = keycode
            {
                ClientMessage::QemuExtendedKeyEvent {
                    down,
                    keysym,
                    keycode: code,
                }
                .encode(out_buf)?;
                return stream.write_and_flush(out_buf).await;
            }
            ClientMessage::KeyEvent { down, key: keysym }.encode(out_buf)?;
            stream.write_and_flush(out_buf).await
        }
        SessionInput::ClientCutText(bytes) => {
            if state.view_only {
                return Ok(());
            }
            ClientMessage::ClientCutText(bytes).encode(out_buf)?;
            stream.write_and_flush(out_buf).await
        }
        SessionInput::SetClipboardText(text) => {
            if state.view_only {
                return Ok(());
            }
            if let Some(msg) = state.clipboard.on_local_text(&text)? {
                msg.encode(out_buf)?;
                stream.write_and_flush(out_buf).await?;
            }
            Ok(())
        }
        SessionInput::SetClipboardConfig(cfg) => {
            state.clipboard.set_config(cfg);
            Ok(())
        }
        SessionInput::TypeText(text) => {
            if state.view_only {
                return Ok(());
            }
            let events = text_to_keystrokes(&text);
            for (down, key) in events {
                ClientMessage::KeyEvent { down, key }.encode(out_buf)?;
            }
            if !out_buf.is_empty() {
                stream.write_and_flush(out_buf).await?;
            }
            Ok(())
        }
        SessionInput::RequestDesktopSize { width, height } => {
            if !state.caps.extended_desktop_size || width == 0 || height == 0 {
                return Ok(());
            }
            let screen = state.caps.screens.first().copied().map_or(
                Screen {
                    id: 0,
                    x: 0,
                    y: 0,
                    width,
                    height,
                    flags: 0,
                },
                |mut s| {
                    s.x = 0;
                    s.y = 0;
                    s.width = width;
                    s.height = height;
                    s
                },
            );
            ClientMessage::SetDesktopSize {
                width,
                height,
                screens: vec![screen],
            }
            .encode(out_buf)?;
            stream.write_and_flush(out_buf).await
        }
        SessionInput::SetQualityMode(mode) => {
            if let Some(profile) = state.qual_selector.set_mode(mode) {
                apply_quality_profile(&profile, state, out_buf, stream).await?;
            }
            Ok(())
        }
        SessionInput::SetViewOnly(view_only) => {
            state.view_only = view_only;
            Ok(())
        }
        SessionInput::SendXvp(code) => {
            if state.view_only {
                return Ok(());
            }
            ClientMessage::Xvp { version: 1, code }.encode(out_buf)?;
            stream.write_and_flush(out_buf).await
        }
        SessionInput::SetAudio {
            enabled,
            channels,
            frequency,
        } => {
            state.audio_channels = channels.clamp(1, 2);
            state.audio_frequency = frequency.clamp(8_000, 96_000);
            state.audio_format = QemuAudioSampleFormat::S16;
            if enabled {
                ClientMessage::QemuAudioSetFormat {
                    sample_format: state.audio_format,
                    channels: state.audio_channels,
                    frequency: state.audio_frequency,
                }
                .encode(out_buf)?;
            }
            ClientMessage::QemuAudioEnable { enabled }.encode(out_buf)?;
            state.caps.audio_active = enabled;
            stream.write_and_flush(out_buf).await
        }
        SessionInput::SendChat(payload) => {
            ClientMessage::TextChat(payload).encode(out_buf)?;
            stream.write_and_flush(out_buf).await
        }
        SessionInput::SendFileTransfer {
            op,
            param,
            size,
            payload,
        } => {
            if !state.caps.file_transfer_supported {
                tracing::debug!(
                    target: "RfbClient",
                    ?op,
                    "Ignoring FileTransfer command because server did not advertise FileTransfer support"
                );
                return Ok(());
            }
            ClientMessage::FileTransfer {
                op,
                param,
                size,
                payload,
            }
            .encode(out_buf)?;
            stream.write_and_flush(out_buf).await
        }
        SessionInput::RequestFullRefresh => {
            if state.caps.continuous_updates_active || state.in_flight_fbur == 0 {
                ClientMessage::FramebufferUpdateRequest {
                    incremental: false,
                    rect: Rect::new(0, 0, state.fb_width, state.fb_height),
                }
                .encode(out_buf)?;
                if !state.caps.continuous_updates_active {
                    state.in_flight_fbur = state.in_flight_fbur.saturating_add(1);
                }
                stream.write_and_flush(out_buf).await
            } else {
                // A request is already in flight; coalesce into the next frame boundary so we
                // never accumulate multiple concurrent FBURs or race a `SetPixelFormat` switch.
                state.pending_full_refresh = true;
                Ok(())
            }
        }
        SessionInput::PointerEvent { .. }
        | SessionInput::ExtendedPointerEvent { .. }
        | SessionInput::Disconnect => Ok(()),
    }
}

async fn apply_quality_profile(
    profile: &QualityProfile,
    state: &mut SessionRuntimeState,
    out_buf: &mut BytesMut,
    stream: &mut BufferedStream,
) -> Result<(), RfbError> {
    out_buf.clear();
    let encodings = profile.to_set_encodings(&default_pseudo_encodings());
    ClientMessage::SetEncodings(encodings).encode(out_buf)?;

    // Schedule pixel format change safely through the stream barrier.
    // Keep the server's native 32-bit format for `ColorLevel::Full` to avoid server-side swizzling.
    let desired_pf = match profile.color_level {
        rfb_decode::ColorLevel::Full => state.full_color_pf,
        other => other.pixel_format(state.output_order),
    };
    if desired_pf != state.active_pf || state.pending_pf.is_some() {
        let already_waiting = state.pending_pf.replace(desired_pf).is_some();
        if state.caps.continuous_updates_active && !already_waiting {
            // Pause continuous updates so `EndOfContinuousUpdates` serves as an exact barrier.
            ClientMessage::EnableContinuousUpdates {
                enable: false,
                rect: Rect::new(0, 0, state.fb_width, state.fb_height),
            }
            .encode(out_buf)?;
        }
    }

    stream.write_and_flush(out_buf).await
}

async fn handle_telemetry_tick(
    state: &mut SessionRuntimeState,
    out_buf: &mut BytesMut,
    stream: &mut BufferedStream,
    event_tx: &QueueSender<SessionEvent>,
) -> Result<(), RfbError> {
    let now = Instant::now();

    // Send a Fence RTT probe if supported and no probe is already in flight.
    if state.caps.fence && state.in_flight_fence.is_none() {
        state.fence_seq = state.fence_seq.wrapping_add(1);
        let seq = state.fence_seq;
        out_buf.clear();
        ClientMessage::ClientFence {
            flags: fence_flags::REQUEST,
            payload: seq.to_be_bytes().to_vec(),
        }
        .encode(out_buf)?;
        stream.write_and_flush(out_buf).await?;
        state.in_flight_fence = Some((seq, now));
    }

    if let Some(new_profile) = state.qual_selector.evaluate_at(now) {
        tracing::info!(
            target: "QualSelector",
            tier = ?new_profile.tier,
            jpeg = new_profile.jpeg_quality,
            compress = new_profile.compress_level,
            "Adapting session quality profile"
        );
        apply_quality_profile(&new_profile, state, out_buf, stream).await?;
    }

    let telemetry = state.snapshot_stats(now);
    event_tx.send_lossy(SessionEvent::StatsUpdated(telemetry));
    Ok(())
}

/// Rectangles of one update are handed to the decoder whenever this much has arrived.
const PARTIAL_UPDATE_BYTES: usize = 1024 * 1024;

#[allow(clippy::too_many_lines)]
async fn handle_framebuffer_update(
    stream: &mut BufferedStream,
    pipeline: &DecoderPipeline,
    state: &mut SessionRuntimeState,
    out_buf: &mut BytesMut,
    event_tx: &QueueSender<SessionEvent>,
) -> Result<(), RfbError> {
    let _pad = stream.read_u8().await?;
    let rect_count = usize::from(stream.read_u16_be().await?);
    let mut frame_rects: Vec<(RectHeader, Vec<u8>)> = Vec::with_capacity(rect_count.min(1024));
    let mut total_bytes_received = 4usize;
    let mut pending_bytes = 0usize;
    let mut request_full_refresh = false;
    let mut resized_this_update = false;

    for _ in 0..rect_count {
        let mut hdr_bytes = [0u8; RectHeader::WIRE_LEN];
        stream.read_exact(&mut hdr_bytes).await?;
        total_bytes_received += RectHeader::WIRE_LEN;
        let mut slice: &[u8] = &hdr_bytes;
        let header = RectHeader::decode(&mut slice)?;

        match header.encoding {
            EncodingId::Pseudo(PseudoEncoding::LastRect) => break,
            EncodingId::Pseudo(PseudoEncoding::DesktopSize) => {
                if !frame_rects.is_empty() {
                    pipeline
                        .send_rects(std::mem::take(&mut frame_rects), true)
                        .await?;
                }
                state.fb_width = header.rect.width;
                state.fb_height = header.rect.height;
                pipeline.send(DecodeJob::Resize {
                    width: header.rect.width,
                    height: header.rect.height,
                })?;
                request_full_refresh = true;
                resized_this_update = true;
                let _ = event_tx.send(SessionEvent::DesktopResized {
                    width: header.rect.width,
                    height: header.rect.height,
                });
            }
            EncodingId::Pseudo(PseudoEncoding::ExtendedDesktopSize) => {
                let screens = read_extended_desktop_screens(stream).await?;
                state.caps.extended_desktop_size = true;
                state.caps.screens.clone_from(&screens);
                if header.rect.width > 0
                    && header.rect.height > 0
                    && (header.rect.width != state.fb_width
                        || header.rect.height != state.fb_height)
                {
                    if !frame_rects.is_empty() {
                        pipeline
                            .send_rects(std::mem::take(&mut frame_rects), true)
                            .await?;
                    }
                    state.fb_width = header.rect.width;
                    state.fb_height = header.rect.height;
                    pipeline.send(DecodeJob::Resize {
                        width: header.rect.width,
                        height: header.rect.height,
                    })?;
                    request_full_refresh = true;
                    resized_this_update = true;
                    let _ = event_tx.send(SessionEvent::DesktopResized {
                        width: header.rect.width,
                        height: header.rect.height,
                    });
                }
                let _ = event_tx.send(SessionEvent::ExtendedDesktopResized {
                    width: header.rect.width,
                    height: header.rect.height,
                    reason: header.rect.x,
                    status: header.rect.y,
                    screens,
                });
            }
            EncodingId::Pseudo(PseudoEncoding::DesktopName) => {
                let raw_len = stream.read_u32_be().await?;
                let len = usize::try_from(raw_len).map_err(|_| RfbError::LimitExceeded {
                    context: "DesktopName.length",
                    actual: usize::MAX,
                    limit: MAX_DESKTOP_NAME_LEN,
                })?;
                let name_bytes = stream
                    .read_vec_bounded(len, MAX_DESKTOP_NAME_LEN, "DesktopName")
                    .await?;
                let new_name = String::from_utf8_lossy(&name_bytes).into_owned();
                let _ = event_tx.send(SessionEvent::DesktopNameChanged(new_name));
            }
            EncodingId::Pseudo(PseudoEncoding::Cursor) => {
                let shape =
                    decode_cursor_rect(header, stream, state.active_pf, &state.colour_map).await?;
                let _ = event_tx.send(SessionEvent::CursorShapeUpdated(shape));
            }
            EncodingId::Pseudo(PseudoEncoding::XCursor) => {
                let shape = decode_xcursor_rect(header, stream).await?;
                let _ = event_tx.send(SessionEvent::CursorShapeUpdated(shape));
            }
            EncodingId::Pseudo(PseudoEncoding::CursorWithAlpha) => {
                let shape = decode_cursor_with_alpha_rect(header, stream).await?;
                let _ = event_tx.send(SessionEvent::CursorShapeUpdated(shape));
            }
            EncodingId::Pseudo(PseudoEncoding::PointerPos) => {
                let _ = event_tx.send(SessionEvent::CursorPositionUpdated {
                    x: header.rect.x,
                    y: header.rect.y,
                });
            }
            // `RustVNC` servers up to 0.1.4 announce these two as pseudo-rectangles. The standard
            // uses `ServerFence` and `EndOfContinuousUpdates` messages instead.
            EncodingId::Pseudo(PseudoEncoding::Fence) => {
                state.caps.fence = true;
            }
            EncodingId::Pseudo(PseudoEncoding::ContinuousUpdates) => {
                state.caps.continuous_updates = true;
            }
            EncodingId::Pseudo(PseudoEncoding::QemuExtendedKeyEvent) => {
                state.caps.qemu_extended_key_event = true;
            }
            EncodingId::Pseudo(PseudoEncoding::QemuLedState) => {
                let leds = stream.read_u8().await?;
                state.caps.led_state = leds;
                let _ = event_tx.send(SessionEvent::LedStateChanged(leds));
            }
            EncodingId::Pseudo(PseudoEncoding::ExtendedMouseButtons) => {
                state.caps.extended_mouse_buttons = true;
            }
            EncodingId::Pseudo(PseudoEncoding::ClipboardAvailability) => {
                // Server acknowledges clipboard availability; no payload bytes follow.
            }
            EncodingId::Pseudo(PseudoEncoding::FileTransfer) => {
                state.caps.file_transfer_supported = true;
            }
            EncodingId::Pseudo(PseudoEncoding::ClientRedirect) => {
                let port = stream.read_u16_be().await?;
                let host_len = usize::try_from(stream.read_u32_be().await?).map_err(|_| {
                    RfbError::LimitExceeded {
                        context: "ClientRedirect.host",
                        actual: usize::MAX,
                        limit: MAX_DESKTOP_NAME_LEN,
                    }
                })?;
                let host_bytes = stream
                    .read_vec_bounded(host_len, MAX_DESKTOP_NAME_LEN, "ClientRedirect.host")
                    .await?;
                let subj_len = usize::try_from(stream.read_u32_be().await?).map_err(|_| {
                    RfbError::LimitExceeded {
                        context: "ClientRedirect.x509_subject",
                        actual: usize::MAX,
                        limit: MAX_DESKTOP_NAME_LEN,
                    }
                })?;
                let subj_bytes = stream
                    .read_vec_bounded(
                        subj_len,
                        MAX_DESKTOP_NAME_LEN,
                        "ClientRedirect.x509_subject",
                    )
                    .await?;
                let host = String::from_utf8_lossy(&host_bytes).into_owned();
                let x509_subject = String::from_utf8_lossy(&subj_bytes).into_owned();
                let _ = event_tx.send(SessionEvent::ServerRedirect {
                    host,
                    port,
                    x509_subject,
                });
            }
            _ => {
                if let EncodingId::Encoding(enc) = header.encoding {
                    state.last_encoding = Some(enc);
                }
                // Decode what has arrived while the rest is still on its way.
                if pending_bytes >= PARTIAL_UPDATE_BYTES {
                    pending_bytes = 0;
                    pipeline
                        .send_rects(std::mem::take(&mut frame_rects), false)
                        .await?;
                }
                let payload = read_rect_payload(
                    header,
                    stream,
                    state.active_pf,
                    state.fb_width,
                    state.fb_height,
                )
                .await?;
                total_bytes_received += payload.len();
                pending_bytes += payload.len();
                frame_rects.push((header, payload));
            }
        }
    }

    state
        .qual_selector
        .record_bytes_at(total_bytes_received, Instant::now());

    if !frame_rects.is_empty() {
        state.frames_since_tick = state.frames_since_tick.saturating_add(1);
        pipeline.send_rects(frame_rects, true).await?;
    }

    // Apply any pending pixel format switch cleanly at the frame boundary when not streaming
    // AND no earlier `FramebufferUpdateRequest` remains in flight on the wire.
    out_buf.clear();
    if !state.caps.continuous_updates_active {
        state.in_flight_fbur = state.in_flight_fbur.saturating_sub(1);
        if state.pending_full_refresh {
            state.pending_full_refresh = false;
            request_full_refresh = true;
        }
        if state.in_flight_fbur == 0 {
            if let Some(new_pf) = state.pending_pf.take() {
                ClientMessage::SetPixelFormat(new_pf).encode(out_buf)?;
                state.active_pf = new_pf;
                pipeline.send(DecodeJob::SetPixelFormat(new_pf))?;
                request_full_refresh = true;
            }
            // No update can be in flight here, so this is the safe place to start streaming.
            if state.caps.continuous_updates {
                ClientMessage::EnableContinuousUpdates {
                    enable: true,
                    rect: Rect::new(0, 0, state.fb_width, state.fb_height),
                }
                .encode(out_buf)?;
                state.caps.continuous_updates_active = true;
            }
            if !state.caps.continuous_updates_active || request_full_refresh {
                ClientMessage::FramebufferUpdateRequest {
                    incremental: !request_full_refresh,
                    rect: Rect::new(0, 0, state.fb_width, state.fb_height),
                }
                .encode(out_buf)?;
                if !state.caps.continuous_updates_active {
                    state.in_flight_fbur = 1;
                }
            }
            stream.write_and_flush(out_buf).await?;
        }
    } else if resized_this_update && state.pending_pf.is_none() {
        // Re-announce continuous updates for the new virtual desktop bounds. While a pixel
        // format switch is pending, `EndOfContinuousUpdates` does this with the new size.
        ClientMessage::EnableContinuousUpdates {
            enable: true,
            rect: Rect::new(0, 0, state.fb_width, state.fb_height),
        }
        .encode(out_buf)?;
        stream.write_and_flush(out_buf).await?;
    }

    Ok(())
}

async fn read_extended_desktop_screens(
    stream: &mut BufferedStream,
) -> Result<Vec<Screen>, RfbError> {
    let mut hdr = [0u8; 4];
    stream.read_exact(&mut hdr).await?;
    let count = usize::from(hdr[0]);
    if count > MAX_EXTENDED_DESKTOP_SCREENS {
        return Err(RfbError::LimitExceeded {
            context: "ExtendedDesktopSize.screens",
            actual: count,
            limit: MAX_EXTENDED_DESKTOP_SCREENS,
        });
    }
    let raw = stream
        .read_vec_bounded(
            count * Screen::WIRE_LEN,
            MAX_EXTENDED_DESKTOP_SCREENS * Screen::WIRE_LEN,
            "ExtendedDesktopSize.screens",
        )
        .await?;
    let mut screens = Vec::with_capacity(count);
    let mut slice = raw.as_slice();
    for _ in 0..count {
        screens.push(Screen::decode(&mut slice)?);
    }
    Ok(screens)
}

#[allow(clippy::too_many_lines)]
async fn handle_server_message(
    msg_byte: u8,
    stream: &mut BufferedStream,
    pipeline: &DecoderPipeline,
    state: &mut SessionRuntimeState,
    out_buf: &mut BytesMut,
    event_tx: &QueueSender<SessionEvent>,
) -> Result<(), RfbError> {
    match ServerMessageType::from(msg_byte) {
        ServerMessageType::FramebufferUpdate => {
            handle_framebuffer_update(stream, pipeline, state, out_buf, event_tx).await
        }
        ServerMessageType::SetColourMapEntries => {
            let _pad = stream.read_u8().await?;
            let first_colour = stream.read_u16_be().await?;
            let count = usize::from(stream.read_u16_be().await?);
            if count > MAX_COLOUR_MAP_ENTRIES {
                return Err(RfbError::LimitExceeded {
                    context: "SetColourMapEntries.count",
                    actual: count,
                    limit: MAX_COLOUR_MAP_ENTRIES,
                });
            }
            let raw = stream
                .read_vec_bounded(count * 6, MAX_COLOUR_MAP_ENTRIES * 6, "SetColourMapEntries")
                .await?;
            let mut colours = Vec::with_capacity(count);
            for chunk in raw.as_chunks::<6>().0 {
                colours.push(ColourMapEntry {
                    red: u16::from_be_bytes([chunk[0], chunk[1]]),
                    green: u16::from_be_bytes([chunk[2], chunk[3]]),
                    blue: u16::from_be_bytes([chunk[4], chunk[5]]),
                });
            }
            state.colour_map.set_entries(first_colour, &colours);
            pipeline.send(DecodeJob::UpdateColourMap {
                first_colour,
                colours,
            })
        }
        ServerMessageType::Bell => {
            if state.accept_bell {
                event_tx.send_lossy(SessionEvent::Bell);
            }
            Ok(())
        }
        ServerMessageType::ServerCutText => {
            let mut pad = [0u8; 3];
            stream.read_exact(&mut pad).await?;
            let raw_len = i32::from_be_bytes(stream.read_u32_be().await?.to_be_bytes());
            if raw_len < 0 {
                let len = usize::try_from(raw_len.unsigned_abs()).map_err(|_| {
                    RfbError::LimitExceeded {
                        context: "ExtendedServerCutText.length",
                        actual: usize::MAX,
                        limit: MAX_CUT_TEXT_LEN,
                    }
                })?;
                let payload = stream
                    .read_vec_bounded(len, MAX_CUT_TEXT_LEN, "ExtendedServerCutText")
                    .await?;
                let (maybe_text, maybe_reply) = state.clipboard.on_server_extended(&payload)?;
                let resend = if state.view_only {
                    None
                } else {
                    state.clipboard.resend_after_caps()?
                };
                for reply in maybe_reply.into_iter().chain(resend) {
                    out_buf.clear();
                    reply.encode(out_buf)?;
                    stream.write_and_flush(out_buf).await?;
                }
                if let Some(text) = maybe_text {
                    let _ = event_tx.send(SessionEvent::ClipboardText(text));
                }
            } else {
                let len = usize::try_from(raw_len).map_err(|_| RfbError::LimitExceeded {
                    context: "ServerCutText.length",
                    actual: usize::MAX,
                    limit: MAX_CUT_TEXT_LEN,
                })?;
                let bytes = stream
                    .read_vec_bounded(len, MAX_CUT_TEXT_LEN, "ServerCutText")
                    .await?;
                if let Some(text) = state.clipboard.on_server_legacy(&bytes) {
                    let _ = event_tx.send(SessionEvent::ClipboardText(text));
                }
                let _ = event_tx.send(SessionEvent::ServerCutText(bytes));
            }
            Ok(())
        }
        ServerMessageType::EndOfContinuousUpdates => {
            // The first message only announces support. Streaming starts after the next update.
            state.caps.continuous_updates = true;
            if !state.caps.continuous_updates_active {
                return Ok(());
            }
            // The server stopped streaming: everything it sent before used the old pixel format.
            out_buf.clear();
            let new_pf = state.pending_pf.take();
            if let Some(new_pf) = new_pf {
                ClientMessage::SetPixelFormat(new_pf).encode(out_buf)?;
                state.active_pf = new_pf;
                pipeline.send(DecodeJob::SetPixelFormat(new_pf))?;
            }
            let rect = Rect::new(0, 0, state.fb_width, state.fb_height);
            ClientMessage::EnableContinuousUpdates { enable: true, rect }.encode(out_buf)?;
            if new_pf.is_some() {
                ClientMessage::FramebufferUpdateRequest {
                    incremental: false,
                    rect,
                }
                .encode(out_buf)?;
            }
            stream.write_and_flush(out_buf).await
        }
        ServerMessageType::ServerFence => {
            let mut pad = [0u8; 3];
            stream.read_exact(&mut pad).await?;
            let flags = stream.read_u32_be().await?;
            let len = usize::from(stream.read_u8().await?);
            if len > MAX_FENCE_PAYLOAD_LEN {
                return Err(RfbError::LimitExceeded {
                    context: "ServerFence.payload",
                    actual: len,
                    limit: MAX_FENCE_PAYLOAD_LEN,
                });
            }
            let payload = stream
                .read_vec_bounded(len, MAX_FENCE_PAYLOAD_LEN, "ServerFence.payload")
                .await?;
            // Any `ServerFence` means the server supports the extension.
            state.caps.fence = true;

            if (flags & fence_flags::REQUEST) != 0 {
                // Echo fence back with REQUEST bit cleared to complete synchronization.
                let reply_flags = flags & (fence_flags::BLOCK_BEFORE | fence_flags::BLOCK_AFTER);
                out_buf.clear();
                ClientMessage::ClientFence {
                    flags: reply_flags,
                    payload,
                }
                .encode(out_buf)?;
                stream.write_and_flush(out_buf).await?;
            } else if payload.len() == 8 {
                let seq = u64::from_be_bytes([
                    payload[0], payload[1], payload[2], payload[3], payload[4], payload[5],
                    payload[6], payload[7],
                ]);
                if let Some((expected_seq, sent_at)) = state.in_flight_fence
                    && seq == expected_seq
                {
                    state.in_flight_fence = None;
                    state.qual_selector.record_rtt(sent_at.elapsed());
                }
            }
            Ok(())
        }
        ServerMessageType::Xvp => {
            let _pad = stream.read_u8().await?;
            let _version = stream.read_u8().await?;
            let raw_code = stream.read_u8().await?;
            if let Some(code) = XvpCode::from_u8(raw_code) {
                if code == XvpCode::Init {
                    state.caps.xvp_supported = true;
                }
                let _ = event_tx.send(SessionEvent::XvpStatus(code));
            }
            Ok(())
        }
        ServerMessageType::QemuServerMessage => {
            handle_qemu_server_message(stream, state, event_tx).await
        }
        ServerMessageType::TextChat => handle_text_chat_server_message(stream, event_tx).await,
        ServerMessageType::FileTransfer => {
            handle_file_transfer_server_message(stream, state, event_tx).await
        }
        ServerMessageType::Unknown(_) => {
            let _ = ServerMessage::Bell;
            Err(RfbError::ProtocolViolation(format!(
                "unsupported ServerMessage type {msg_byte}"
            )))
        }
    }
}

async fn handle_qemu_server_message(
    stream: &mut BufferedStream,
    state: &mut SessionRuntimeState,
    event_tx: &QueueSender<SessionEvent>,
) -> Result<(), RfbError> {
    let submsg = stream.read_u8().await?;
    if submsg != 1 {
        return Err(RfbError::ProtocolViolation(format!(
            "unsupported QEMU server submessage {submsg}"
        )));
    }
    let op = stream.read_u16_be().await?;
    match op {
        0 => {
            state.caps.audio_active = false;
            let _ = event_tx.send(SessionEvent::AudioState { active: false });
            Ok(())
        }
        1 => {
            state.caps.audio_active = true;
            let _ = event_tx.send(SessionEvent::AudioState { active: true });
            Ok(())
        }
        2 => {
            let raw_len = stream.read_u32_be().await?;
            let len = usize::try_from(raw_len).map_err(|_| RfbError::LimitExceeded {
                context: "QemuAudioData.length",
                actual: usize::MAX,
                limit: MAX_AUDIO_PACKET_LEN,
            })?;
            let pcm = stream
                .read_vec_bounded(len, MAX_AUDIO_PACKET_LEN, "QemuAudioData")
                .await?;
            event_tx.send_lossy(SessionEvent::AudioData {
                sample_format: state.audio_format,
                channels: state.audio_channels,
                frequency: state.audio_frequency,
                pcm,
            });
            Ok(())
        }
        other => Err(RfbError::ProtocolViolation(format!(
            "unsupported QEMU audio server op {other}"
        ))),
    }
}

async fn handle_text_chat_server_message(
    stream: &mut BufferedStream,
    event_tx: &QueueSender<SessionEvent>,
) -> Result<(), RfbError> {
    let mut pad = [0u8; 3];
    stream.read_exact(&mut pad).await?;
    let raw_len = stream.read_u32_be().await?;
    let payload = match raw_len {
        TEXT_CHAT_OPEN => TextChatPayload::Open,
        TEXT_CHAT_CLOSE => TextChatPayload::Close,
        TEXT_CHAT_FINISHED => TextChatPayload::Finished,
        other => {
            let len = usize::try_from(other).map_err(|_| RfbError::LimitExceeded {
                context: "TextChat.length",
                actual: usize::MAX,
                limit: MAX_CHAT_TEXT_LEN,
            })?;
            let bytes = stream
                .read_vec_bounded(len, MAX_CHAT_TEXT_LEN, "TextChat")
                .await?;
            TextChatPayload::Text(String::from_utf8_lossy(&bytes).into_owned())
        }
    };
    let _ = event_tx.send(SessionEvent::ChatReceived(payload));
    Ok(())
}

async fn handle_file_transfer_server_message(
    stream: &mut BufferedStream,
    state: &mut SessionRuntimeState,
    event_tx: &QueueSender<SessionEvent>,
) -> Result<(), RfbError> {
    let raw_op = stream.read_u8().await?;
    let op = FileTransferOp::from_u8(raw_op)
        .ok_or_else(|| RfbError::ProtocolViolation(format!("invalid FileTransfer op {raw_op}")))?;
    let param = stream.read_u8().await?;
    let _pad = stream.read_u8().await?;
    let size = stream.read_u32_be().await?;
    let raw_len = stream.read_u32_be().await?;
    let len = usize::try_from(raw_len).map_err(|_| RfbError::LimitExceeded {
        context: "FileTransfer.payload",
        actual: usize::MAX,
        limit: MAX_FILE_TRANSFER_LEN,
    })?;
    let payload = stream
        .read_vec_bounded(len, MAX_FILE_TRANSFER_LEN, "FileTransfer")
        .await?;
    if op == FileTransferOp::FileTransferAccess {
        state.caps.file_transfer_supported = param != 0;
    } else {
        state.caps.file_transfer_supported = true;
    }
    let _ = event_tx.send(SessionEvent::FileTransferReceived {
        op,
        param,
        size,
        payload,
    });
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shared_framebuffer_sync_since_updates_multiple_windows_independently() -> Result<(), RfbError>
    {
        let fb = SharedFramebuffer::new(8, 8, OutputPixelOrder::Rgba8);
        let mut src =
            FullFramePixelBuffer::new(8, 8, PixelFormat::rgba8888(), OutputPixelOrder::Rgba8)?;
        let _ = src.take_dirty_region();

        // Initial sync for both Window A and Window B requests full upload.
        let mut gen_a = 0;
        let mut gen_b = 0;
        let initial_a = fb.sync_since(gen_a, |w, h, _, _, dirty, generation| {
            gen_a = generation;
            (w, h, dirty.is_none())
        });
        assert_eq!(initial_a, Some((8, 8, true)));

        let initial_b = fb.sync_since(gen_b, |w, h, _, _, dirty, generation| {
            gen_b = generation;
            (w, h, dirty.is_none())
        });
        assert_eq!(initial_b, Some((8, 8, true)));

        // Publish frame 1 (rect r1). Window A consumes it immediately; Window B does not yet.
        let r1 = Rect::new(0, 0, 2, 2);
        src.fill_rect(r1, [10, 20, 30, 255])?;
        src.mark_dirty(r1);
        let d1 = src.take_dirty_region();
        fb.publish_dirty(&src, &d1);

        let a_rects = fb.sync_since(gen_a, |_, _, _, _, dirty, generation| {
            gen_a = generation;
            dirty.map(|r| r.rects().to_vec())
        });
        assert_eq!(a_rects, Some(Some(vec![r1])));

        // Publish frame 2 (rect r2). Window A sees only r2; Window B sees BOTH r1 and r2!
        let r2 = Rect::new(4, 4, 2, 2);
        src.fill_rect(r2, [40, 50, 60, 255])?;
        src.mark_dirty(r2);
        let d2 = src.take_dirty_region();
        fb.publish_dirty(&src, &d2);

        let a_rects_2 = fb.sync_since(gen_a, |_, _, _, _, dirty, generation| {
            gen_a = generation;
            dirty.map(|r| r.rects().to_vec())
        });
        assert_eq!(a_rects_2, Some(Some(vec![r2])));

        let b_rects = fb.sync_since(gen_b, |_, _, _, _, dirty, generation| {
            gen_b = generation;
            dirty.map(|r| r.rects().to_vec())
        });
        assert_eq!(b_rects, Some(Some(vec![r1, r2])));

        // Up-to-date sync yields empty dirty region.
        let b_noop = fb.sync_since(gen_b, |_, _, _, _, dirty, _| {
            dirty.map(|r| r.rects().to_vec())
        });
        assert_eq!(b_noop, Some(Some(Vec::new())));

        // History overflow falls back to full-frame upload (None).
        let stale_gen = gen_b;
        for i in 0..=DIRTY_HISTORY_LIMIT {
            let x = u16::try_from(i % 8).unwrap_or(0);
            src.fill_rect(Rect::new(x, 0, 1, 1), [1, 2, 3, 255])?;
            src.mark_dirty(Rect::new(x, 0, 1, 1));
            let d = src.take_dirty_region();
            fb.publish_dirty(&src, &d);
        }
        let overflow = fb.sync_since(stale_gen, |_, _, _, _, dirty, _| dirty.is_none());
        assert_eq!(overflow, Some(true));

        // Resize clears history and forces full upload.
        let cur_gen = fb.dimensions_and_generation().2;
        src.resize(16, 12)?;
        let dr = src.take_dirty_region();
        fb.publish_dirty(&src, &dr);
        let resized = fb.sync_since(cur_gen, |w, h, _, _, dirty, _| (w, h, dirty.is_none()));
        assert_eq!(resized, Some((16, 12, true)));

        Ok(())
    }

    #[test]
    fn coalesce_pointer_moves_never_shifts_click_position() {
        let (tx, mut rx) = crate::queue::queue();
        let click = SessionInput::PointerEvent {
            button_mask: rfb_core::pointer_buttons::LEFT,
            x: 100,
            y: 100,
        };
        let drag1 = SessionInput::PointerEvent {
            button_mask: rfb_core::pointer_buttons::LEFT,
            x: 120,
            y: 130,
        };
        let drag2 = SessionInput::PointerEvent {
            button_mask: rfb_core::pointer_buttons::LEFT,
            x: 150,
            y: 160,
        };
        tx.send_lossy(drag1);
        tx.send_lossy(drag2);

        // Previous mask was (0, 0): click is a button transition and MUST stay at (100, 100).
        let (sent_click, next) = coalesce_pointer_moves(click, (0, 0), &mut rx);
        assert!(matches!(
            sent_click,
            SessionInput::PointerEvent {
                button_mask: 1,
                x: 100,
                y: 100
            }
        ));
        assert!(next.is_none());

        // Subsequent drag moves (mask already LEFT) DO coalesce to (150, 160).
        let first_drag = rx.try_recv().ok();
        assert!(first_drag.is_some());
        if let Some(d) = first_drag {
            let (sent_drag, _) =
                coalesce_pointer_moves(d, (rfb_core::pointer_buttons::LEFT, 0), &mut rx);
            assert!(matches!(
                sent_drag,
                SessionInput::PointerEvent {
                    button_mask: 1,
                    x: 150,
                    y: 160
                }
            ));
        }
    }
}
