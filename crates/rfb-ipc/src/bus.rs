//! Typed UI <-> Core message bus (`AbComms` in-process equivalent — P4.1.1).
//!
//! Ensures the desktop UI layer interacts with the headless RFB session engine strictly
//! through typed commands (`UiCommand`) and reactive events (`CoreEvent`), keeping all
//! networking and protocol state off the UI thread.

use std::fmt;
use std::sync::atomic::{Ordering, compiler_fence};

use rfb_core::{CloseReason, Encoding, RemoteFileEntry, Screen, XvpCode};
use tokio::sync::{broadcast, mpsc};

/// Best-effort zeroizing string with redacting `Debug` for IPC credential messages.
///
/// Overwrites its UTF-8 buffer on drop using safe Rust (`fill(0)` + `black_box` + `compiler_fence`)
/// without requiring extra crate edges in `Cargo.lock`.
#[derive(Clone, PartialEq, Eq, Default)]
pub struct SecretString(String);

impl SecretString {
    /// Wraps `value` in a redacting, zero-on-drop container.
    #[must_use]
    pub const fn new(value: String) -> Self {
        Self(value)
    }

    /// Borrows the underlying secret text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Returns `true` if the secret is empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl From<String> for SecretString {
    fn from(value: String) -> Self {
        Self(value)
    }
}

impl fmt::Debug for SecretString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("\"[REDACTED]\"")
    }
}

impl Drop for SecretString {
    fn drop(&mut self) {
        let mut bytes = std::mem::take(&mut self.0).into_bytes();
        let cap = bytes.capacity();
        bytes.resize(cap, 0);
        bytes.fill(0);
        std::hint::black_box(bytes.as_slice());
        compiler_fence(Ordering::SeqCst);
    }
}

/// Connection initiation parameters passed from the UI layer to the core engine.
#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(clippy::struct_excessive_bools)]
pub struct ConnectRequest {
    /// Client-assigned session identifier.
    pub session_id: u64,
    /// Target endpoint (`host`, `host:port`, `host:display`, `[::1]:5900`).
    pub target: String,
    /// Optional username (`RA2`/`RA256`, `VeNCrypt` `Plain`, Apple `ARD`).
    pub username: Option<String>,
    /// Optional encryption policy name (`AlwaysMaximum`, `PreferOn`, `PreferOff`, `AlwaysOff`).
    pub encryption: String,
    /// Outbound proxy setting (`direct`, `system`, `http://...`, `socks5://...`).
    pub proxy: String,
    /// Request shared desktop session.
    pub shared: bool,
    /// Start in view-only mode.
    pub view_only: bool,
    /// Quality mode name (`Auto`, `High`, `Medium`, `Low`).
    pub quality_mode: String,
}

/// Commands sent from the UI layer to the headless VNC session engine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UiCommand {
    /// Request opening a new VNC connection.
    Connect(ConnectRequest),
    /// Request cleanly disconnecting an active session.
    Disconnect {
        /// Session identifier.
        session_id: u64,
    },
    /// Submit interactive credentials after [`CoreEvent::AuthRequired`].
    ProvideCredentials {
        /// Session identifier.
        session_id: u64,
        /// Username (may be empty for VncAuth-only servers).
        username: String,
        /// Password secret (redacted in `Debug`, wiped on drop).
        password: SecretString,
    },
    /// Submit user decision after [`CoreEvent::HostVerifyRequired`].
    RespondHostVerify {
        /// Session identifier.
        session_id: u64,
        /// `"trust"`, `"once"`, or `"reject"`.
        decision: String,
    },
    /// Request a full non-incremental framebuffer refresh.
    RequestRefresh {
        /// Session identifier.
        session_id: u64,
    },
    /// Request changing adaptive quality mode (`"Auto"`, `"High"`, `"Medium"`, `"Low"`).
    SetQualityMode {
        /// Session identifier.
        session_id: u64,
        /// Quality mode label.
        mode: String,
    },
    /// Request remote desktop resolution resize (`SetDesktopSize 251`).
    RequestResize {
        /// Session identifier.
        session_id: u64,
        /// Desired width.
        width: u16,
        /// Desired height.
        height: u16,
    },
    /// Send an `xvp (250)` power control action.
    SendXvp {
        /// Session identifier.
        session_id: u64,
        /// Power action (`Shutdown`, `Reboot`, `Reset`).
        code: XvpCode,
    },
    /// Send a `TextChat (11)` message.
    SendChat {
        /// Session identifier.
        session_id: u64,
        /// UTF-8 message body.
        text: String,
    },
    /// Toggle `QEMU Audio (-259)` streaming.
    SetAudioEnabled {
        /// Session identifier.
        session_id: u64,
        /// `true` to enable audio streaming.
        enabled: bool,
    },
    /// Request remote directory listing over `FileTransfer (7)`.
    ListRemoteDir {
        /// Session identifier.
        session_id: u64,
        /// Remote directory path.
        path: String,
    },
    /// External URI (`rustvnc://...`) or `.vnc` file forwarded via single-instance IPC.
    OpenExternalTarget {
        /// Raw URI or `.vnc` file path.
        target: String,
    },
    /// Request orderly application shutdown.
    Shutdown,
}

/// High-level connection progress stage reported before `SessionConnected`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConnectStage {
    /// Resolving DNS / proxy and establishing TCP transport.
    ConnectingTcp,
    /// Negotiating RFB protocol version (`3.3` / `3.7` / `3.8`).
    HandshakeVersion,
    /// Performing TLS / RA2 / `VncAuth` / ARD security negotiation.
    Authenticating,
    /// Exchanging `ClientInit` / `ServerInit` and initial framebuffer setup.
    InitializingDesktop,
}

/// Live telemetry snapshot emitted periodically via [`CoreEvent::StatsUpdated`].
#[derive(Debug, Clone, PartialEq)]
pub struct CoreStatsSnapshot {
    /// Measured frames per second over the recent window.
    pub fps: f32,
    /// Incoming throughput in kilobits per second.
    pub bandwidth_kbps: u32,
    /// Measured `Fence` RTT in milliseconds, if available.
    pub rtt_ms: Option<u32>,
    /// Last received pixel encoding.
    pub last_encoding: Option<Encoding>,
    /// Current quality tier name (`"High"`, `"Medium"`, `"Low"`).
    pub quality_tier: String,
}

/// Events emitted by the core engine toward the UI layer.
#[derive(Debug, Clone, PartialEq)]
pub enum CoreEvent {
    /// Session initiated connection attempt or advanced to a new handshake stage.
    SessionConnecting {
        /// Session identifier.
        session_id: u64,
        /// Target endpoint string (`host:port`).
        endpoint: String,
        /// Current handshake stage.
        stage: ConnectStage,
    },
    /// Core requires interactive credentials from the user to proceed.
    AuthRequired {
        /// Session identifier.
        session_id: u64,
        /// Target endpoint string.
        endpoint: String,
        /// Whether a username is also required (e.g., `RA2`/`RA256`/`Plain`/`ARD`).
        needs_username: bool,
    },
    /// Core requires interactive TOFU / MITM / Unencrypted host verification.
    HostVerifyRequired {
        /// Session identifier.
        session_id: u64,
        /// Target host string.
        host: String,
        /// Human-readable verification summary.
        summary: String,
        /// `true` if this is a critical MITM fingerprint change warning.
        is_mitm_warning: bool,
    },
    /// Session transitioned to connected state.
    SessionConnected {
        /// Session identifier.
        session_id: u64,
        /// Remote desktop name.
        desktop_name: String,
        /// Initial desktop width.
        width: u16,
        /// Initial desktop height.
        height: u16,
        /// Security / encryption description.
        security_detail: String,
        /// Whether transport is encrypted.
        encrypted: bool,
    },
    /// One or more framebuffer rectangles were decoded and published.
    FrameUpdated {
        /// Session identifier.
        session_id: u64,
    },
    /// Remote screen layout changed (`ExtendedDesktopSize`).
    ScreensUpdated {
        /// Session identifier.
        session_id: u64,
        /// Active remote monitor descriptors.
        screens: Vec<Screen>,
    },
    /// Live telemetry updated.
    StatsUpdated {
        /// Session identifier.
        session_id: u64,
        /// Telemetry metrics.
        stats: CoreStatsSnapshot,
    },
    /// Remote chat text received.
    ChatReceived {
        /// Session identifier.
        session_id: u64,
        /// Message text.
        text: String,
    },
    /// Remote directory listing received from `FileTransfer (7)`.
    RemoteDirListed {
        /// Session identifier.
        session_id: u64,
        /// Listed path.
        path: String,
        /// Directory entries.
        entries: Vec<RemoteFileEntry>,
    },
    /// Server requested redirecting the viewer to another VNC host (`ClientRedirect -311`).
    ServerRedirect {
        /// Session identifier.
        session_id: u64,
        /// Redirect destination host.
        host: String,
        /// Redirect destination TCP port.
        port: u16,
        /// Optional expected X.509 certificate subject.
        x509_subject: String,
    },
    /// Session closed with a typed [`CloseReason`].
    SessionClosed {
        /// Session identifier.
        session_id: u64,
        /// Structured close reason.
        reason: CloseReason,
        /// Optional diagnostic detail.
        detail: String,
    },
    /// External URI or `.vnc` file opened via single-instance IPC.
    ExternalLaunchRequested {
        /// Raw URI or `.vnc` file path.
        target: String,
    },
}

/// In-process command/event bus separating UI state from async protocol tasks.
#[derive(Debug)]
pub struct EventBus {
    cmd_tx: mpsc::Sender<UiCommand>,
    event_tx: broadcast::Sender<CoreEvent>,
}

impl EventBus {
    /// Creates a new command/event bus and returns the bus handle alongside the core command receiver.
    #[must_use]
    pub fn new(cmd_capacity: usize, event_capacity: usize) -> (Self, mpsc::Receiver<UiCommand>) {
        let (cmd_tx, cmd_rx) = mpsc::channel(cmd_capacity);
        let (event_tx, _) = broadcast::channel(event_capacity);
        (Self { cmd_tx, event_tx }, cmd_rx)
    }

    /// Returns a cloneable sender for submitting UI commands.
    #[must_use]
    pub fn command_sender(&self) -> mpsc::Sender<UiCommand> {
        self.cmd_tx.clone()
    }

    /// Broadcasts a core event to all active UI subscribers.
    ///
    /// Returns the number of receivers that received the event (`0` if none are subscribed).
    #[must_use]
    pub fn emit(&self, event: CoreEvent) -> usize {
        self.event_tx.send(event).unwrap_or(0)
    }

    /// Subscribes to the stream of core events.
    #[must_use]
    pub fn subscribe(&self) -> broadcast::Receiver<CoreEvent> {
        self.event_tx.subscribe()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn bus_delivers_commands_and_events() {
        let (bus, mut cmd_rx) = EventBus::new(16, 16);
        let mut event_rx = bus.subscribe();

        let tx = bus.command_sender();
        let req = ConnectRequest {
            session_id: 1,
            target: "127.0.0.1:5900".to_owned(),
            username: Some("testuser".to_owned()),
            encryption: "PreferOn".to_owned(),
            proxy: "direct".to_owned(),
            shared: true,
            view_only: false,
            quality_mode: "Auto".to_owned(),
        };
        let send_res = tx.send(UiCommand::Connect(req.clone())).await;
        assert!(send_res.is_ok());

        let cmd = cmd_rx.recv().await;
        assert_eq!(cmd, Some(UiCommand::Connect(req)));

        let delivered = bus.emit(CoreEvent::SessionConnected {
            session_id: 1,
            desktop_name: "TestDesktop".to_owned(),
            width: 1920,
            height: 1080,
            security_detail: "RA256".to_owned(),
            encrypted: true,
        });
        assert_eq!(delivered, 1);

        let evt = event_rx.recv().await;
        assert_eq!(
            evt,
            Ok(CoreEvent::SessionConnected {
                session_id: 1,
                desktop_name: "TestDesktop".to_owned(),
                width: 1920,
                height: 1080,
                security_detail: "RA256".to_owned(),
                encrypted: true,
            })
        );
    }

    #[test]
    fn provide_credentials_debug_redacts_password() {
        let secret = "S3cr3t!ProvideCreds99";
        let cmd = UiCommand::ProvideCredentials {
            session_id: 7,
            username: "alice".to_owned(),
            password: SecretString::new(secret.to_owned()),
        };
        let rendered = format!("{cmd:?}");
        assert!(!rendered.contains(secret));
        assert!(rendered.contains("[REDACTED]"));
        assert!(rendered.contains("alice"));
    }
}
