//! Accepts viewers and connects them to the captured screen.
//!
//! One thread captures the screen for all viewers. The server enforces the viewer limit, limits
//! failed logins and releases the privacy mode when the viewer that started it leaves.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, mpsc as std_mpsc};
use std::time::{Duration, Instant};

use rfb_core::branding;
use rfb_transport::{
    BoxedStream, ServerAnnouncement, TcpConfig, configure_socket, connect_tcp, parse_target,
};
use tokio::net::TcpListener;
use tokio::sync::{broadcast, mpsc, watch};
use tokio_util::sync::CancellationToken;

use crate::auth::{AuthConfig, ServerIdentity};
use crate::capture::{ScreenCapturer, SharedScreens, create_default_capturer};
use crate::connection::{
    ConnectionContext, CursorUpdate, FrameUpdate, ServerEvent, SidebandEvent, run_server_connection,
};
use crate::encoder::VideoEncoding;
use crate::error::ServerError;
use crate::file_transfer::SharedFiles;
use crate::host_clipboard::{self, HostClipboard, OsClipboard};
use crate::input::hub::InputHub;
use crate::input::{InputInjector, create_default_injector};
use crate::limits::{
    AuthRateLimiter, AuthRateLimiterConfig, ClientKey, HandshakeTimeouts, PendingHandshakeGuard,
    PendingHandshakeLimiter, ViewerGuard,
};
use crate::privacy::{PrivacyConfig, PrivacyController};
use crate::rbac::{ConnectionApprover, StaticApprover};

/// Top-level configuration for starting an [`RfbServer`].
#[derive(Debug, Clone)]
pub struct ServerConfig {
    /// TCP bind address (e.g. `"127.0.0.1:5900"` or `"0.0.0.0:5900"` or `"127.0.0.1:0"`).
    pub bind_addr: String,
    /// Desktop title advertised in `ServerInit`.
    pub desktop_name: String,
    /// Lets programs that search the local network find this server (mDNS / Bonjour; default
    /// `false`).
    pub announce: bool,
    /// Maximum concurrent connected viewers (`ConcurrentSessions` cap).
    pub max_viewers: usize,
    /// Allow `ClientInit.shared == false` to disconnect existing viewers.
    pub disconnect_others_on_non_shared: bool,
    /// Target screen capture polling interval (default ~33 ms / ~30 FPS, 16 ms for 60 FPS).
    pub capture_interval: Duration,
    /// Which monitors viewers see.
    pub screens: SharedScreens,
    /// Which files viewers can transfer.
    pub files: SharedFiles,
    /// Whether videos are sent as H.264 to viewers that support it (default: with graphics
    /// hardware).
    pub video: VideoEncoding,
    /// Disconnects a viewer that does nothing for this long (default `None`). Viewers that may
    /// only watch are not affected.
    pub idle_timeout: Option<Duration>,
    /// Server authentication & transport encryption policy (`VeNCrypt` TLS 1.3 + RA256 default).
    pub auth: AuthConfig,
    /// Privacy Mode settings (physical monitor blanking + local input lock).
    pub privacy: PrivacyConfig,
    /// RSA key size for a new `RA256`/`RA2` key (default `2048`; tests may use `1024` for fast
    /// startup).
    pub rsa_bits: usize,
    /// File keeping the TLS certificate and RSA key between restarts, created on first use (see
    /// [`crate::default_identity_path`]). With `None` every start presents a new identity.
    pub identity_path: Option<PathBuf>,
    /// Timeout for the initial RFB `ProtocolVersion` banner exchange so silent clients are
    /// dropped quickly (default: 10 s).
    pub banner_timeout: Duration,
    /// Overall timeout for everything before authentication finishes, TLS included, excluding
    /// time spent in the host's own approval dialog (default: 120 s).
    pub handshake_timeout: Duration,
    /// Maximum simultaneous connections that have not finished authentication across all peers
    /// (default: 32). Excess connections are closed immediately without spawning tasks or events.
    pub max_pending_handshakes: usize,
    /// Maximum simultaneous unauthenticated connections from a single remote source bucket
    /// (IPv4, IPv4-mapped IPv6, IPv6 `/64`, or relayed bucket; default: 4).
    pub max_pending_per_ip: usize,
    /// Consecutive real authentication failures from one source before temporary blocking starts
    /// (default: 5).
    pub auth_failure_threshold: u32,
    /// Initial block duration after `auth_failure_threshold` consecutive failures, doubling on
    /// each subsequent failure up to [`Self::auth_block_max`] (default: 10 s).
    pub auth_block_base: Duration,
    /// Maximum block duration cap for repeated authentication failures (default: 300 s).
    pub auth_block_max: Duration,
    /// Maximum number of source buckets tracked by the authentication rate-limiter to keep
    /// memory bounded under distributed source addresses (default: 4096).
    pub auth_tracker_max_entries: usize,
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            bind_addr: "127.0.0.1:5900".to_owned(),
            desktop_name: "RustVNC Host".to_owned(),
            announce: false,
            max_viewers: 4,
            disconnect_others_on_non_shared: true,
            capture_interval: Duration::from_millis(25),
            screens: SharedScreens::Default,
            files: SharedFiles::All,
            video: VideoEncoding::default(),
            idle_timeout: None,
            auth: AuthConfig::default(),
            privacy: PrivacyConfig::default(),
            rsa_bits: 2048,
            identity_path: None,
            banner_timeout: Duration::from_secs(10),
            handshake_timeout: Duration::from_secs(120),
            max_pending_handshakes: 32,
            max_pending_per_ip: 4,
            auth_failure_threshold: 5,
            auth_block_base: Duration::from_secs(10),
            auth_block_max: Duration::from_secs(300),
            auth_tracker_max_entries: 4096,
        }
    }
}

/// Live handle to a running [`RfbServer`] instance.
pub struct ServerHandle {
    /// Bound local TCP address (useful when binding `:0` in tests).
    pub local_addr: SocketAddr,
    /// SHA-256 hex fingerprint of the server's X.509 TLS certificate.
    pub tls_cert_sha256: String,
    /// Shared active viewer count.
    pub active_viewers: Arc<AtomicUsize>,
    /// Shared Privacy Mode controller.
    pub privacy: Arc<PrivacyController>,
    /// Stream of server lifecycle events (`ViewerConnected`, `ViewerDisconnected`, `ViewerRejected`).
    pub events_rx: mpsc::Receiver<ServerEvent>,
    /// Cancellation token that stops the TCP listener, capture loop, and all active viewers.
    pub cancel: CancellationToken,
    /// Background listener task handle.
    pub task: tokio::task::JoinHandle<()>,
    server: Arc<ServerRuntime>,
    tokio: tokio::runtime::Handle,
}

impl std::fmt::Debug for ServerHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ServerHandle")
            .field("local_addr", &self.local_addr)
            .field("tls_cert_sha256", &self.tls_cert_sha256)
            .field(
                "active_viewers",
                &self.active_viewers.load(Ordering::Relaxed),
            )
            .finish_non_exhaustive()
    }
}

impl ServerHandle {
    /// Connects to a viewer that waits for servers (reverse connection), e.g. because this
    /// computer cannot be reached from outside. `target` is `host` or `host:port`.
    ///
    /// The viewer still has to log in, but is not subject to the host's approval, because the
    /// host started the connection. Failures arrive as [`ServerEvent::ReverseFailed`].
    pub fn connect_to_viewer(&self, target: &str) {
        let (server, target) = (Arc::clone(&self.server), target.trim().to_owned());
        self.tokio.spawn(async move {
            let connecting = async {
                let (host, port) = parse_target(&target, branding::DEFAULT_REVERSE_PORT)?;
                connect_tcp(&host, port, &TcpConfig::default()).await
            };
            let result = tokio::select! {
                () = server.cancel.cancelled() => return,
                result = connecting => result.map_err(|err| err.to_string()),
            };
            let result = result.and_then(|(stream, peer)| {
                server
                    .spawn_connection(stream, peer, Origin::Host)
                    .then_some(())
                    .ok_or_else(|| "too many connections are being opened".to_owned())
            });
            if let Err(reason) = result {
                report(
                    &server.events_tx,
                    ServerEvent::ReverseFailed { target, reason },
                );
            }
        });
    }

    /// Gracefully stops the server, releases Privacy Mode, and waits for the listener task.
    pub async fn shutdown(mut self) {
        self.cancel.cancel();
        self.privacy.release_all();
        let _ = (&mut self.task).await;
    }
}

impl Drop for ServerHandle {
    fn drop(&mut self) {
        self.cancel.cancel();
    }
}

/// Who opened a connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Origin {
    Viewer,
    /// The host, to a waiting viewer.
    Host,
}

struct ServerRuntime {
    config: ServerConfig,
    identity: Arc<ServerIdentity>,
    approver: Arc<dyn ConnectionApprover>,
    input: Arc<InputHub>,
    host_clipboard: Option<std_mpsc::Sender<String>>,
    frame_rx: watch::Receiver<Option<FrameUpdate>>,
    cursor_rx: watch::Receiver<Option<CursorUpdate>>,
    sideband_tx: broadcast::Sender<SidebandEvent>,
    events_tx: mpsc::Sender<ServerEvent>,
    privacy: Arc<PrivacyController>,
    active_viewers: Arc<AtomicUsize>,
    pending_limiter: Arc<PendingHandshakeLimiter>,
    auth_limiter: Arc<AuthRateLimiter>,
    next_conn_id: AtomicU64,
    cancel: CancellationToken,
}

impl ServerRuntime {
    fn connection_context(
        &self,
        connection_id: u64,
        peer_addr: SocketAddr,
        origin: Origin,
        pending_guard: PendingHandshakeGuard,
    ) -> ConnectionContext {
        ConnectionContext {
            connection_id,
            peer_addr,
            desktop_name: self.config.desktop_name.clone(),
            auth: Arc::new(self.config.auth.clone()),
            identity: Arc::clone(&self.identity),
            approver: match origin {
                Origin::Viewer => Arc::clone(&self.approver),
                Origin::Host => Arc::new(StaticApprover::allow()),
            },
            input: Arc::clone(&self.input),
            host_clipboard: self.host_clipboard.clone(),
            frame_rx: self.frame_rx.clone(),
            cursor_rx: self.cursor_rx.clone(),
            sideband_tx: self.sideband_tx.clone(),
            disconnect_others_on_non_shared: self.config.disconnect_others_on_non_shared,
            files: self.config.files.clone(),
            video: self.config.video,
            idle_timeout: self.config.idle_timeout,
            server_cancel: self.cancel.clone(),
            handshake_timeouts: HandshakeTimeouts {
                banner: self.config.banner_timeout,
                handshake: self.config.handshake_timeout,
            },
            auth_limiter: Arc::clone(&self.auth_limiter),
            pending_guard: Some(pending_guard),
        }
    }

    /// Returns `false` if too many connections are waiting for a login.
    fn spawn_connection(
        self: &Arc<Self>,
        stream: BoxedStream,
        peer_addr: SocketAddr,
        origin: Origin,
    ) -> bool {
        let peer_label = peer_addr.to_string();
        let client_key = ClientKey::from_peer(peer_addr);

        // Enforce pre-authentication pending-handshake caps (global and per-IP/bucket)
        // synchronously before spawning any task, log line, or event.
        let Some(pending_guard) = self.pending_limiter.try_acquire(client_key) else {
            drop(stream);
            return false;
        };

        // Fast-path check before starting a handshake when the server is already at viewer capacity.
        // Parallel handshakes are also enforced atomically via `ViewerGuard::try_acquire` on admit.
        if self.active_viewers.load(Ordering::SeqCst) >= self.config.max_viewers {
            drop(pending_guard);
            drop(stream);
            report(
                &self.events_tx,
                ServerEvent::ViewerRejected {
                    peer: peer_label,
                    reason: format!("maximum viewer limit ({}) reached", self.config.max_viewers),
                },
            );
            return true;
        }

        let conn_id = self.next_conn_id.fetch_add(1, Ordering::Relaxed);
        let rt = Arc::clone(self);
        tokio::spawn(async move {
            let ctx = rt.connection_context(conn_id, peer_addr, origin, pending_guard);

            let mut viewer_guard: Option<ViewerGuard> = None;
            let mut privacy_lease = None;
            let events_tx = rt.events_tx.clone();
            let active_viewers = Arc::clone(&rt.active_viewers);
            let max_viewers = rt.config.max_viewers;
            let privacy = Arc::clone(&rt.privacy);
            let peer_for_cb = peer_label.clone();

            let connection = run_server_connection(stream, ctx, |principal, sec_detail| {
                let Some(guard) = ViewerGuard::try_acquire(&active_viewers, max_viewers) else {
                    return Err(ServerError::Rejected(format!(
                        "maximum viewer limit ({max_viewers}) reached"
                    )));
                };
                viewer_guard = Some(guard);
                privacy_lease = Some(privacy.viewer_connected(principal.permissions));
                report(
                    &events_tx,
                    ServerEvent::ViewerConnected {
                        connection_id: conn_id,
                        peer: peer_for_cb,
                        username: principal.username.clone(),
                        role: principal.role,
                        security_detail: sec_detail.to_owned(),
                    },
                );
                if let Some(reason) = privacy.shortfall() {
                    report(&events_tx, ServerEvent::PrivacyIncomplete { reason });
                }
                Ok(())
            });
            // Revocation must interrupt pending handshakes, approval and blocked writes too.
            let res = tokio::select! {
                biased;
                () = rt.cancel.cancelled() => Ok(()),
                result = connection => result,
            };

            let was_admitted = viewer_guard.is_some();
            // RAII drops release Privacy Mode and decrement `active_viewers` even on cancellation
            // or panic.
            drop(privacy_lease);
            drop(viewer_guard);
            let event = if was_admitted {
                ServerEvent::ViewerDisconnected {
                    connection_id: conn_id,
                    reason: res.map_or_else(|err| err.to_string(), |()| "clean disconnect".into()),
                }
            } else if let Err(err) = res {
                ServerEvent::ViewerRejected {
                    peer: peer_label,
                    reason: err.to_string(),
                }
            } else {
                return;
            };
            report(&rt.events_tx, event);
        });
        true
    }
}

/// Logs `event` and passes it to the owner of the server.
fn report(events_tx: &mpsc::Sender<ServerEvent>, event: ServerEvent) {
    match &event {
        ServerEvent::ViewerConnected {
            connection_id,
            peer,
            username,
            role,
            security_detail,
        } => {
            tracing::info!(target: "RfbServer", conn_id = connection_id, %peer, ?username, ?role, security = %security_detail, "Viewer connected");
        }
        ServerEvent::ViewerDisconnected {
            connection_id,
            reason,
        } => {
            tracing::info!(target: "RfbServer", conn_id = connection_id, %reason, "Viewer disconnected");
        }
        ServerEvent::ViewerRejected { peer, reason } => {
            tracing::warn!(target: "RfbServer", %peer, %reason, "Viewer rejected");
        }
        ServerEvent::ReverseFailed { target, reason } => {
            tracing::warn!(target: "RfbServer", viewer = %target, %reason, "Could not connect to a waiting viewer");
        }
        ServerEvent::PrivacyIncomplete { reason } => {
            tracing::warn!(target: "RfbServer", %reason, "Privacy Mode is incomplete");
        }
    }
    let _ = events_tx.try_send(event);
}

/// Logs a lasting capture failure once in a while instead of on every attempt.
#[derive(Debug, Default)]
struct CaptureErrors {
    last_report: Option<Instant>,
}

impl CaptureErrors {
    /// Extra pause after a failed attempt.
    const PAUSE: Duration = Duration::from_millis(250);
    const REPORT_INTERVAL: Duration = Duration::from_secs(60);

    /// Returns whether the error was logged.
    fn report(&mut self, err: &ServerError, now: Instant) -> bool {
        let due = self
            .last_report
            .is_none_or(|at| now.saturating_duration_since(at) >= Self::REPORT_INTERVAL);
        if due {
            self.last_report = Some(now);
            tracing::warn!(target: "RfbServerCapture", %err, "Screen capture fails; still trying");
        }
        due
    }

    fn recovered(&mut self) {
        if self.last_report.take().is_some() {
            tracing::info!(target: "RfbServerCapture", "Screen capture works again");
        }
    }
}

/// Keeps a steady capture rate, no matter how long each capture takes.
#[derive(Debug)]
struct Pacer {
    interval: Duration,
    /// When the current capture should have started.
    due: Instant,
}

impl Pacer {
    const fn new(interval: Duration, now: Instant) -> Self {
        Self { interval, due: now }
    }

    /// Time to wait before the next capture.
    fn pause(&mut self, now: Instant) -> Duration {
        self.due += self.interval;
        // If capturing takes longer than the interval, go on without catching up, but do not
        // occupy a processor core all the time.
        self.due = self.due.max(now + self.interval / 8);
        self.due - now
    }
}

fn spawn_capture_pump(
    mut capturer: Box<dyn ScreenCapturer>,
    frame_tx: watch::Sender<Option<FrameUpdate>>,
    cursor_tx: watch::Sender<Option<CursorUpdate>>,
    viewers: Arc<AtomicUsize>,
    interval: Duration,
    cancel: CancellationToken,
) -> std::io::Result<()> {
    std::thread::Builder::new()
        .name("rfb-server-capture".to_owned())
        .spawn(move || {
            let _guard = cancel.clone().drop_guard();
            let mut active = true;
            let mut force_next = false;
            let mut sequence = 0u64;
            let mut cursor_seq = 0u64;
            let mut errors = CaptureErrors::default();
            let mut pacer = Pacer::new(interval, Instant::now());
            while !cancel.is_cancelled() {
                let needed = viewers.load(Ordering::Relaxed) > 0;
                if active != needed {
                    if needed {
                        force_next = true;
                    } else {
                        // Never serve a pre-idle desktop snapshot to a later viewer on any backend.
                        let _ = frame_tx.send(None);
                    }
                    capturer.set_active(needed);
                    active = needed;
                }
                if active {
                    match capturer.capture_frame(force_next) {
                        Ok(Some(frame)) => {
                            errors.recovered();
                            force_next = false;
                            sequence = sequence.wrapping_add(1);
                            if frame_tx.send(Some((sequence, Arc::new(frame)))).is_err() {
                                break;
                            }
                        }
                        Ok(None) => errors.recovered(),
                        Err(err) => {
                            errors.report(&err, Instant::now());
                            std::thread::sleep(CaptureErrors::PAUSE);
                        }
                    }
                    if let Some(cursor) = capturer.take_cursor_shape() {
                        cursor_seq = cursor_seq.wrapping_add(1);
                        let _ = cursor_tx.send(Some((cursor_seq, Arc::new(cursor))));
                    }
                }
                std::thread::sleep(pacer.pause(Instant::now()));
            }
        })?;
    Ok(())
}

/// Builder / entry point for launching an inbound RFB server (`RfbServer`).
#[derive(Debug, Default)]
pub struct RfbServer;

impl RfbServer {
    /// Starts the platform capture and input backends with automatic connection approval.
    pub async fn start_default(config: ServerConfig) -> Result<ServerHandle, ServerError> {
        Self::start_with_approver(config, Arc::new(StaticApprover::allow())).await
    }

    /// Starts the platform capture and input backends together. On Wayland both must use
    /// the same user-approved session and the same monitor node.
    pub async fn start_with_approver(
        config: ServerConfig,
        approver: Arc<dyn ConnectionApprover>,
    ) -> Result<ServerHandle, ServerError> {
        // Checked here too, so a bad policy fails before the desktop asks to share the screen.
        config.auth.validate()?;
        #[cfg(target_os = "linux")]
        if crate::wayland::is_session() {
            let (capturer, injector) = crate::wayland::open(&config.auth).await?;
            return Self::start_with_clipboard(
                config,
                capturer,
                injector,
                Some(Box::new(OsClipboard::default())),
                approver,
            )
            .await;
        }
        let capturer = create_default_capturer()?;
        let injector = create_default_injector();
        Self::start_with_clipboard(
            config,
            capturer,
            injector,
            Some(Box::new(OsClipboard::default())),
            approver,
        )
        .await
    }

    /// Starts an inbound RFB server with explicit `capturer`, `injector`, and `approver` backends
    /// (for tests and other sources of pictures).
    /// Viewers can share a clipboard with each other, but not with this computer.
    pub async fn start_with_backends(
        config: ServerConfig,
        capturer: Box<dyn ScreenCapturer>,
        injector: Box<dyn InputInjector>,
        approver: Arc<dyn ConnectionApprover>,
    ) -> Result<ServerHandle, ServerError> {
        Self::start_with_clipboard(config, capturer, injector, None, approver).await
    }

    /// Like [`Self::start_with_backends`], and shares `clipboard` with viewers whose role allows
    /// it.
    pub async fn start_with_clipboard(
        config: ServerConfig,
        mut capturer: Box<dyn ScreenCapturer>,
        injector: Box<dyn InputInjector>,
        clipboard: Option<Box<dyn HostClipboard>>,
        approver: Arc<dyn ConnectionApprover>,
    ) -> Result<ServerHandle, ServerError> {
        config.auth.validate()?;
        config.files.check()?;
        if config.auth.has_des_truncated_password() {
            tracing::warn!(
                target: "RfbServer",
                "Configured VNC password is longer than 8 bytes; X509Vnc/VncAuth only use the first 8 bytes"
            );
        }
        let names = config.auth.tls_subject_alt_names.clone();
        let bits = config.rsa_bits;
        let path = config.identity_path.clone();
        let identity = tokio::task::spawn_blocking(move || match path {
            Some(path) => ServerIdentity::load_or_create(&path, &names, bits),
            None => ServerIdentity::generate(&names, bits),
        })
        .await
        .map_err(|err| ServerError::Tls(err.to_string()))??;
        let identity = Arc::new(identity);

        if config.screens != SharedScreens::Default {
            capturer.select_screens(config.screens)?;
        }

        // Capture initial frame so `ServerInit` always has valid geometry.
        let initial_frame = capturer.capture_frame(true)?.ok_or_else(|| {
            ServerError::Capture("initial screen capture returned empty frame".into())
        })?;
        let initial_cursor = capturer.take_cursor_shape().map(|c| (0u64, Arc::new(c)));
        let (frame_tx, frame_rx) = watch::channel(Some((0u64, Arc::new(initial_frame))));
        let (cursor_tx, cursor_rx) = watch::channel(initial_cursor);

        let listener = TcpListener::bind(&config.bind_addr).await?;
        let local_addr = listener.local_addr()?;

        let (sideband_tx, _sideband_rx) = broadcast::channel(64);
        let (events_tx, events_rx) = mpsc::channel(64);
        let cancel = capturer.session_cancel().unwrap_or_default();
        if cancel.is_cancelled() {
            return Err(ServerError::Capture(
                "screen sharing ended during startup".into(),
            ));
        }
        let privacy = Arc::new(PrivacyController::new(config.privacy.clone()));
        let active_viewers = Arc::new(AtomicUsize::new(0));

        spawn_capture_pump(
            capturer,
            frame_tx,
            cursor_tx,
            Arc::clone(&active_viewers),
            config.capture_interval,
            cancel.clone(),
        )?;

        let host_clipboard = clipboard
            .map(|clipboard| {
                host_clipboard::spawn(clipboard, sideband_tx.clone(), Arc::clone(&active_viewers))
            })
            .transpose()?;

        let pending_limiter = Arc::new(PendingHandshakeLimiter::new(
            config.max_pending_handshakes,
            config.max_pending_per_ip,
        ));
        let auth_limiter = Arc::new(AuthRateLimiter::new(AuthRateLimiterConfig {
            failure_threshold: config.auth_failure_threshold,
            block_base: config.auth_block_base,
            block_max: config.auth_block_max,
            max_entries: config.auth_tracker_max_entries,
        }));

        let runtime = Arc::new(ServerRuntime {
            config,
            identity: Arc::clone(&identity),
            approver,
            input: Arc::new(InputHub::new(injector)),
            host_clipboard,
            frame_rx,
            cursor_rx,
            sideband_tx,
            events_tx,
            privacy: Arc::clone(&privacy),
            active_viewers: Arc::clone(&active_viewers),
            pending_limiter,
            auth_limiter,
            next_conn_id: AtomicU64::new(1),
            cancel: cancel.clone(),
        });

        let announcement = announce(&runtime.config, local_addr);
        let task = spawn_accept_loop(listener, Arc::clone(&runtime), announcement, cancel.clone());

        tracing::info!(
            target: "RfbServer",
            %local_addr,
            tls_sha256 = %identity.tls_cert_sha256,
            "Inbound RFB Server listening"
        );

        Ok(ServerHandle {
            local_addr,
            tls_cert_sha256: identity.tls_cert_sha256.clone(),
            active_viewers,
            privacy,
            events_rx,
            cancel,
            task,
            server: runtime,
            tokio: tokio::runtime::Handle::current(),
        })
    }
}

/// Viewers can still connect by address if this fails.
fn announce(config: &ServerConfig, local_addr: SocketAddr) -> Option<ServerAnnouncement> {
    if !config.announce {
        return None;
    }
    let hostname = rfb_ipc::logging::current_hostname();
    match ServerAnnouncement::start(&config.desktop_name, &hostname, local_addr) {
        Ok(Some(announcement)) => Some(announcement),
        Ok(None) => {
            tracing::info!(target: "RfbServer", "Not announced: only this computer can connect");
            None
        }
        Err(err) => {
            tracing::warn!(target: "RfbServer", %err, "Could not announce the server");
            None
        }
    }
}

fn spawn_accept_loop(
    listener: TcpListener,
    runtime: Arc<ServerRuntime>,
    announcement: Option<ServerAnnouncement>,
    cancel: CancellationToken,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        loop {
            tokio::select! {
                () = cancel.cancelled() => break,
                res = listener.accept() => {
                    match res {
                        Ok((tcp, peer)) => {
                            if let Err(err) = configure_socket(&tcp, &TcpConfig::default()) {
                                tracing::debug!(target: "RfbServer", %err, "Socket options not applied");
                            }
                            runtime.spawn_connection(
                                BoxedStream::new(tcp, "tcp-inbound"),
                                peer,
                                Origin::Viewer,
                            );
                        }
                        Err(err) => {
                            tracing::warn!(target: "RfbServer", %err, "TCP accept error; backing off");
                            tokio::select! {
                                () = cancel.cancelled() => break,
                                () = tokio::time::sleep(Duration::from_millis(50)) => {}
                            }
                        }
                    }
                }
            }
        }
        if let Some(announcement) = announcement {
            announcement.stop().await;
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn capture_time_does_not_lower_the_frame_rate() {
        let ms = Duration::from_millis;
        let mut now = Instant::now();
        let mut pacer = Pacer::new(ms(24), now);
        for busy in [0, 10, 20] {
            now += ms(busy);
            assert_eq!(pacer.pause(now), ms(24 - busy));
            now += ms(24 - busy);
        }
        // Too slow: only a short rest, and no burst of captures afterwards.
        now += ms(100);
        assert_eq!(pacer.pause(now), ms(3));
        now += ms(3);
        assert_eq!(pacer.pause(now), ms(24));
    }

    #[test]
    fn lasting_capture_errors_are_not_logged_on_every_tick() {
        let mut errors = CaptureErrors::default();
        let err = ServerError::Capture("access denied".to_owned());
        let start = Instant::now();
        assert!(errors.report(&err, start));
        assert!(!errors.report(&err, start + Duration::from_secs(1)));
        assert!(errors.report(&err, start + CaptureErrors::REPORT_INTERVAL));
        errors.recovered();
        assert!(errors.report(&err, start + CaptureErrors::REPORT_INTERVAL));
    }
}
