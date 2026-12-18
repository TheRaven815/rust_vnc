//! Multi-client inbound RFB Server orchestrator (`RfbServer` — `P6.1`–`P6.8`).
//!
//! Coordinates:
//! - Dual-stack TCP listener (`0.0.0.0:5900` / `127.0.0.1:5900`) and relayed streams (`P6.8`),
//! - Dedicated screen capture loop (`DXGI` / `GDI` / `Synthetic` — `P6.2`),
//! - `max_viewers` cap and `ClientInit.shared` policy (`P6.1`),
//! - `PrivacyController` automatic engage/disengage on viewer connect/disconnect (`P6.6`),
//! - `CodeConnectRegistry` for one-time 9-digit inbound support codes (`P6.8`).

use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use rfb_transport::BoxedStream;
use tokio::net::TcpListener;
use tokio::sync::{broadcast, mpsc, watch};
use tokio_util::sync::CancellationToken;

use crate::auth::{AuthConfig, ServerIdentity};
use crate::capture::{CaptureBackendKind, ScreenCapturer, create_default_capturer};
use crate::cloud_inbound::CodeConnectRegistry;
use crate::connection::{
    ConnectionContext, FrameUpdate, ServerEvent, SidebandEvent, run_server_connection,
};
use crate::error::ServerError;
use crate::input::{InputInjector, create_default_injector};
use crate::privacy::{PrivacyConfig, PrivacyController};
use crate::rbac::{ConnectionApprover, StaticApprover};

/// Top-level configuration for starting an [`RfbServer`].
#[derive(Debug, Clone)]
pub struct ServerConfig {
    /// TCP bind address (e.g. `"127.0.0.1:5900"` or `"0.0.0.0:5900"` or `"127.0.0.1:0"`).
    pub bind_addr: String,
    /// Desktop title advertised in `ServerInit`.
    pub desktop_name: String,
    /// Maximum concurrent connected viewers (`ConcurrentSessions` cap).
    pub max_viewers: usize,
    /// Allow `ClientInit.shared == false` to disconnect existing viewers.
    pub disconnect_others_on_non_shared: bool,
    /// Target screen capture polling interval (default ~33 ms / ~30 FPS, 16 ms for 60 FPS).
    pub capture_interval: Duration,
    /// Server authentication & transport encryption policy (`VeNCrypt` TLS 1.3 + RA256 default).
    pub auth: AuthConfig,
    /// Privacy Mode settings (physical monitor blanking + local input lock).
    pub privacy: PrivacyConfig,
    /// RSA key size for `RA256`/`RA2` (default `2048`; tests may use `1024` for fast startup).
    pub rsa_bits: usize,
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            bind_addr: "127.0.0.1:5900".to_owned(),
            desktop_name: "RustVNC Host".to_owned(),
            max_viewers: 4,
            disconnect_others_on_non_shared: true,
            capture_interval: Duration::from_millis(25),
            auth: AuthConfig::default(),
            privacy: PrivacyConfig::default(),
            rsa_bits: 2048,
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
    /// Shared 9-digit Code Connect ticket registry (`P6.8`).
    pub code_connect: Arc<CodeConnectRegistry>,
    /// Stream of server lifecycle events (`ViewerConnected`, `ViewerDisconnected`, `ViewerRejected`).
    pub events_rx: mpsc::Receiver<ServerEvent>,
    /// Cancellation token that stops the TCP listener, capture loop, and all active viewers.
    pub cancel: CancellationToken,
    /// Internal shared runtime for accepting external relayed streams (`P6.8`).
    runtime: Arc<ServerRuntime>,
    /// Background listener task handle.
    pub task: tokio::task::JoinHandle<()>,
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
    /// Accepts an externally established stream (such as an Inbound Cloud / Code Connect relay
    /// stream from [`crate::InboundCloudAgent`]) directly into this running `RfbServer` (`P6.8`).
    pub fn accept_relayed_stream(&self, stream: BoxedStream, peer_label: String) {
        self.runtime.spawn_connection(stream, None, peer_label);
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

struct ServerRuntime {
    config: ServerConfig,
    identity: Arc<ServerIdentity>,
    approver: Arc<dyn ConnectionApprover>,
    injector: Arc<Mutex<Box<dyn InputInjector>>>,
    frame_rx: watch::Receiver<Option<FrameUpdate>>,
    sideband_tx: broadcast::Sender<SidebandEvent>,
    events_tx: mpsc::Sender<ServerEvent>,
    privacy: Arc<PrivacyController>,
    active_viewers: Arc<AtomicUsize>,
    next_conn_id: AtomicU64,
    cancel: CancellationToken,
}

impl ServerRuntime {
    fn spawn_connection(
        self: &Arc<Self>,
        stream: BoxedStream,
        peer_addr: Option<SocketAddr>,
        peer_label: String,
    ) {
        // Enforce `max_viewers` concurrency limit before accepting handshake.
        let current = self.active_viewers.load(Ordering::SeqCst);
        if current >= self.config.max_viewers {
            let _ = self.events_tx.try_send(ServerEvent::ViewerRejected {
                peer: peer_label,
                reason: format!("maximum viewer limit ({}) reached", self.config.max_viewers),
            });
            return;
        }

        let conn_id = self.next_conn_id.fetch_add(1, Ordering::Relaxed);
        let rt = Arc::clone(self);
        tokio::spawn(async move {
            let ctx = ConnectionContext {
                connection_id: conn_id,
                peer_addr,
                desktop_name: rt.config.desktop_name.clone(),
                auth: Arc::new(rt.config.auth.clone()),
                identity: Arc::clone(&rt.identity),
                approver: Arc::clone(&rt.approver),
                injector: Arc::clone(&rt.injector),
                frame_rx: rt.frame_rx.clone(),
                sideband_tx: rt.sideband_tx.clone(),
                disconnect_others_on_non_shared: rt.config.disconnect_others_on_non_shared,
                server_cancel: rt.cancel.clone(),
            };

            let mut counted = false;
            let events_tx = rt.events_tx.clone();
            let active_viewers = Arc::clone(&rt.active_viewers);
            let privacy = Arc::clone(&rt.privacy);
            let priv_cfg = rt.config.privacy.clone();
            let peer_for_cb = peer_label.clone();

            let connection = run_server_connection(stream, ctx, |principal, sec_detail| {
                counted = true;
                let prev = active_viewers.fetch_add(1, Ordering::SeqCst);
                if prev == 0 && (priv_cfg.blank_screen || priv_cfg.lock_local_input) {
                    let allow_blank =
                        priv_cfg.blank_screen && principal.permissions.screen_blanking;
                    let allow_lock =
                        priv_cfg.lock_local_input && principal.permissions.local_input_lock;
                    if allow_blank || allow_lock {
                        let _ = privacy.set_privacy(allow_blank, allow_lock);
                    }
                }
                let _ = events_tx.try_send(ServerEvent::ViewerConnected {
                    connection_id: conn_id,
                    peer: peer_for_cb,
                    username: principal.username.clone(),
                    role: principal.role,
                    security_detail: sec_detail.to_owned(),
                });
            });
            // Revocation must interrupt pending handshakes, approval and blocked writes too.
            let res = tokio::select! {
                biased;
                () = rt.cancel.cancelled() => Ok(()),
                result = connection => result,
            };

            if counted {
                let remaining = active_viewers
                    .fetch_sub(1, Ordering::SeqCst)
                    .saturating_sub(1);
                if remaining == 0 {
                    if let Ok(mut injector) = rt.injector.lock() {
                        injector.release_all();
                    }
                    // Always release Privacy Mode automatically when the last viewer disconnects!
                    privacy.release_all();
                }
                let reason = match res {
                    Ok(()) => "clean disconnect".to_owned(),
                    Err(err) => err.to_string(),
                };
                let _ = rt.events_tx.try_send(ServerEvent::ViewerDisconnected {
                    connection_id: conn_id,
                    reason,
                });
            } else if let Err(err) = res {
                let _ = rt.events_tx.try_send(ServerEvent::ViewerRejected {
                    peer: peer_label,
                    reason: err.to_string(),
                });
            }
        });
    }
}

fn spawn_capture_pump(
    mut capturer: Box<dyn ScreenCapturer>,
    frame_tx: watch::Sender<Option<FrameUpdate>>,
    viewers: Arc<AtomicUsize>,
    interval: Duration,
    cancel: CancellationToken,
) -> std::io::Result<()> {
    std::thread::Builder::new()
        .name("rfb-server-capture".to_owned())
        .spawn(move || {
            let _guard = cancel.clone().drop_guard();
            let suspend = capturer.backend_kind() == CaptureBackendKind::LinuxPipeWire;
            let mut active = true;
            let mut sequence = 0u64;
            while !cancel.is_cancelled() {
                let needed = viewers.load(Ordering::Relaxed) > 0;
                if active != needed {
                    if suspend && !needed {
                        // Never serve an old desktop snapshot to a later viewer.
                        let _ = frame_tx.send(None);
                    }
                    capturer.set_active(needed);
                    active = needed;
                }
                if active {
                    match capturer.capture_frame(false) {
                        Ok(Some(frame)) => {
                            sequence = sequence.wrapping_add(1);
                            if frame_tx.send(Some((sequence, Arc::new(frame)))).is_err() {
                                break;
                            }
                        }
                        Ok(None) => {}
                        Err(err) => {
                            tracing::warn!(target: "RfbServerCapture", %err, "Screen capture tick error");
                        }
                    }
                }
                std::thread::sleep(interval);
            }
        })?;
    Ok(())
}

/// Builder / entry point for launching a pure-Rust inbound RFB server (`RfbServer`).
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
        #[cfg(target_os = "linux")]
        if crate::wayland::is_session() {
            let (capturer, injector) = crate::wayland::open(&config.auth).await?;
            return Self::start_with_backends(config, capturer, injector, approver).await;
        }
        let capturer = create_default_capturer()?;
        let injector = create_default_injector();
        Self::start_with_backends(config, capturer, injector, approver).await
    }

    /// Starts an inbound RFB server with explicit `capturer`, `injector`, and `approver` backends
    /// (ideal for custom Tray UIs, Session Broker integration, and deterministic CI tests).
    pub async fn start_with_backends(
        config: ServerConfig,
        mut capturer: Box<dyn ScreenCapturer>,
        injector: Box<dyn InputInjector>,
        approver: Arc<dyn ConnectionApprover>,
    ) -> Result<ServerHandle, ServerError> {
        let names = config.auth.tls_subject_alt_names.clone();
        let bits = config.rsa_bits;
        let identity = tokio::task::spawn_blocking(move || ServerIdentity::generate(&names, bits))
            .await
            .map_err(|err| ServerError::Tls(err.to_string()))??;
        let identity = Arc::new(identity);

        // Capture initial frame so `ServerInit` always has valid geometry.
        let initial_frame = capturer.capture_frame(true)?.ok_or_else(|| {
            ServerError::Capture("initial screen capture returned empty frame".into())
        })?;
        let (frame_tx, frame_rx) = watch::channel(Some((0u64, Arc::new(initial_frame))));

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
        let code_connect = Arc::new(CodeConnectRegistry::new());

        spawn_capture_pump(
            capturer,
            frame_tx,
            Arc::clone(&active_viewers),
            config.capture_interval,
            cancel.clone(),
        )?;

        let runtime = Arc::new(ServerRuntime {
            config,
            identity: Arc::clone(&identity),
            approver,
            injector: Arc::new(Mutex::new(injector)),
            frame_rx,
            sideband_tx,
            events_tx,
            privacy: Arc::clone(&privacy),
            active_viewers: Arc::clone(&active_viewers),
            next_conn_id: AtomicU64::new(1),
            cancel: cancel.clone(),
        });

        let accept_rt = Arc::clone(&runtime);
        let accept_cancel = cancel.clone();
        let task = tokio::spawn(async move {
            loop {
                tokio::select! {
                    () = accept_cancel.cancelled() => break,
                    res = listener.accept() => {
                        match res {
                            Ok((tcp, peer)) => {
                                let _ = tcp.set_nodelay(true);
                                accept_rt.spawn_connection(
                                    BoxedStream::new(tcp, "tcp-inbound"),
                                    Some(peer),
                                    peer.to_string(),
                                );
                            }
                            Err(err) => {
                                tracing::warn!(target: "RfbServer", %err, "TCP accept error");
                            }
                        }
                    }
                }
            }
        });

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
            code_connect,
            events_rx,
            cancel,
            runtime,
            task,
        })
    }
}
