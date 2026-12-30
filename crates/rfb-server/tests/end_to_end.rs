//! End-to-end integration tests wiring real `rfb-client` <-> real `rfb-server`.
#![allow(clippy::expect_used, clippy::too_many_lines)]

mod common;

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use rfb_client::{
    SessionConfig, SessionEvent, SessionHandle, SessionInput, connect, system_video_decoder,
};
use rfb_core::file_transfer::decode_win32_find_data;
use rfb_core::{
    Encoding, EncodingId, FileTransferOp, Rect, RfbError, SecurityTypeId, TextChatPayload, ft_param,
};
use rfb_crypto::{
    InMemoryTrustStore, SecVerifier, SecurityPolicy, TrustDecision, VerificationCallback,
    VerificationPrompt,
};
use rfb_decode::{OpenVideoDecoder, QualityMode};
use rfb_framebuffer::OutputPixelOrder;
use rfb_platform::video::{EncoderKind, EncoderSettings, VideoEncoder};
use rfb_server::capture::{CaptureBackendKind, CapturedFrame, MonitorInfo, ScreenCapturer};
use rfb_server::{
    ApprovalDecision, AuthConfig, ChannelApprover, HostClipboard, Password, PrivacyConfig,
    RecordedInput, RecordingInputInjector, RfbServer, Role, ServerConfig, ServerError, ServerEvent,
    ServerHandle, SharedFiles, SharedScreens, StaticApprover, SyntheticCapturer, UserAccount,
    VideoEncoding,
};
use rfb_transport::BoxedStream;
use zeroize::Zeroizing;

use common::{FakeClipboard, FakeScreen};

#[derive(Debug)]
struct AcceptAll;
impl VerificationCallback for AcceptAll {
    fn verify(&self, _prompt: &VerificationPrompt) -> TrustDecision {
        TrustDecision::AcceptOnce
    }
}

fn test_verifier() -> SecVerifier {
    SecVerifier::new(Arc::new(InMemoryTrustStore::new()), Arc::new(AcceptAll))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn vencrypt_tls_full_session_tight_zrle_input_and_privacy() {
    let mut capturer = SyntheticCapturer::new(160, 120);
    // Paint a distinctive solid green block at (16, 16) to verify pixel accuracy end-to-end.
    capturer.paint_rect(Rect::new(16, 16, 32, 32), [0x11, 0xCC, 0x44, 0xFF]);

    let injector = RecordingInputInjector::new();
    let mut auth = AuthConfig::default();
    auth.users
        .push(UserAccount::new("admin", "s3cr3t!", Role::Admin));

    let cfg = ServerConfig {
        bind_addr: "127.0.0.1:0".to_owned(),
        desktop_name: "RustVNC-TLS".to_owned(),
        auth,
        privacy: PrivacyConfig {
            apply_os_hooks: false,
            ..PrivacyConfig::default()
        },
        rsa_bits: 1024,
        ..ServerConfig::default()
    };

    let mut srv = RfbServer::start_with_backends(
        cfg,
        Box::new(capturer),
        Box::new(injector.clone()),
        Arc::new(StaticApprover::allow()),
    )
    .await
    .expect("start rfb-server");

    // Privacy Mode turned on while the server is running must wait for a viewer.
    let idle = srv.privacy.update_config(PrivacyConfig {
        blank_screen: true,
        lock_local_input: true,
        ..srv.privacy.config()
    });
    assert!(!idle.screen_blanked && !idle.local_input_locked);

    let mut cli_cfg = SessionConfig::new(srv.local_addr.to_string());
    cli_cfg.username = Some("admin".to_owned());
    cli_cfg.password = Some(Zeroizing::new("s3cr3t!".to_owned()));
    cli_cfg.verifier = test_verifier();
    cli_cfg.encodings = vec![
        EncodingId::Encoding(Encoding::Tight),
        EncodingId::Encoding(Encoding::Zrle),
        EncodingId::Encoding(Encoding::Raw),
    ];

    let mut handle = connect(cli_cfg).await.expect("connect via VeNCrypt TLS");
    assert!(handle.info.encrypted);
    assert_eq!(handle.info.desktop_name, "RustVNC-TLS");
    assert_eq!((handle.info.width, handle.info.height), (160, 120));

    // Wait for first decoded frame and verify exact pixel color at (24, 24).
    let mut got_frame = false;
    for _ in 0..20 {
        if let Ok(Some(SessionEvent::FrameUpdated { .. })) =
            tokio::time::timeout(Duration::from_millis(200), handle.event_rx.recv()).await
        {
            got_frame = true;
            break;
        }
    }
    assert!(got_frame, "viewer should receive initial Tight frame");
    assert_eq!(
        handle.framebuffer.pixel_at(24, 24),
        Some([0x11, 0xCC, 0x44, 0xFF])
    );

    // Privacy Mode must have engaged automatically for Admin connection.
    assert!(srv.privacy.status().screen_blanked);
    assert!(srv.privacy.status().local_input_locked);

    // Send pointer & keyboard events and verify server injected them.
    handle
        .input_tx
        .send(SessionInput::PointerEvent {
            button_mask: 1,
            x: 42,
            y: 55,
        })
        .expect("send pointer");
    handle
        .input_tx
        .send(SessionInput::KeyEvent {
            down: true,
            keysym: 0x0041,
        })
        .expect("send key");
    handle
        .input_tx
        .send(SessionInput::SendChat(TextChatPayload::Text(
            "hello host".to_owned(),
        )))
        .expect("send chat");

    tokio::time::sleep(Duration::from_millis(80)).await;
    let recorded = injector.snapshot();
    assert!(recorded.iter().any(|e| matches!(
        e,
        RecordedInput::Pointer {
            button_mask: 1,
            x: 42,
            y: 55,
            ..
        }
    )));
    assert!(recorded.iter().any(|e| matches!(
        e,
        RecordedInput::Key {
            down: true,
            keysym: 0x0041,
            ..
        }
    )));

    // Clean disconnect must auto-release Privacy Mode.
    let _ = handle.input_tx.send(SessionInput::Disconnect);
    let _ = tokio::time::timeout(Duration::from_secs(2), handle.task).await;

    for _ in 0..20 {
        if let Ok(Some(ServerEvent::ViewerDisconnected { .. })) =
            tokio::time::timeout(Duration::from_millis(100), srv.events_rx.recv()).await
        {
            break;
        }
    }
    tokio::time::sleep(Duration::from_millis(40)).await;
    assert!(!srv.privacy.status().screen_blanked);
    assert!(!srv.privacy.status().local_input_locked);

    srv.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ra256_and_viewonly_rbac_blocks_input_injection() {
    let capturer = SyntheticCapturer::new(96, 96);
    let injector = RecordingInputInjector::new();
    let mut auth = AuthConfig {
        enable_vencrypt_tls: false,
        enable_ra256: true,
        ..AuthConfig::default()
    };
    auth.users
        .push(UserAccount::new("observer", "viewpass", Role::ViewOnly));

    let cfg = ServerConfig {
        bind_addr: "127.0.0.1:0".to_owned(),
        desktop_name: "RustVNC-RA256".to_owned(),
        auth,
        rsa_bits: 1024,
        ..ServerConfig::default()
    };

    let srv = RfbServer::start_with_backends(
        cfg,
        Box::new(capturer),
        Box::new(injector.clone()),
        Arc::new(StaticApprover::allow()),
    )
    .await
    .expect("start RA256 server");

    let mut cli_cfg = SessionConfig::new(srv.local_addr.to_string());
    cli_cfg.username = Some("observer".to_owned());
    cli_cfg.password = Some(Zeroizing::new("viewpass".to_owned()));
    cli_cfg.verifier = test_verifier();
    cli_cfg.security_policy = SecurityPolicy {
        explicit_order: Some(vec![SecurityTypeId::Ra256]),
        ..SecurityPolicy::default()
    };
    cli_cfg.encodings = vec![EncodingId::Encoding(Encoding::Zrle)];

    let handle = connect(cli_cfg).await.expect("connect via RA256");
    assert!(handle.info.encrypted);
    assert_eq!(handle.info.security_type, SecurityTypeId::Ra256);

    // Attempt to inject pointer + key as ViewOnly user — server MUST drop them!
    let _ = handle.input_tx.send(SessionInput::PointerEvent {
        button_mask: 1,
        x: 10,
        y: 10,
    });
    let _ = handle.input_tx.send(SessionInput::KeyEvent {
        down: true,
        keysym: 0x0061,
    });
    tokio::time::sleep(Duration::from_millis(80)).await;
    assert!(
        injector.snapshot().is_empty(),
        "ViewOnly viewer must not inject any host input"
    );

    let _ = handle.input_tx.send(SessionInput::Disconnect);
    let _ = tokio::time::timeout(Duration::from_secs(2), handle.task).await;
    srv.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn host_clipboard_is_shared_and_lost_viewer_releases_its_keys() {
    let injector = RecordingInputInjector::new();
    let mut clipboard = FakeClipboard::default();
    clipboard.write("copied before anyone connected");
    let mut auth = AuthConfig::default();
    auth.users
        .push(UserAccount::new("admin", "s3cr3t!", Role::Admin));
    let cfg = ServerConfig {
        bind_addr: "127.0.0.1:0".to_owned(),
        auth,
        rsa_bits: 1024,
        ..ServerConfig::default()
    };
    let srv = RfbServer::start_with_clipboard(
        cfg,
        Box::new(SyntheticCapturer::new(64, 64)),
        Box::new(injector.clone()),
        Some(Box::new(clipboard.clone())),
        Arc::new(StaticApprover::allow()),
    )
    .await
    .expect("start server");

    let mut cli_cfg = SessionConfig::new(srv.local_addr.to_string());
    cli_cfg.username = Some("admin".to_owned());
    cli_cfg.password = Some(Zeroizing::new("s3cr3t!".to_owned()));
    cli_cfg.verifier = test_verifier();
    let mut handle = connect(cli_cfg).await.expect("connect");

    // Viewer to host. Letters outside Latin-1 only survive in the extended format.
    let text = "ğüşıöçİ";
    let send = SessionInput::SetClipboardText(text.to_owned());
    handle.input_tx.send(send).expect("send clipboard");
    let arrived = async {
        while clipboard.clone().read().as_deref() != Some(text) {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    };
    tokio::time::timeout(Duration::from_secs(5), arrived)
        .await
        .expect("host clipboard receives the viewer's text");

    // Host to viewer. Nothing else may arrive: no echo, nothing copied before the connection.
    clipboard.write("Şifre değil");
    let received = async {
        loop {
            match handle.event_rx.recv().await {
                Some(SessionEvent::ClipboardText(text)) => break text,
                Some(_) => {}
                None => panic!("session ended"),
            }
        }
    };
    let received = tokio::time::timeout(Duration::from_secs(5), received).await;
    assert_eq!(received.as_deref(), Ok("Şifre değil"));

    // The connection breaks while Ctrl is held.
    let ctrl = |down| RecordedInput::Key {
        down,
        keysym: 0xFFE3,
        xt_scancode: None,
    };
    let send = SessionInput::KeyEvent {
        down: true,
        keysym: 0xFFE3,
    };
    handle.input_tx.send(send).expect("send key");
    let recorded = async |event: RecordedInput| {
        while !injector.snapshot().contains(&event) {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    };
    tokio::time::timeout(Duration::from_secs(5), recorded(ctrl(true)))
        .await
        .expect("key press");
    handle.task.abort();
    drop(handle);
    tokio::time::timeout(Duration::from_secs(5), recorded(ctrl(false)))
        .await
        .expect("held key is released");
    srv.shutdown().await;
}

/// Trusts a server on first use and counts identity-kind switches and identity changes.
#[derive(Debug, Default)]
struct TrustOnFirstUse {
    first_uses: AtomicUsize,
    kind_changes: AtomicUsize,
    changes: AtomicUsize,
}
impl VerificationCallback for TrustOnFirstUse {
    fn verify(&self, prompt: &VerificationPrompt) -> TrustDecision {
        match prompt {
            VerificationPrompt::FirstUse { .. } => &self.first_uses,
            VerificationPrompt::IdentityKindChanged { .. } => &self.kind_changes,
            _ => &self.changes,
        }
        .fetch_add(1, Ordering::SeqCst);
        TrustDecision::AcceptAndTrust
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn restarted_server_keeps_the_identity_its_viewers_trust() {
    let dir = tempfile::tempdir().expect("temp dir");
    let store = Arc::new(InMemoryTrustStore::new());
    let prompts = Arc::new(TrustOnFirstUse::default());
    let mut bind_addr = "127.0.0.1:0".to_owned();

    // First start: VeNCrypt is FirstUse, switching the same host to RA256 raises IdentityKindChanged.
    // Second start: restarted with persisted identity, both kinds match silently.
    // Third start: loses the stored identity, which the viewer must notice as IdentityChanged for both.
    for (stored, changes) in [(true, 0), (true, 0), (false, 2)] {
        let srv = RfbServer::start_with_backends(
            ServerConfig {
                bind_addr: bind_addr.clone(),
                auth: AuthConfig {
                    vnc_password: Some("pw".into()),
                    ..AuthConfig::default()
                },
                rsa_bits: 1024,
                identity_path: stored.then(|| dir.path().join("identity.pem")),
                ..ServerConfig::default()
            },
            Box::new(SyntheticCapturer::new(64, 64)),
            Box::new(RecordingInputInjector::new()),
            Arc::new(StaticApprover::allow()),
        )
        .await
        .expect("start server");
        bind_addr = srv.local_addr.to_string();

        for security in [SecurityTypeId::VeNCrypt, SecurityTypeId::Ra256] {
            let mut cfg = SessionConfig::new(bind_addr.clone());
            cfg.password = Some(Zeroizing::new("pw".to_owned()));
            cfg.verifier = SecVerifier::new(store.clone(), prompts.clone());
            cfg.security_policy = SecurityPolicy {
                explicit_order: Some(vec![security]),
                ..SecurityPolicy::default()
            };
            let handle = connect(cfg).await.expect("connect");
            assert_eq!(handle.info.security_type, security);
            let _ = handle.input_tx.send(SessionInput::Disconnect);
            let _ = tokio::time::timeout(Duration::from_secs(2), handle.task).await;
        }
        srv.shutdown().await;
        assert_eq!(prompts.first_uses.load(Ordering::SeqCst), 1);
        assert_eq!(prompts.kind_changes.load(Ordering::SeqCst), 1);
        assert_eq!(prompts.changes.load(Ordering::SeqCst), changes);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn interactive_approval_can_deny_incoming_viewer() {
    let (approver, mut approval_rx) =
        ChannelApprover::new(Duration::from_secs(2), ApprovalDecision::Deny);
    let mut auth = AuthConfig::default();
    auth.users.push(UserAccount::new("bob", "pw", Role::Admin));

    let cfg = ServerConfig {
        bind_addr: "127.0.0.1:0".to_owned(),
        auth,
        rsa_bits: 1024,
        ..ServerConfig::default()
    };

    let srv = RfbServer::start_with_backends(
        cfg,
        Box::new(SyntheticCapturer::new(64, 64)),
        Box::new(RecordingInputInjector::new()),
        approver,
    )
    .await
    .expect("start server");

    let deny_task = tokio::spawn(async move {
        if let Some(pending) = approval_rx.recv().await {
            assert_eq!(pending.request.username, "bob");
            let _ = pending.respond.send(ApprovalDecision::Deny);
        }
    });

    let mut cli_cfg = SessionConfig::new(srv.local_addr.to_string());
    cli_cfg.username = Some("bob".to_owned());
    cli_cfg.password = Some(Zeroizing::new("pw".to_owned()));
    cli_cfg.verifier = test_verifier();

    let res = connect(cli_cfg).await;
    assert!(res.is_err(), "denied viewer should fail before ServerInit");
    let _ = deny_task.await;
    srv.shutdown().await;
}

#[cfg(windows)]
#[test]
fn windows_default_capturer_initializes_and_enumerates_monitors() {
    let cap = rfb_server::create_default_capturer().expect("Windows capturer should initialize");
    let (w, h) = cap.dimensions();
    assert!(w > 0 && h > 0);
    assert_ne!(cap.monitors(), []);
}

/// Repaints one corner with a new colour on every capture, so there is always a new frame.
struct Flicker {
    inner: SyntheticCapturer,
    tick: u8,
}

impl ScreenCapturer for Flicker {
    fn backend_kind(&self) -> CaptureBackendKind {
        self.inner.backend_kind()
    }
    fn dimensions(&self) -> (u16, u16) {
        self.inner.dimensions()
    }
    fn pixel_order(&self) -> OutputPixelOrder {
        self.inner.pixel_order()
    }
    fn monitors(&self) -> Vec<MonitorInfo> {
        self.inner.monitors()
    }
    fn select_screens(&mut self, screens: SharedScreens) -> Result<(), ServerError> {
        self.inner.select_screens(screens)
    }
    fn capture_frame(&mut self, force_full: bool) -> Result<Option<CapturedFrame>, ServerError> {
        self.tick = self.tick.wrapping_add(1);
        self.inner
            .paint_rect(Rect::new(0, 0, 32, 32), [self.tick, 0, 0, 255]);
        self.inner.capture_frame(force_full)
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn continuous_updates_survive_rapid_pixel_format_changes() {
    let mut auth = AuthConfig::default();
    auth.users
        .push(UserAccount::new("admin", "s3cr3t!", Role::Admin));
    let srv = RfbServer::start_with_backends(
        ServerConfig {
            bind_addr: "127.0.0.1:0".to_owned(),
            auth,
            rsa_bits: 1024,
            ..ServerConfig::default()
        },
        Box::new(Flicker {
            inner: SyntheticCapturer::new(160, 120),
            tick: 0,
        }),
        Box::new(RecordingInputInjector::new()),
        Arc::new(StaticApprover::allow()),
    )
    .await
    .expect("start rfb-server");

    let mut cfg = SessionConfig::new(srv.local_addr.to_string());
    cfg.username = Some("admin".to_owned());
    cfg.password = Some(Zeroizing::new("s3cr3t!".to_owned()));
    cfg.verifier = test_verifier();
    let mut handle = connect(cfg).await.expect("connect");

    // Low uses 16-bit colour, High 32-bit. Several changes are queued before the server can
    // confirm the first one, and any mix-up of the two formats breaks the stream.
    let input = handle.input_tx.clone();
    let switcher = tokio::spawn(async move {
        for burst in 0..12 {
            for mode in [QualityMode::Low, QualityMode::High, QualityMode::Low] {
                let _ = input.send(SessionInput::SetQualityMode(mode));
            }
            tokio::time::sleep(Duration::from_millis(40 + burst * 7)).await;
            let _ = input.send(SessionInput::SetQualityMode(QualityMode::High));
            tokio::time::sleep(Duration::from_millis(30)).await;
        }
    });

    let mut frames_after_switching = 0;
    let mut last_stats = None;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(15);
    while frames_after_switching < 10 || last_stats.is_none() {
        let event = tokio::time::timeout_at(deadline, handle.event_rx.recv())
            .await
            .expect("stream stalled");
        match event.expect("event channel") {
            SessionEvent::FrameUpdated { .. } if switcher.is_finished() => {
                frames_after_switching += 1;
            }
            SessionEvent::StatsUpdated(stats) if switcher.is_finished() => {
                last_stats = Some(stats);
            }
            SessionEvent::Closed { reason, detail } => {
                panic!("session closed: {reason:?} {detail:?}")
            }
            _ => {}
        }
    }
    let stats = last_stats.expect("stats");
    assert!(stats.continuous_updates);
    assert!(stats.rtt_ms.is_some(), "fence probes must be answered");
    // An area the animation never touches shows the original colours again.
    let px = handle.framebuffer.pixel_at(100, 100).expect("pixel");
    for (got, want) in px.into_iter().zip([25u8, 49, 48, 255]) {
        assert!(got.abs_diff(want) <= 6, "{px:?}");
    }
    srv.shutdown().await;
}

/// Compression, colours and the size of the screen change together, in every order.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn picture_stays_right_while_everything_changes() {
    let mut auth = AuthConfig::default();
    auth.users
        .push(UserAccount::new("admin", "s3cr3t!", Role::Admin));
    let screen = FakeScreen::new(0, 160, 120);
    let srv = RfbServer::start_with_backends(
        ServerConfig {
            bind_addr: "127.0.0.1:0".to_owned(),
            auth,
            rsa_bits: 1024,
            ..ServerConfig::default()
        },
        screen.capturer(),
        Box::new(RecordingInputInjector::new()),
        Arc::new(StaticApprover::allow()),
    )
    .await
    .expect("start rfb-server");

    let mut cfg = SessionConfig::new(srv.local_addr.to_string());
    cfg.username = Some("admin".to_owned());
    cfg.password = Some(Zeroizing::new("s3cr3t!".to_owned()));
    cfg.verifier = test_verifier();
    let mut handle = connect(cfg).await.expect("connect");

    // Each quality has its own compression, JPEG quality and number of colours.
    let modes = [QualityMode::High, QualityMode::Low, QualityMode::Medium];
    let sizes = [(160, 120), (333, 141), (64, 200), (17, 16), (400, 300)];
    let mut seed = 0;
    for round in 0..3 {
        for (step, (width, height)) in sizes.into_iter().enumerate() {
            seed += 1;
            // No waiting in between, so the changes overlap with pictures still on their way.
            let _ = screen.show(seed + 100, width, height);
            let mode = modes[(step + round) % modes.len()];
            let _ = handle.input_tx.send(SessionInput::SetQualityMode(mode));
            let expected = screen.show(seed, width, height);

            let what = format!("{width}x{height} {mode:?} round {round}");
            let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
            loop {
                let (now_width, now_height, shown) =
                    handle.framebuffer.snapshot_rgba().expect("framebuffer");
                if (now_width, now_height) == (width, height) {
                    // JPEG and 16-bit colours change it a little; a wrong picture is far off.
                    let total: u64 = shown
                        .iter()
                        .zip(&expected)
                        .map(|(a, b)| u64::from(a.abs_diff(*b)))
                        .sum();
                    if total / u64::try_from(expected.len()).expect("length") < 20 {
                        break;
                    }
                }
                let event = tokio::time::timeout_at(deadline, handle.event_rx.recv())
                    .await
                    .unwrap_or_else(|_| panic!("wrong picture: {what}"));
                if let Some(SessionEvent::Closed { reason, detail }) = event {
                    panic!("{what}: session closed, {reason:?} {detail:?}");
                }
            }
        }
    }
    srv.shutdown().await;
}

/// A server known by its certificate must not suddenly be accepted with another kind of key.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn another_kind_of_identity_is_not_trusted_silently() {
    let mut auth = AuthConfig::default();
    auth.users
        .push(UserAccount::new("admin", "s3cr3t!", Role::Admin));
    let srv = RfbServer::start_with_backends(
        ServerConfig {
            bind_addr: "127.0.0.1:0".to_owned(),
            auth,
            rsa_bits: 1024,
            ..ServerConfig::default()
        },
        Box::new(SyntheticCapturer::new(32, 32)),
        Box::new(RecordingInputInjector::new()),
        Arc::new(StaticApprover::allow()),
    )
    .await
    .expect("start rfb-server");

    // Trusts whatever it sees first.
    let verifier = SecVerifier::default_tofu();
    let config = |security| {
        let mut cfg = SessionConfig::new(srv.local_addr.to_string());
        cfg.username = Some("admin".to_owned());
        cfg.password = Some(Zeroizing::new("s3cr3t!".to_owned()));
        cfg.verifier = verifier.clone();
        cfg.security_policy.explicit_order = Some(vec![security]);
        cfg
    };
    for _ in 0..2 {
        let handle = connect(config(SecurityTypeId::VeNCrypt)).await;
        let handle = handle.expect("same certificate");
        let _ = handle.input_tx.send(SessionInput::Disconnect);
        let _ = tokio::time::timeout(Duration::from_secs(2), handle.task).await;
    }
    let err = connect(config(SecurityTypeId::Ra256)).await.err();
    assert!(
        matches!(err, Some(RfbError::DeviceIdentityChanged { .. })),
        "{err:?}"
    );
    srv.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn silent_client_hits_banner_timeout_while_approval_wait_is_excluded() {
    use tokio::io::AsyncReadExt;

    let (approver, mut approval_rx) =
        ChannelApprover::new(Duration::from_secs(2), ApprovalDecision::Deny);
    let mut auth = AuthConfig::default();
    auth.users
        .push(UserAccount::new("alice", "pw123", Role::Admin));

    let srv = RfbServer::start_with_backends(
        ServerConfig {
            bind_addr: "127.0.0.1:0".to_owned(),
            auth,
            rsa_bits: 1024,
            banner_timeout: Duration::from_millis(120),
            handshake_timeout: Duration::from_millis(300),
            ..ServerConfig::default()
        },
        Box::new(SyntheticCapturer::new(64, 64)),
        Box::new(RecordingInputInjector::new()),
        approver,
    )
    .await
    .expect("start server");

    // 1. A silent client that never sends its version banner is dropped around banner_timeout.
    let mut silent = tokio::net::TcpStream::connect(srv.local_addr)
        .await
        .expect("connect tcp");
    let mut server_banner = [0u8; 12];
    silent
        .read_exact(&mut server_banner)
        .await
        .expect("read server banner");
    let started = tokio::time::Instant::now();
    let mut eof_buf = [0u8; 1];
    let n = tokio::time::timeout(Duration::from_secs(2), silent.read(&mut eof_buf))
        .await
        .expect("silent client should be dropped quickly")
        .expect("read eof");
    assert_eq!(n, 0, "server must close silent client");
    assert!(
        started.elapsed() < Duration::from_secs(1),
        "silent client dropped too slowly: {:?}",
        started.elapsed()
    );
    drop(silent);

    // 2. Host approval delay longer than handshake_timeout must still succeed.
    let approve_task = tokio::spawn(async move {
        if let Some(pending) = approval_rx.recv().await {
            tokio::time::sleep(Duration::from_millis(380)).await;
            let _ = pending.respond.send(ApprovalDecision::Allow);
        }
    });

    let mut cfg = SessionConfig::new(srv.local_addr.to_string());
    cfg.username = Some("alice".to_owned());
    cfg.password = Some(Zeroizing::new("pw123".to_owned()));
    cfg.verifier = test_verifier();
    let handle = connect(cfg)
        .await
        .expect("approval wait longer than handshake_timeout must not time out");
    let _ = handle.input_tx.send(SessionInput::Disconnect);
    let _ = tokio::time::timeout(Duration::from_secs(2), handle.task).await;
    let _ = approve_task.await;
    srv.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn passwordless_client_that_never_sends_client_init_keeps_its_slot_and_is_dropped() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let srv = RfbServer::start_with_backends(
        ServerConfig {
            bind_addr: "127.0.0.1:0".to_owned(),
            auth: AuthConfig {
                enable_vencrypt_tls: false,
                enable_ra256: false,
                allow_none: true,
                ..AuthConfig::default()
            },
            rsa_bits: 1024,
            banner_timeout: Duration::from_millis(600),
            max_pending_per_ip: 1,
            ..ServerConfig::default()
        },
        Box::new(SyntheticCapturer::new(64, 64)),
        Box::new(RecordingInputInjector::new()),
        Arc::new(StaticApprover::allow()),
    )
    .await
    .expect("start server");

    let mut idle = tokio::net::TcpStream::connect(srv.local_addr)
        .await
        .expect("connect");
    let mut banner = [0u8; 12];
    idle.read_exact(&mut banner).await.expect("banner");
    idle.write_all(b"RFB 003.008\n").await.expect("version");
    let count = idle.read_u8().await.expect("type count");
    let mut types = vec![0u8; usize::from(count)];
    idle.read_exact(&mut types).await.expect("types");
    idle.write_all(&[1u8]).await.expect("select None");
    assert_eq!(idle.read_u32().await.expect("SecurityResult"), 0);

    // Past authentication, but the connection still counts against the pending limit.
    let mut second = tokio::net::TcpStream::connect(srv.local_addr)
        .await
        .expect("connect");
    let got = tokio::time::timeout(Duration::from_millis(400), second.read(&mut banner))
        .await
        .expect("closed at once")
        .unwrap_or(0);
    assert_eq!(got, 0);

    let mut rest = [0u8; 1];
    let got = tokio::time::timeout(Duration::from_secs(3), idle.read(&mut rest))
        .await
        .expect("idle client is dropped")
        .unwrap_or(0);
    assert_eq!(got, 0);
    srv.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn per_ip_pending_handshake_cap_drops_excess_and_releases_slots() {
    use tokio::io::AsyncReadExt;

    let mut auth = AuthConfig::default();
    auth.users
        .push(UserAccount::new("alice", "pw", Role::Admin));

    let mut srv = RfbServer::start_with_backends(
        ServerConfig {
            bind_addr: "127.0.0.1:0".to_owned(),
            auth,
            rsa_bits: 1024,
            banner_timeout: Duration::from_secs(5),
            handshake_timeout: Duration::from_secs(10),
            max_pending_handshakes: 4,
            max_pending_per_ip: 2,
            ..ServerConfig::default()
        },
        Box::new(SyntheticCapturer::new(64, 64)),
        Box::new(RecordingInputInjector::new()),
        Arc::new(StaticApprover::allow()),
    )
    .await
    .expect("start server");

    // Hold 2 pending handshakes from 127.0.0.1 (hitting max_pending_per_ip = 2).
    let mut s1 = tokio::net::TcpStream::connect(srv.local_addr)
        .await
        .expect("s1");
    let mut s2 = tokio::net::TcpStream::connect(srv.local_addr)
        .await
        .expect("s2");
    let mut b1 = [0u8; 12];
    let mut b2 = [0u8; 12];
    s1.read_exact(&mut b1).await.expect("banner 1");
    s2.read_exact(&mut b2).await.expect("banner 2");

    // 3rd pending connection from the same IP must be closed immediately with no banner or event.
    let mut excess = tokio::net::TcpStream::connect(srv.local_addr)
        .await
        .expect("excess");
    let mut buf = [0u8; 12];
    let n = tokio::time::timeout(Duration::from_secs(1), excess.read(&mut buf))
        .await
        .expect("excess closed quickly")
        .unwrap_or(0);
    assert_eq!(n, 0, "excess connection must be closed without banner");
    assert!(
        srv.events_rx.try_recv().is_err(),
        "excess pending connection must not emit unbounded server events"
    );

    // Closing one held connection releases its RAII slot so a new connection receives a banner.
    drop(s1);
    tokio::time::sleep(Duration::from_millis(60)).await;
    let mut s3 = tokio::net::TcpStream::connect(srv.local_addr)
        .await
        .expect("s3");
    let mut b3 = [0u8; 12];
    tokio::time::timeout(Duration::from_secs(1), s3.read_exact(&mut b3))
        .await
        .expect("banner 3")
        .expect("read banner 3");
    assert_eq!(&b3, b"RFB 003.008\n");

    drop(s2);
    drop(s3);
    srv.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn auth_failures_block_across_credential_paths_and_reset_on_success() {
    let mut auth = AuthConfig {
        enable_vencrypt_tls: true,
        enable_ra256: true,
        ..AuthConfig::default()
    };
    auth.users
        .push(UserAccount::new("alice", "correct-pw", Role::Admin));

    let srv = RfbServer::start_with_backends(
        ServerConfig {
            bind_addr: "127.0.0.1:0".to_owned(),
            auth,
            rsa_bits: 1024,
            max_pending_per_ip: 12,
            auth_failure_threshold: 5,
            auth_block_base: Duration::from_millis(200),
            auth_block_max: Duration::from_secs(2),
            ..ServerConfig::default()
        },
        Box::new(SyntheticCapturer::new(64, 64)),
        Box::new(RecordingInputInjector::new()),
        Arc::new(StaticApprover::allow()),
    )
    .await
    .expect("start server");

    let try_login = |security: SecurityTypeId, pw: &str| {
        let addr = srv.local_addr.to_string();
        let pw = pw.to_owned();
        async move {
            let mut cfg = SessionConfig::new(addr);
            cfg.username = Some("alice".to_owned());
            cfg.password = Some(Zeroizing::new(pw));
            cfg.verifier = test_verifier();
            cfg.security_policy = SecurityPolicy {
                explicit_order: Some(vec![security]),
                ..SecurityPolicy::default()
            };
            connect(cfg).await
        }
    };

    // 3 failures over VeNCrypt X509Plain + 2 failures over RA256 = 5 consecutive failures.
    for _ in 0..3 {
        assert!(try_login(SecurityTypeId::VeNCrypt, "wrong").await.is_err());
    }
    for _ in 0..2 {
        assert!(try_login(SecurityTypeId::Ra256, "wrong").await.is_err());
    }

    // While blocked, even the correct password is rejected on both credential paths.
    assert!(
        try_login(SecurityTypeId::VeNCrypt, "correct-pw")
            .await
            .is_err(),
        "blocked IP must be rejected on VeNCrypt even with correct password"
    );
    assert!(
        try_login(SecurityTypeId::Ra256, "correct-pw")
            .await
            .is_err(),
        "blocked IP must be rejected on RA256 even with correct password"
    );

    // Wait for block_base (200ms) to expire; correct login must now succeed and reset failures.
    tokio::time::sleep(Duration::from_millis(250)).await;
    let ok = try_login(SecurityTypeId::VeNCrypt, "correct-pw")
        .await
        .expect("login succeeds after block expires");
    let _ = ok.input_tx.send(SessionInput::Disconnect);
    let _ = tokio::time::timeout(Duration::from_secs(2), ok.task).await;

    // Because success reset the counter, 4 fresh failures do not trigger a block.
    for _ in 0..4 {
        assert!(try_login(SecurityTypeId::Ra256, "wrong").await.is_err());
    }
    let ok2 = try_login(SecurityTypeId::Ra256, "correct-pw")
        .await
        .expect("counter was reset by prior success");
    let _ = ok2.input_tx.send(SessionInput::Disconnect);
    let _ = tokio::time::timeout(Duration::from_secs(2), ok2.task).await;

    srv.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn parallel_password_guesses_cannot_exceed_failure_threshold() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let auth = AuthConfig {
        enable_vencrypt_tls: false,
        enable_ra256: false,
        allow_unencrypted_vnc_auth: true,
        vnc_password: Some("secret88".into()),
        ..AuthConfig::default()
    };

    let srv = RfbServer::start_with_backends(
        ServerConfig {
            bind_addr: "127.0.0.1:0".to_owned(),
            auth,
            rsa_bits: 1024,
            max_pending_handshakes: 16,
            max_pending_per_ip: 16,
            auth_failure_threshold: 5,
            auth_block_base: Duration::from_secs(5),
            ..ServerConfig::default()
        },
        Box::new(SyntheticCapturer::new(64, 64)),
        Box::new(RecordingInputInjector::new()),
        Arc::new(StaticApprover::allow()),
    )
    .await
    .expect("start VncAuth server");

    // Open 8 connections in parallel and advance all of them to the VncAuth challenge before
    // any connection submits a guess.
    let barrier = Arc::new(tokio::sync::Barrier::new(8));
    let mut tasks = Vec::new();
    for _ in 0..8 {
        let addr = srv.local_addr;
        let b = Arc::clone(&barrier);
        tasks.push(tokio::spawn(async move {
            let mut tcp = tokio::net::TcpStream::connect(addr).await.expect("connect");
            let mut banner = [0u8; 12];
            tcp.read_exact(&mut banner).await.expect("banner");
            tcp.write_all(b"RFB 003.008\n").await.expect("ver");
            let count = tcp.read_u8().await.expect("sec count");
            let mut types = vec![0u8; usize::from(count)];
            tcp.read_exact(&mut types).await.expect("sec types");
            tcp.write_all(&[2u8]).await.expect("select VncAuth");
            let mut challenge = [0u8; 16];
            tcp.read_exact(&mut challenge).await.expect("challenge");

            // Release all 8 wrong guesses simultaneously.
            b.wait().await;
            tcp.write_all(&[0xFFu8; 16]).await.expect("wrong response");
            tcp.read_u32().await.expect("SecurityResult status")
        }));
    }

    let mut failed_status = 0usize;
    let mut blocked_status = 0usize;
    for task in tasks {
        match task.await.expect("join") {
            1 => failed_status += 1,
            2 => blocked_status += 1,
            other => panic!("unexpected SecurityResult status {other}"),
        }
    }
    assert_eq!(failed_status, 5, "at most 5 guesses may be evaluated");
    assert_eq!(
        blocked_status, 3,
        "remaining parallel guesses must be blocked"
    );

    srv.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn max_viewers_is_enforced_atomically_under_parallel_handshakes() {
    let (approver, mut approval_rx) =
        ChannelApprover::new(Duration::from_secs(5), ApprovalDecision::Deny);
    let mut auth = AuthConfig::default();
    auth.users
        .push(UserAccount::new("alice", "pw", Role::Admin));

    let srv = RfbServer::start_with_backends(
        ServerConfig {
            bind_addr: "127.0.0.1:0".to_owned(),
            auth,
            rsa_bits: 1024,
            max_viewers: 2,
            max_pending_handshakes: 16,
            max_pending_per_ip: 16,
            disconnect_others_on_non_shared: false,
            ..ServerConfig::default()
        },
        Box::new(SyntheticCapturer::new(64, 64)),
        Box::new(RecordingInputInjector::new()),
        approver,
    )
    .await
    .expect("start server");

    // Hold all 6 authenticated viewers at the approval barrier, then release them all at once.
    let release_task = tokio::spawn(async move {
        let mut held = Vec::new();
        for _ in 0..6 {
            if let Some(p) = approval_rx.recv().await {
                held.push(p);
            }
        }
        for p in held {
            let _ = p.respond.send(ApprovalDecision::Allow);
        }
    });

    let mut connects = Vec::new();
    for _ in 0..6 {
        let addr = srv.local_addr.to_string();
        connects.push(tokio::spawn(async move {
            let mut cfg = SessionConfig::new(addr);
            cfg.username = Some("alice".to_owned());
            cfg.password = Some(Zeroizing::new("pw".to_owned()));
            cfg.verifier = test_verifier();
            connect(cfg).await
        }));
    }

    let _ = release_task.await;
    let mut admitted = Vec::new();
    let mut rejected = 0usize;
    for task in connects {
        match task.await.expect("join") {
            Ok(handle) => admitted.push(handle),
            Err(_) => rejected += 1,
        }
    }
    assert_eq!(admitted.len(), 2, "must admit exactly max_viewers");
    assert_eq!(rejected, 4, "must reject excess parallel viewers");
    assert_eq!(srv.active_viewers.load(Ordering::SeqCst), 2);

    // Disconnecting admitted viewers releases their RAII ViewerGuard slots.
    for handle in admitted {
        let _ = handle.input_tx.send(SessionInput::Disconnect);
        let _ = tokio::time::timeout(Duration::from_secs(2), handle.task).await;
    }
    tokio::time::sleep(Duration::from_millis(80)).await;
    assert_eq!(srv.active_viewers.load(Ordering::SeqCst), 0);

    srv.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn username_server_rejects_password_only_x509_vnc_and_ra256_by_default() {
    let mut auth = AuthConfig {
        allow_x509_vnc: false,
        allow_unencrypted_vnc_auth: false,
        ..AuthConfig::default()
    };
    auth.users
        .push(UserAccount::new("alice", "12345678-long-pw", Role::Admin));

    let srv = RfbServer::start_with_backends(
        ServerConfig {
            bind_addr: "127.0.0.1:0".to_owned(),
            auth,
            rsa_bits: 1024,
            ..ServerConfig::default()
        },
        Box::new(SyntheticCapturer::new(64, 64)),
        Box::new(RecordingInputInjector::new()),
        Arc::new(StaticApprover::allow()),
    )
    .await
    .expect("start username server");

    // Password-only VeNCrypt client (no username, first 8 chars) must be rejected.
    let mut pw_only_tls = SessionConfig::new(srv.local_addr.to_string());
    pw_only_tls.password = Some(Zeroizing::new("12345678".to_owned()));
    pw_only_tls.verifier = test_verifier();
    pw_only_tls.security_policy = SecurityPolicy {
        explicit_order: Some(vec![SecurityTypeId::VeNCrypt]),
        ..SecurityPolicy::default()
    };
    assert!(
        connect(pw_only_tls).await.is_err(),
        "X509Vnc must not be offered by default for a username setup"
    );

    // Password-only RA256 client (no username) must also fail because server requires user+pass.
    let mut pw_only_ra2 = SessionConfig::new(srv.local_addr.to_string());
    pw_only_ra2.password = Some(Zeroizing::new("12345678-long-pw".to_owned()));
    pw_only_ra2.verifier = test_verifier();
    pw_only_ra2.security_policy = SecurityPolicy {
        explicit_order: Some(vec![SecurityTypeId::Ra256]),
        ..SecurityPolicy::default()
    };
    assert!(
        connect(pw_only_ra2).await.is_err(),
        "RA256 must not accept password-only login when a username account is configured"
    );

    // Account login with full password succeeds on both VeNCrypt X509Plain and RA256.
    for security in [SecurityTypeId::VeNCrypt, SecurityTypeId::Ra256] {
        let mut acct = SessionConfig::new(srv.local_addr.to_string());
        acct.username = Some("alice".to_owned());
        acct.password = Some(Zeroizing::new("12345678-long-pw".to_owned()));
        acct.verifier = test_verifier();
        acct.security_policy = SecurityPolicy {
            explicit_order: Some(vec![security]),
            ..SecurityPolicy::default()
        };
        let handle = connect(acct).await.expect("account login succeeds");
        let _ = handle.input_tx.send(SessionInput::Disconnect);
        let _ = tokio::time::timeout(Duration::from_secs(2), handle.task).await;
    }

    srv.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[allow(clippy::too_many_lines)]
async fn end_to_end_ultravnc_file_transfer_list_upload_download_and_delete() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let seed_file = tmp.path().join("seed.txt");
    std::fs::write(&seed_file, b"hello from server").expect("write seed");

    let mut auth = AuthConfig::default();
    auth.users
        .push(UserAccount::new("admin", "ft-pass-123", Role::Admin));
    let srv = RfbServer::start_with_backends(
        ServerConfig {
            bind_addr: "127.0.0.1:0".to_owned(),
            auth,
            rsa_bits: 1024,
            ..ServerConfig::default()
        },
        Box::new(SyntheticCapturer::new(64, 64)),
        Box::new(RecordingInputInjector::new()),
        Arc::new(StaticApprover::allow()),
    )
    .await
    .expect("start server");

    let mut cfg = SessionConfig::new(srv.local_addr.to_string());
    cfg.username = Some("admin".to_owned());
    cfg.password = Some(Zeroizing::new("ft-pass-123".to_owned()));
    cfg.verifier = test_verifier();
    let mut handle = connect(cfg).await.expect("connect");

    // 1. Wait for server to advertise FileTransferAccess(1).
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            match handle.event_rx.recv().await {
                Some(SessionEvent::FileTransferReceived {
                    op: FileTransferOp::FileTransferAccess,
                    param: 1,
                    ..
                }) => break,
                Some(_) => {}
                None => panic!("event stream closed before FileTransferAccess"),
            }
        }
    })
    .await
    .expect("FileTransferAccess timeout");

    // 2. List the temp directory.
    let dir_str = tmp.path().to_string_lossy().into_owned();
    let _ = handle.input_tx.send(SessionInput::SendFileTransfer {
        op: FileTransferOp::DirContentRequest,
        param: ft_param::R_DIR_CONTENT,
        size: 0,
        payload: dir_str.as_bytes().to_vec(),
    });
    let listed = tokio::time::timeout(Duration::from_secs(5), async {
        let mut names = Vec::new();
        loop {
            if let Some(SessionEvent::FileTransferReceived {
                op: FileTransferOp::DirPacket,
                payload,
                ..
            }) = handle.event_rx.recv().await
            {
                if payload.is_empty() {
                    break names;
                }
                if let Some(entry) = decode_win32_find_data(&payload) {
                    names.push(entry.name);
                }
            }
        }
    })
    .await
    .expect("DirPacket timeout");
    assert_eq!(listed, vec!["seed.txt"]);

    // 3. Upload a multi-chunk file (140 KiB).
    let upload_dest = tmp.path().join("uploaded.bin");
    let upload_data: Vec<u8> = (0..140_000usize)
        .map(|i| u8::try_from(i % 251).unwrap_or(0))
        .collect();
    let _ = handle.input_tx.send(SessionInput::SendFileTransfer {
        op: FileTransferOp::FileTransferOffer,
        param: 0,
        size: u32::try_from(upload_data.len()).unwrap_or(0),
        payload: upload_dest.to_string_lossy().as_bytes().to_vec(),
    });
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if let Some(SessionEvent::FileTransferReceived {
                op: FileTransferOp::FileAcceptHeader,
                size: 0,
                ..
            }) = handle.event_rx.recv().await
            {
                break;
            }
        }
    })
    .await
    .expect("FileAcceptHeader timeout");

    for chunk in upload_data.chunks(65_536) {
        let _ = handle.input_tx.send(SessionInput::SendFileTransfer {
            op: FileTransferOp::FilePacket,
            param: 0,
            size: 0,
            payload: chunk.to_vec(),
        });
    }
    let _ = handle.input_tx.send(SessionInput::SendFileTransfer {
        op: FileTransferOp::EndOfFile,
        param: 0,
        size: 0,
        payload: Vec::new(),
    });
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if let Some(SessionEvent::FileTransferReceived {
                op: FileTransferOp::EndOfFile,
                ..
            }) = handle.event_rx.recv().await
            {
                break;
            }
        }
    })
    .await
    .expect("upload EndOfFile confirmation timeout");
    assert_eq!(
        std::fs::read(&upload_dest).expect("read uploaded"),
        upload_data
    );

    // 4. Download the uploaded file back and verify byte-for-byte equality.
    let _ = handle.input_tx.send(SessionInput::SendFileTransfer {
        op: FileTransferOp::FileTransferRequest,
        param: 0,
        size: 0,
        payload: upload_dest.to_string_lossy().as_bytes().to_vec(),
    });
    let (hdr_size, downloaded) = tokio::time::timeout(Duration::from_secs(5), async {
        let mut expected = 0u32;
        let mut buf = Vec::new();
        loop {
            if let Some(SessionEvent::FileTransferReceived {
                op, size, payload, ..
            }) = handle.event_rx.recv().await
            {
                match op {
                    FileTransferOp::FileHeader => expected = size,
                    FileTransferOp::FilePacket => buf.extend_from_slice(&payload),
                    FileTransferOp::EndOfFile => break (expected, buf),
                    _ => {}
                }
            }
        }
    })
    .await
    .expect("download timeout");
    assert_eq!(hdr_size as usize, upload_data.len());
    assert_eq!(downloaded, upload_data);

    // 5. Delete the uploaded file.
    let _ = handle.input_tx.send(SessionInput::SendFileTransfer {
        op: FileTransferOp::Command,
        param: ft_param::C_FILE_DELETE,
        size: 0,
        payload: upload_dest.to_string_lossy().as_bytes().to_vec(),
    });
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if let Some(SessionEvent::FileTransferReceived {
                op: FileTransferOp::CommandReturn,
                param: ft_param::C_FILE_DELETE,
                size: 0,
                ..
            }) = handle.event_rx.recv().await
            {
                break;
            }
        }
    })
    .await
    .expect("delete CommandReturn timeout");
    assert!(!upload_dest.exists());

    let _ = handle.input_tx.send(SessionInput::Disconnect);
    let _ = tokio::time::timeout(Duration::from_secs(2), handle.task).await;
    srv.shutdown().await;
}

async fn serve(cfg: ServerConfig, screen: &FakeScreen, host: StaticApprover) -> ServerHandle {
    RfbServer::start_with_backends(
        ServerConfig {
            bind_addr: "127.0.0.1:0".to_owned(),
            rsa_bits: 1024,
            ..cfg
        },
        screen.capturer(),
        Box::new(RecordingInputInjector::new()),
        Arc::new(host),
    )
    .await
    .expect("start server")
}

fn password_only(srv: &ServerHandle, password: &str) -> SessionConfig {
    let mut cfg = SessionConfig::new(srv.local_addr.to_string());
    cfg.password = Some(Zeroizing::new(password.to_owned()));
    cfg.verifier = test_verifier();
    cfg
}

fn with_password(password: impl Into<Password>) -> AuthConfig {
    AuthConfig {
        vnc_password: Some(password.into()),
        ..AuthConfig::default()
    }
}

/// Waits for the first event that `pick` returns something for.
async fn wait_for<T>(handle: &mut SessionHandle, pick: impl Fn(SessionEvent) -> Option<T>) -> T {
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let event = handle.event_rx.recv().await.expect("session goes on");
            if let Some(found) = pick(event) {
                return found;
            }
        }
    })
    .await
    .expect("event arrives")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn hashed_password_logs_in_like_its_text() {
    let auth = with_password(Password::hash("a long password").expect("hash"));
    let cfg = ServerConfig {
        auth,
        ..ServerConfig::default()
    };
    let srv = serve(cfg, &FakeScreen::new(1, 64, 64), StaticApprover::allow()).await;

    for security in [SecurityTypeId::VeNCrypt, SecurityTypeId::Ra256] {
        for (password, right) in [("a long password", true), ("a long passw0rd", false)] {
            let mut cfg = password_only(&srv, password);
            cfg.security_policy.explicit_order = Some(vec![security]);
            let result = connect(cfg).await;
            assert_eq!(result.is_ok(), right, "{security:?} {password}");
            if let Ok(handle) = result {
                assert!(handle.info.encrypted);
            }
        }
    }
    // The first eight characters are not enough, unlike with classic VNC passwords.
    assert!(connect(password_only(&srv, "a long p")).await.is_err());
    srv.shutdown().await;
}

/// Whether the server allows file transfer.
async fn may_transfer_files(handle: &mut SessionHandle) -> bool {
    let access = async {
        while let Some(event) = handle.event_rx.recv().await {
            if let SessionEvent::FileTransferReceived {
                op: FileTransferOp::FileTransferAccess,
                param,
                ..
            } = event
            {
                return param == 1;
            }
        }
        false
    };
    tokio::time::timeout(Duration::from_secs(2), access)
        .await
        .unwrap_or(false)
}

/// Names in the remote folder `path`, or `None` if the server does not answer.
async fn list_files(handle: &mut SessionHandle, path: &str) -> Option<Vec<String>> {
    let _ = handle.input_tx.send(SessionInput::SendFileTransfer {
        op: FileTransferOp::DirContentRequest,
        param: ft_param::R_DIR_CONTENT,
        size: 0,
        payload: path.as_bytes().to_vec(),
    });
    tokio::time::timeout(Duration::from_secs(1), async {
        let mut names = Vec::new();
        loop {
            match handle.event_rx.recv().await? {
                SessionEvent::FileTransferReceived {
                    op: FileTransferOp::DirPacket,
                    payload,
                    ..
                } if payload.is_empty() => return Some(names),
                SessionEvent::FileTransferReceived {
                    op: FileTransferOp::DirPacket,
                    payload,
                    ..
                } => names.extend(decode_win32_find_data(&payload).map(|entry| entry.name)),
                _ => {}
            }
        }
    })
    .await
    .ok()
    .flatten()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn viewers_only_reach_the_shared_folder() {
    let temp = tempfile::tempdir().expect("tempdir");
    let shared = temp.path().join("shared");
    std::fs::create_dir(&shared).expect("folder");
    std::fs::write(shared.join("inside"), "").expect("file");
    std::fs::write(temp.path().join("outside"), "").expect("file");
    let parent = temp.path().to_string_lossy().into_owned();
    let config = |files| ServerConfig {
        auth: with_password("password"),
        files,
        ..ServerConfig::default()
    };

    let screen = FakeScreen::new(1, 64, 64);
    let folder = config(SharedFiles::Folder(shared.clone()));
    let srv = serve(folder, &screen, StaticApprover::allow()).await;
    let mut viewer = connect(password_only(&srv, "password"))
        .await
        .expect("viewer");
    assert!(may_transfer_files(&mut viewer).await);
    let names = list_files(&mut viewer, "/").await;
    assert_eq!(names, Some(vec!["inside".to_owned()]));
    for path in ["/..", "../", parent.as_str()] {
        let names = list_files(&mut viewer, path).await;
        assert_eq!(names, Some(Vec::new()), "{path}");
    }
    srv.shutdown().await;

    let srv = serve(config(SharedFiles::Off), &screen, StaticApprover::allow()).await;
    let mut viewer = connect(password_only(&srv, "password"))
        .await
        .expect("viewer");
    assert!(!may_transfer_files(&mut viewer).await);
    srv.shutdown().await;

    let missing = config(SharedFiles::Folder(temp.path().join("missing")));
    let result = RfbServer::start_with_backends(
        missing,
        Box::new(SyntheticCapturer::new(64, 64)),
        Box::new(RecordingInputInjector::new()),
        Arc::new(StaticApprover::allow()),
    )
    .await;
    assert!(matches!(result, Err(ServerError::Config(_))));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn idle_viewers_are_disconnected_and_active_ones_stay() {
    let cfg = ServerConfig {
        auth: with_password("password"),
        idle_timeout: Some(Duration::from_millis(1500)),
        ..ServerConfig::default()
    };
    let srv = serve(cfg, &FakeScreen::new(1, 64, 64), StaticApprover::allow()).await;
    let active = connect(password_only(&srv, "password"))
        .await
        .expect("active");
    let idle = connect(password_only(&srv, "password"))
        .await
        .expect("idle");

    let mut idle_task = idle.task;
    let ended = tokio::time::timeout(Duration::from_secs(8), async {
        let mut x = 0;
        loop {
            x = (x + 1) % 60;
            let _ = active.input_tx.send(SessionInput::PointerEvent {
                button_mask: 0,
                x,
                y: 5,
            });
            tokio::select! {
                _ = &mut idle_task => return,
                () = tokio::time::sleep(Duration::from_millis(200)) => {}
            }
        }
    })
    .await;
    assert!(ended.is_ok(), "the idle viewer is still connected");
    assert!(!active.task.is_finished(), "the active viewer was closed");
    srv.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn host_connects_to_a_waiting_viewer_without_approving_it() {
    let cfg = ServerConfig {
        auth: with_password("password"),
        ..ServerConfig::default()
    };
    // The host would refuse everyone who connects by themselves.
    let mut srv = serve(cfg, &FakeScreen::new(1, 64, 64), StaticApprover::deny()).await;
    assert!(connect(password_only(&srv, "password")).await.is_err());

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let target = listener.local_addr().expect("address").to_string();
    for (password, right) in [("wrong", false), ("password", true)] {
        srv.connect_to_viewer(&target);
        let (stream, _) = listener.accept().await.expect("server connects");
        let stream = BoxedStream::new(stream, "server");
        let result = rfb_client::connect_with_stream(stream, password_only(&srv, password)).await;
        assert_eq!(result.is_ok(), right, "{password}");
    }

    drop(listener);
    srv.connect_to_viewer(&target);
    let failed = tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            let event = srv.events_rx.recv().await.expect("server runs");
            if let ServerEvent::ReverseFailed { target, .. } = event {
                return target;
            }
        }
    })
    .await
    .expect("failure is reported");
    assert_eq!(failed, target);
    srv.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn viewers_learn_where_each_monitor_is() {
    let monitors = [Rect::new(0, 0, 100, 80), Rect::new(100, 0, 60, 40)];
    let screen = FakeScreen::new(1, 160, 80);
    screen.arrange(&monitors);
    let cfg = ServerConfig {
        auth: with_password("password"),
        ..ServerConfig::default()
    };
    let srv = serve(cfg, &screen, StaticApprover::allow()).await;
    let mut viewer = connect(password_only(&srv, "password"))
        .await
        .expect("viewer");

    let layout = |event| match event {
        SessionEvent::ExtendedDesktopResized { screens, .. } => Some(
            screens
                .iter()
                .map(|s| Rect::new(s.x, s.y, s.width, s.height))
                .collect::<Vec<_>>(),
        ),
        _ => None,
    };
    assert_eq!(wait_for(&mut viewer, layout).await, monitors);

    // The second monitor moves below the first one.
    let moved = [Rect::new(0, 0, 100, 80), Rect::new(0, 80, 60, 40)];
    screen.arrange(&moved);
    screen.show(2, 100, 120);
    assert_eq!(wait_for(&mut viewer, layout).await, moved);
    srv.shutdown().await;
}

/// Where [`watch_video`] plays, with a position and size that are not multiples of 16.
const PLAYER: Rect = Rect::new(67, 41, 650, 370);

/// Plays a video on the screen of a server until `seen` and for some more pictures, and returns
/// whether that happened. Checks that the last picture arrives with sharp pixels.
async fn watch_video(
    video: VideoEncoding,
    decoder: OpenVideoDecoder,
    seen: impl Fn(&SessionEvent) -> bool,
) -> bool {
    // An odd size, like some windows of virtual machines.
    let screen = FakeScreen::new(3, 801, 601);
    // Few colours, so that sharp pixels are sent without loss.
    screen.paint(Rect::new(0, 0, 801, 601), |_, _| [20, 30, 40, 255]);
    let config = ServerConfig {
        auth: with_password("s3cr3t!"),
        video,
        ..ServerConfig::default()
    };
    let srv = serve(config, &screen, StaticApprover::allow()).await;
    let mut cfg = password_only(&srv, "s3cr3t!");
    cfg.video_decoder = Some(decoder);
    let mut handle = connect(cfg).await.expect("connect");

    let mut left = None;
    for step in 0..600u16 {
        screen.paint(PLAYER, |x, y| {
            let [low, _] = (x + y + step * 5).to_le_bytes();
            [low, 128, 255 - low, 255]
        });
        tokio::time::sleep(Duration::from_millis(30)).await;
        while let Ok(event) = handle.event_rx.try_recv() {
            if let SessionEvent::Closed { reason, detail } = event {
                panic!("session closed, {reason:?} {detail:?}");
            }
            if left.is_none() && seen(&event) {
                left = Some(40);
            }
        }
        match &mut left {
            Some(0) => break,
            Some(left) => *left -= 1,
            None => {}
        }
    }

    // Videos have only one colour for four pixels, so these stripes would become purple.
    let stripes = |x: u16, _| {
        if x.is_multiple_of(2) {
            [255, 0, 0, 255]
        } else {
            [0, 0, 255, 255]
        }
    };
    screen.paint(PLAYER, stripes);
    let is_sharp = |handle: &SessionHandle| {
        (0..PLAYER.height).step_by(7).all(|y| {
            (0..PLAYER.width).all(|x| {
                handle.framebuffer.pixel_at(PLAYER.x + x, PLAYER.y + y) == Some(stripes(x, y))
            })
        })
    };
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    while !is_sharp(&handle) {
        assert!(
            tokio::time::Instant::now() < deadline,
            "picture stays blurred"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    srv.shutdown().await;
    left.is_some()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn videos_are_sent_as_h264_and_become_sharp_when_they_stop() {
    for (video, kind) in [
        (VideoEncoding::Hardware, EncoderKind::Hardware),
        (VideoEncoding::Software, EncoderKind::Software),
    ] {
        let encoder = VideoEncoder::start(EncoderSettings {
            width: 640,
            height: 360,
            bitrate: 2_000_000,
            kind,
        });
        let opened = encoder.and_then(|mut e| e.wait_until_ready(Duration::from_secs(20)));
        let (Ok(name), Some(decoder)) = (opened, system_video_decoder()) else {
            eprintln!("skipped, this computer has no {kind:?} encoder");
            continue;
        };
        let used = watch_video(video, decoder, |event| {
            matches!(event, SessionEvent::StatsUpdated(stats)
                if stats.last_encoding == Some(Encoding::OpenH264))
        });
        assert!(used.await, "{name} was not used");
    }
}

/// The same way servers and viewers without H.264 work, and everything on Linux.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn viewers_go_on_without_a_broken_h264_decoder() {
    let opened = Arc::new(AtomicUsize::new(0));
    let count = Arc::clone(&opened);
    let broken: OpenVideoDecoder = Arc::new(move || {
        count.fetch_add(1, Ordering::Relaxed);
        Err("driver problem".to_owned())
    });
    let tried = watch_video(VideoEncoding::Software, broken, |_| {
        opened.load(Ordering::Relaxed) > 0
    });
    if tried.await {
        assert_eq!(opened.load(Ordering::Relaxed), 1, "H.264 was used again");
    }
}
