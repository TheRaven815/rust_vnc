//! End-to-end integration tests wiring real `rfb-client` <-> real `rfb-server` (`P6.1`–`P6.8`).
#![allow(clippy::expect_used, clippy::too_many_lines)]

use std::sync::Arc;
use std::time::Duration;

use rfb_client::{SessionConfig, SessionEvent, SessionInput, connect, connect_with_stream};
use rfb_core::{Encoding, EncodingId, Rect, SecurityTypeId, TextChatPayload};
use rfb_crypto::{
    InMemoryTrustStore, SecVerifier, SecurityPolicy, TrustDecision, VerificationCallback,
    VerificationPrompt,
};
use rfb_server::{
    ApprovalDecision, AuthConfig, ChannelApprover, CloudInboundConfig, InboundCloudAgent,
    PrivacyConfig, RecordedInput, RecordingInputInjector, RelayControlMessage, RfbServer, Role,
    ServerConfig, ServerEvent, StaticApprover, SyntheticCapturer, UserAccount, read_relay_control,
    write_relay_control,
};
use rfb_transport::BoxedStream;
use tokio_util::sync::CancellationToken;
use zeroize::Zeroizing;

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
        desktop_name: "RustVNC-P6-TLS".to_owned(),
        auth,
        privacy: PrivacyConfig {
            blank_screen: true,
            lock_local_input: true,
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
    assert_eq!(handle.info.desktop_name, "RustVNC-P6-TLS");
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
        .await
        .expect("send pointer");
    handle
        .input_tx
        .send(SessionInput::KeyEvent {
            down: true,
            keysym: 0x0041,
        })
        .await
        .expect("send key");
    handle
        .input_tx
        .send(SessionInput::SendChat(TextChatPayload::Text(
            "hello host".to_owned(),
        )))
        .await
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
    let _ = handle.input_tx.send(SessionInput::Disconnect).await;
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
    let _ = handle
        .input_tx
        .send(SessionInput::PointerEvent {
            button_mask: 1,
            x: 10,
            y: 10,
        })
        .await;
    let _ = handle
        .input_tx
        .send(SessionInput::KeyEvent {
            down: true,
            keysym: 0x0061,
        })
        .await;
    tokio::time::sleep(Duration::from_millis(80)).await;
    assert!(
        injector.snapshot().is_empty(),
        "ViewOnly viewer must not inject any host input"
    );

    let _ = handle.input_tx.send(SessionInput::Disconnect).await;
    let _ = tokio::time::timeout(Duration::from_secs(2), handle.task).await;
    srv.shutdown().await;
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

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cloud_inbound_code_connect_bridges_e2ee_rfb_session() {
    let mut auth = AuthConfig::default();
    auth.users
        .push(UserAccount::new("helper", "assist123", Role::Standard));

    let cfg = ServerConfig {
        bind_addr: "127.0.0.1:0".to_owned(),
        desktop_name: "CodeConnect-Host".to_owned(),
        auth,
        rsa_bits: 1024,
        ..ServerConfig::default()
    };

    let srv = RfbServer::start_with_backends(
        cfg,
        Box::new(SyntheticCapturer::new(128, 96)),
        Box::new(RecordingInputInjector::new()),
        Arc::new(StaticApprover::allow()),
    )
    .await
    .expect("start server");

    let ticket = srv
        .code_connect
        .mint("host-device-01", Duration::from_secs(60));
    let agent = InboundCloudAgent::new(
        CloudInboundConfig {
            device_id: "host-device-01".to_owned(),
            friendly_name: "CodeConnect-Host".to_owned(),
            ..CloudInboundConfig::default()
        },
        Arc::clone(&srv.code_connect),
    );

    // Simulate an in-memory cloud relay duplex: host <-> relay <-> viewer.
    let (host_side, mut relay_side) = tokio::io::duplex(64 * 1024);
    let cancel = CancellationToken::new();
    let code_for_host = ticket.display_code.clone();
    let code_for_relay = ticket.display_code.clone();

    let host_negotiate = tokio::spawn(async move {
        agent
            .negotiate_relay_stream(
                BoxedStream::new(host_side, "cloud-relay"),
                Some(code_for_host),
                cancel,
            )
            .await
    });

    // Relay reads RegisterHost, replies RelayAck + BeginRfbBridge with the 9-digit code.
    let reg = read_relay_control(&mut relay_side)
        .await
        .expect("read RegisterHost");
    assert!(matches!(reg, RelayControlMessage::RegisterHost { .. }));
    write_relay_control(
        &mut relay_side,
        &RelayControlMessage::RelayAck {
            accepted: true,
            note: None,
        },
    )
    .await
    .expect("send RelayAck");
    write_relay_control(
        &mut relay_side,
        &RelayControlMessage::BeginRfbBridge {
            relay_session_id: "relay-sess-99".to_owned(),
            presented_code: Some(code_for_relay),
        },
    )
    .await
    .expect("send BeginRfbBridge");

    let (bridged_stream, relay_sess_id) = host_negotiate
        .await
        .expect("join")
        .expect("negotiate ok")
        .expect("bridged");
    assert_eq!(relay_sess_id, "relay-sess-99");

    // Hand the relayed stream directly to `RfbServer`, while `rfb-client` connects from the other end!
    srv.accept_relayed_stream(bridged_stream, format!("cloud:{relay_sess_id}"));

    let mut cli_cfg = SessionConfig::new("cloud-relay:5900");
    cli_cfg.username = Some("helper".to_owned());
    cli_cfg.password = Some(Zeroizing::new("assist123".to_owned()));
    cli_cfg.verifier = test_verifier();

    let handle = connect_with_stream(BoxedStream::new(relay_side, "viewer-relay"), cli_cfg)
        .await
        .expect("viewer connects through Code Connect relay");
    assert!(handle.info.encrypted);
    assert_eq!(handle.info.desktop_name, "CodeConnect-Host");

    let _ = handle.input_tx.send(SessionInput::Disconnect).await;
    let _ = tokio::time::timeout(Duration::from_secs(2), handle.task).await;
    srv.shutdown().await;
}

#[cfg(windows)]
#[test]
fn windows_default_capturer_initializes_and_enumerates_monitors() {
    let cap = rfb_server::create_default_capturer().expect("Windows capturer should initialize");
    let (w, h) = cap.dimensions();
    assert!(w > 0 && h > 0);
    assert!(!cap.monitors().is_empty());
}
