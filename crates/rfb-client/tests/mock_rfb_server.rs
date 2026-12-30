//! Offline `tokio::io::duplex` mock RFB 3.8 server harness for deterministic CI testing.
//!
//! Exercises full end-to-end `rfb_client::connect_with_stream` sessions including:
//! - RFB 3.8 `None` and `VncAuth` handshakes
//! - `SetPixelFormat`, `SetEncodings` (1-byte padding), and `FramebufferUpdateRequest`
//! - `Raw` + `Hextile` framebuffer decoding into `SharedFramebuffer`
//! - `KeyEvent` and `PointerEvent` transmission and clean `Disconnect`

use bytes::BytesMut;
use rfb_client::{SessionConfig, SessionEvent, SessionInput, connect, connect_with_stream};
use rfb_core::{
    ClientMessage, CloseReason, Encoding, EncodingId, PixelFormat, Rect, RectHeader, RfbError,
    SecurityTypeId, ServerMessage, pointer_buttons,
};
use rfb_crypto::{EncryptionLevel, SecTypeVncAuth, SecurityPolicy};
use rfb_transport::BoxedStream;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream};
use zeroize::Zeroizing;

const RFB_38_BANNER: &[u8; 12] = b"RFB 003.008\n";

/// Reads a single `ClientMessage` from the mock server's duplex stream.
#[allow(clippy::too_many_lines)]
async fn read_client_msg<S: AsyncRead + Unpin>(stream: &mut S) -> std::io::Result<ClientMessage> {
    let msg_type = stream.read_u8().await?;
    let mut raw = BytesMut::new();
    raw.extend_from_slice(&[msg_type]);
    match msg_type {
        0 => {
            let mut rest = [0u8; 19];
            stream.read_exact(&mut rest).await?;
            raw.extend_from_slice(&rest);
        }
        2 => {
            let mut hdr = [0u8; 3];
            stream.read_exact(&mut hdr).await?;
            raw.extend_from_slice(&hdr);
            let count = usize::from(u16::from_be_bytes([hdr[1], hdr[2]]));
            let mut body = vec![0u8; count * 4];
            stream.read_exact(&mut body).await?;
            raw.extend_from_slice(&body);
        }
        3 | 150 => {
            let mut rest = [0u8; 9];
            stream.read_exact(&mut rest).await?;
            raw.extend_from_slice(&rest);
        }
        4 => {
            let mut rest = [0u8; 7];
            stream.read_exact(&mut rest).await?;
            raw.extend_from_slice(&rest);
        }
        5 => {
            let mut rest = [0u8; 5];
            stream.read_exact(&mut rest).await?;
            raw.extend_from_slice(&rest);
            if (rest[0] & pointer_buttons::EXTENDED_FLAG) != 0 {
                let ext = stream.read_u8().await?;
                raw.extend_from_slice(&[ext]);
            }
        }
        6 => {
            let mut hdr = [0u8; 7];
            stream.read_exact(&mut hdr).await?;
            raw.extend_from_slice(&hdr);
            let signed_len = i32::from_be_bytes([hdr[3], hdr[4], hdr[5], hdr[6]]);
            let body_len =
                usize::try_from(signed_len.unsigned_abs()).map_err(std::io::Error::other)?;
            let mut body = vec![0u8; body_len];
            stream.read_exact(&mut body).await?;
            raw.extend_from_slice(&body);
        }
        7 => {
            let mut hdr = [0u8; 11];
            stream.read_exact(&mut hdr).await?;
            raw.extend_from_slice(&hdr);
            let len = usize::try_from(u32::from_be_bytes([hdr[7], hdr[8], hdr[9], hdr[10]]))
                .map_err(std::io::Error::other)?;
            let mut body = vec![0u8; len];
            stream.read_exact(&mut body).await?;
            raw.extend_from_slice(&body);
        }
        11 => {
            let mut hdr = [0u8; 7];
            stream.read_exact(&mut hdr).await?;
            raw.extend_from_slice(&hdr);
            let len = u32::from_be_bytes([hdr[3], hdr[4], hdr[5], hdr[6]]);
            if len < 0xFFFF_FFFD {
                let mut body = vec![0u8; usize::try_from(len).map_err(std::io::Error::other)?];
                stream.read_exact(&mut body).await?;
                raw.extend_from_slice(&body);
            }
        }
        248 => {
            let mut hdr = [0u8; 8];
            stream.read_exact(&mut hdr).await?;
            raw.extend_from_slice(&hdr);
            let plen = usize::from(hdr[7]);
            let mut payload = vec![0u8; plen];
            stream.read_exact(&mut payload).await?;
            raw.extend_from_slice(&payload);
        }
        250 => {
            let mut rest = [0u8; 3];
            stream.read_exact(&mut rest).await?;
            raw.extend_from_slice(&rest);
        }
        251 => {
            let mut hdr = [0u8; 7];
            stream.read_exact(&mut hdr).await?;
            raw.extend_from_slice(&hdr);
            let screens = usize::from(hdr[5]);
            let mut body = vec![0u8; screens * 16];
            stream.read_exact(&mut body).await?;
            raw.extend_from_slice(&body);
        }
        255 => {
            let submsg = stream.read_u8().await?;
            raw.extend_from_slice(&[submsg]);
            if submsg == 0 {
                let mut rest = [0u8; 10];
                stream.read_exact(&mut rest).await?;
                raw.extend_from_slice(&rest);
            } else if submsg == 1 {
                let mut op_bytes = [0u8; 2];
                stream.read_exact(&mut op_bytes).await?;
                raw.extend_from_slice(&op_bytes);
                let op = u16::from_be_bytes(op_bytes);
                if op == 2 {
                    let mut fmt = [0u8; 6];
                    stream.read_exact(&mut fmt).await?;
                    raw.extend_from_slice(&fmt);
                }
            }
        }
        other => {
            return Err(std::io::Error::other(format!(
                "unexpected mock client message type {other}"
            )));
        }
    }
    ClientMessage::decode_with_extended_pointer(&mut raw.freeze(), true)
        .map_err(|e| std::io::Error::other(e.to_string()))
}

async fn run_mock_rfb38_server(
    mut stream: DuplexStream,
    vnc_password: Option<&'static str>,
) -> std::io::Result<(Vec<ClientMessage>,)> {
    // 1. ProtocolVersion handshake
    stream.write_all(RFB_38_BANNER).await?;
    let mut client_banner = [0u8; 12];
    stream.read_exact(&mut client_banner).await?;
    assert_eq!(&client_banner, RFB_38_BANNER);

    // 2. Security handshake
    if let Some(pw) = vnc_password {
        stream.write_all(&[1u8, 2u8]).await?; // VncAuth (2)
        let mut chosen = [0u8; 1];
        stream.read_exact(&mut chosen).await?;
        assert_eq!(chosen[0], 2);

        let challenge = [0x5Au8; 16];
        stream.write_all(&challenge).await?;
        let mut response = [0u8; 16];
        stream.read_exact(&mut response).await?;
        let expected = SecTypeVncAuth::compute_response(pw.as_bytes(), &challenge);
        assert_eq!(response, expected);
    } else {
        stream.write_all(&[1u8, 1u8]).await?; // None (1)
        let mut chosen = [0u8; 1];
        stream.read_exact(&mut chosen).await?;
        assert_eq!(chosen[0], 1);
    }

    // 3. SecurityResult: 0 = OK
    stream.write_all(&0u32.to_be_bytes()).await?;

    // 4. ClientInit
    let mut shared = [0u8; 1];
    stream.read_exact(&mut shared).await?;

    // 5. ServerInit: 4x4 RGBA8888 named "MockRFB"
    let name = b"MockRFB";
    let mut server_init = BytesMut::new();
    server_init.extend_from_slice(&4u16.to_be_bytes());
    server_init.extend_from_slice(&4u16.to_be_bytes());
    PixelFormat::rgba8888().encode(&mut server_init);
    let name_len = u32::try_from(name.len()).map_err(std::io::Error::other)?;
    server_init.extend_from_slice(&name_len.to_be_bytes());
    server_init.extend_from_slice(name);
    stream.write_all(&server_init).await?;
    stream.flush().await?;

    // 6. Expect SetPixelFormat, SetEncodings, initial non-incremental FramebufferUpdateRequest
    let mut received = Vec::new();
    for _ in 0..3 {
        received.push(read_client_msg(&mut stream).await?);
    }

    // 7. Send FramebufferUpdate with 1 Hextile rectangle + 1 Cursor (-239) + 1 PointerPos (-232)
    let mut update = BytesMut::new();
    ServerMessage::FramebufferUpdate {
        number_of_rectangles: 3,
    }
    .encode(&mut update)
    .map_err(|e| std::io::Error::other(e.to_string()))?;
    RectHeader {
        rect: Rect::new(0, 0, 4, 4),
        encoding: EncodingId::Encoding(Encoding::Hextile),
    }
    .encode(&mut update);
    // Hextile single tile (4x4): BG + FG + AnySubrects
    update.extend_from_slice(&[0x02 | 0x04 | 0x08]);
    update.extend_from_slice(&[0, 0, 255, 0]); // bg blue
    update.extend_from_slice(&[255, 0, 0, 0]); // fg red
    update.extend_from_slice(&[1, (1 << 4) | 1, 0]); // 1 subrect at (1,1) size 1x1
    // Rich Cursor (-239): 1x1 white opaque cursor with hotspot (0, 0)
    RectHeader {
        rect: Rect::new(0, 0, 1, 1),
        encoding: EncodingId::Pseudo(rfb_core::PseudoEncoding::Cursor),
    }
    .encode(&mut update);
    update.extend_from_slice(&[255, 255, 255, 0]); // 1 RGBA pixel
    update.extend_from_slice(&[0x80]); // bitmask bit 7 = opaque
    // PointerPos (-232): remote pointer at (2, 1)
    RectHeader {
        rect: Rect::new(2, 1, 0, 0),
        encoding: EncodingId::Pseudo(rfb_core::PseudoEncoding::PointerPos),
    }
    .encode(&mut update);
    stream.write_all(&update).await?;
    stream.flush().await?;

    // 8. Expect incremental update request + KeyEvent + PointerEvent
    for _ in 0..3 {
        received.push(read_client_msg(&mut stream).await?);
    }

    Ok((received,))
}

#[tokio::test]
async fn full_rfb38_session_vncauth_hextile_and_input_over_duplex() -> Result<(), RfbError> {
    let (client_io, server_io) = tokio::io::duplex(8192);
    let server_task = tokio::spawn(run_mock_rfb38_server(server_io, Some("testpass")));

    let mut cfg = SessionConfig::new("mock:5900");
    cfg.password = Some(Zeroizing::new("testpass".to_owned()));

    let mut handle = connect_with_stream(BoxedStream::new(client_io, "duplex"), cfg).await?;
    assert_eq!(handle.info.desktop_name, "MockRFB");
    assert_eq!((handle.info.width, handle.info.height), (4, 4));
    assert_eq!(handle.info.security_type, SecurityTypeId::VncAuth);

    // Expect Connected, CursorShapeUpdated, CursorPositionUpdated, then FrameUpdated
    let ev1 = handle.event_rx.recv().await;
    assert!(matches!(ev1, Some(SessionEvent::Connected(_))));
    let ev2 = handle.event_rx.recv().await;
    assert!(matches!(
        ev2,
        Some(SessionEvent::CursorShapeUpdated(ref s))
            if s.width == 1 && s.height == 1 && s.rgba_premultiplied == [255, 255, 255, 255]
    ));
    let ev3 = handle.event_rx.recv().await;
    assert_eq!(
        ev3,
        Some(SessionEvent::CursorPositionUpdated { x: 2, y: 1 })
    );
    let ev4 = handle.event_rx.recv().await;
    assert_eq!(ev4, Some(SessionEvent::FrameUpdated { rect_count: 1 }));

    // Verify decoded Hextile pixels in SharedFramebuffer
    assert_eq!(handle.framebuffer.pixel_at(0, 0), Some([0, 0, 255, 255]));
    assert_eq!(handle.framebuffer.pixel_at(1, 1), Some([255, 0, 0, 255]));

    // Send Turkish 'ğ' KeyEvent and Left-click PointerEvent
    let _ = handle.input_tx.send(SessionInput::KeyEvent {
        down: true,
        keysym: 0x0100_011F,
    });
    let _ = handle.input_tx.send(SessionInput::PointerEvent {
        button_mask: pointer_buttons::LEFT,
        x: 2,
        y: 3,
    });

    let (received,) = server_task
        .await
        .map_err(|e| RfbError::ProtocolViolation(e.to_string()))??;
    assert!(received.iter().any(|m| matches!(
        m,
        ClientMessage::KeyEvent {
            down: true,
            key: 0x0100_011F
        }
    )));
    assert!(received.iter().any(|m| matches!(
        m,
        ClientMessage::PointerEvent {
            button_mask: 1,
            x: 2,
            y: 3
        }
    )));

    let _ = handle.input_tx.send(SessionInput::Disconnect);
    let reason = handle
        .task
        .await
        .map_err(|e| RfbError::ProtocolViolation(e.to_string()))?;
    assert!(matches!(
        reason,
        CloseReason::UserDisconnect | CloseReason::RemoteDisconnect
    ));
    Ok(())
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn mock_rfb38_ra256_encrypted_session_with_sqlite_tofu() -> Result<(), RfbError> {
    use std::sync::Arc;

    use rfb_client::SqliteTrustStore;
    use rfb_config::AppStore;
    use rfb_crypto::ra2::{encode_rsa_public_key_wire, read_rsa_public_key_wire};
    use rfb_crypto::{
        AesEaxStream, AutoTofuCallback, EncryptionLevel, RA2_SUBTYPE_USER_PASS, Ra2Variant,
        SecVerifier, SecurityPolicy,
    };
    use rfb_transport::BufferedStream;
    use rsa::{Pkcs1v15Encrypt, PrivateKey, PublicKey};

    let mut rng = rand::rng();
    let srv_priv =
        PrivateKey::new(&mut rng, 1024).map_err(|e| RfbError::ProtocolViolation(e.to_string()))?;
    let srv_pub_wire = encode_rsa_public_key_wire(&PublicKey::from(&srv_priv))?;

    let (client_io, server_io) = tokio::io::duplex(64 * 1024);
    let srv_pub_wire_clone = srv_pub_wire.clone();

    let server_task = tokio::spawn(async move {
        let mut s = BufferedStream::new(BoxedStream::new(server_io, "srv"));
        // 1. Version
        s.write_and_flush(RFB_38_BANNER).await?;
        let mut cli_ver = [0u8; 12];
        s.read_exact(&mut cli_ver).await?;
        assert_eq!(&cli_ver, RFB_38_BANNER);

        // 2. Offer [Ra256 (129), Ra2 (5), VncAuth (2)] — matching RealVNC Server!
        s.write_and_flush(&[3u8, 129u8, 5u8, 2u8]).await?;
        let chosen = s.read_u8().await?;
        assert_eq!(chosen, 129); // Client prefers RA256 over RA2 and VncAuth!

        // 3. RA256 RSA exchange
        s.write_and_flush(&srv_pub_wire_clone).await?;
        let (cli_pub, cli_pub_wire) = read_rsa_public_key_wire(&mut s).await?;
        let server_random = [0x33u8; 32];
        let enc_srv = {
            let mut r = rand::rng();
            cli_pub
                .encrypt(&mut r, Pkcs1v15Encrypt, &server_random)
                .map_err(|e| RfbError::ProtocolViolation(e.to_string()))?
        };
        let mut rnd_msg = Vec::with_capacity(2 + enc_srv.len());
        rnd_msg.extend_from_slice(&u16::try_from(enc_srv.len()).unwrap_or(0).to_be_bytes());
        rnd_msg.extend_from_slice(&enc_srv);
        s.write_and_flush(&rnd_msg).await?;

        let cli_rnd_len = usize::from(s.read_u16_be().await?);
        let enc_cli = s.read_vec_bounded(cli_rnd_len, 1024, "test").await?;
        let client_random = srv_priv
            .decrypt(Pkcs1v15Encrypt, &enc_cli)
            .map_err(|e| RfbError::ProtocolViolation(e.to_string()))?;

        // 4. Upgrade server to AES-256-EAX
        let (client_key, server_key) =
            Ra2Variant::Ra256.derive_session_keys(&server_random, &client_random);
        let raw = s.into_inner_flushed().await?;
        let mut eax = AesEaxStream::new(raw, &client_key, &server_key)?;

        // ServerHash / ClientHash
        let srv_hash = Ra2Variant::Ra256.hash_parts(&[&srv_pub_wire_clone, &cli_pub_wire]);
        eax.write_all(&srv_hash).await?;
        eax.flush().await?;
        let mut got_cli_hash = [0u8; 32];
        eax.read_exact(&mut got_cli_hash).await?;

        // Subtype = 1 (RA2UserPass), read credentials
        eax.write_all(&[RA2_SUBTYPE_USER_PASS]).await?;
        eax.flush().await?;
        let ulen = usize::from(eax.read_u8().await?);
        let mut user = vec![0u8; ulen];
        eax.read_exact(&mut user).await?;
        let plen = usize::from(eax.read_u8().await?);
        let mut pass = vec![0u8; plen];
        eax.read_exact(&mut pass).await?;
        assert_eq!(&user, b"testuser");
        assert_eq!(&pass, b"test-password");

        // SecurityResult OK + ClientInit + ServerInit over AES-256-EAX
        eax.write_all(&0u32.to_be_bytes()).await?;
        eax.flush().await?;
        let mut shared = [0u8; 1];
        eax.read_exact(&mut shared).await?;

        let name = b"EncryptedDesktop";
        let mut init = BytesMut::new();
        init.extend_from_slice(&4u16.to_be_bytes());
        init.extend_from_slice(&4u16.to_be_bytes());
        PixelFormat::rgba8888().encode(&mut init);
        init.extend_from_slice(&u32::try_from(name.len()).unwrap_or(0).to_be_bytes());
        init.extend_from_slice(name);
        eax.write_all(&init).await?;
        eax.flush().await?;

        // Drain initial SetPixelFormat (20B) + SetEncodings + FramebufferUpdateRequest
        let mut sink = [0u8; 64];
        let _ = eax.read(&mut sink).await?;
        Ok::<(), RfbError>(())
    });

    let store = Arc::new(
        AppStore::open_in_memory().map_err(|e| RfbError::ProtocolViolation(e.to_string()))?,
    );
    let mut cfg = SessionConfig::new("192.0.2.10:5900");
    cfg.username = Some("testuser".to_owned());
    cfg.password = Some(Zeroizing::new("test-password".to_owned()));
    cfg.security_policy = SecurityPolicy::new(EncryptionLevel::AlwaysMaximum);
    cfg.verifier = SecVerifier::new(
        Arc::new(SqliteTrustStore::new(Arc::clone(&store))),
        Arc::new(AutoTofuCallback::default()),
    );

    let handle = connect_with_stream(BoxedStream::new(client_io, "duplex-ra256"), cfg).await?;
    assert_eq!(handle.info.desktop_name, "EncryptedDesktop");
    assert_eq!(handle.info.security_type, SecurityTypeId::Ra256);
    assert!(handle.info.encrypted);
    assert!(handle.info.host_fingerprint.is_some());

    // Confirm TOFU fingerprint was persisted into SQLite!
    let saved_fp = store
        .get_tofu_fingerprint("192.0.2.10:5900", "rsa")
        .map_err(|e| RfbError::ProtocolViolation(e.to_string()))?;
    assert!(saved_fp.is_some());

    let _ = handle.input_tx.send(SessionInput::Disconnect);
    let _ = handle.task.await;
    let _ = server_task.await;
    Ok(())
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn mock_rfb38_p3_extensions_pipeline_clipboard_and_flow_control() -> Result<(), RfbError> {
    use rfb_client::{
        ExtendedClipboardAction, decode_ext_clipboard, encode_ext_caps, encode_ext_provide_text,
    };
    use rfb_core::{PseudoEncoding, Screen, fence_flags, led_state};

    let (client_io, server_io) = tokio::io::duplex(32 * 1024);

    let server_task = tokio::spawn(async move {
        let mut s = server_io;
        // 1. Handshake (RFB 3.8 + None)
        s.write_all(RFB_38_BANNER).await?;
        let mut cli_ver = [0u8; 12];
        s.read_exact(&mut cli_ver).await?;
        s.write_all(&[1u8, 1u8]).await?;
        let _chosen = s.read_u8().await?;
        s.write_all(&0u32.to_be_bytes()).await?;
        let _shared = s.read_u8().await?;

        // ServerInit: 4x4 RGBA8888 named "InitName"
        let mut init = BytesMut::new();
        init.extend_from_slice(&4u16.to_be_bytes());
        init.extend_from_slice(&4u16.to_be_bytes());
        PixelFormat::rgba8888().encode(&mut init);
        init.extend_from_slice(&8u32.to_be_bytes());
        init.extend_from_slice(b"InitName");
        s.write_all(&init).await?;
        s.flush().await?;

        // Drain SetPixelFormat, SetEncodings, initial FramebufferUpdateRequest
        for _ in 0..3 {
            let _ = read_client_msg(&mut s).await?;
        }

        // Fence and ContinuousUpdates support is announced with messages, as TigerVNC does.
        let mut upd = BytesMut::new();
        for msg in [
            ServerMessage::ServerFence {
                flags: fence_flags::REQUEST,
                payload: vec![0],
            },
            ServerMessage::EndOfContinuousUpdates,
        ] {
            msg.encode(&mut upd)
                .map_err(|e| std::io::Error::other(e.to_string()))?;
        }

        // Send FramebufferUpdate announcing P3 pseudo-encodings + Tight Fill rect + LastRect
        ServerMessage::FramebufferUpdate {
            number_of_rectangles: 0xFFFF, // terminated by LastRect (-224)
        }
        .encode(&mut upd)
        .map_err(|e| std::io::Error::other(e.to_string()))?;

        // 1. DesktopName (-307) -> "RenamedP3"
        RectHeader {
            rect: Rect::new(0, 0, 0, 0),
            encoding: EncodingId::Pseudo(PseudoEncoding::DesktopName),
        }
        .encode(&mut upd);
        upd.extend_from_slice(&9u32.to_be_bytes());
        upd.extend_from_slice(b"RenamedP3");

        // 2. ExtendedDesktopSize (-308): resize to 8x6 with 1 screen
        RectHeader {
            rect: Rect::new(0, 0, 8, 6),
            encoding: EncodingId::Pseudo(PseudoEncoding::ExtendedDesktopSize),
        }
        .encode(&mut upd);
        upd.extend_from_slice(&[1u8, 0, 0, 0]);
        Screen {
            id: 42,
            x: 0,
            y: 0,
            width: 8,
            height: 6,
            flags: 0,
        }
        .encode(&mut upd);

        // 3. QEMU ExtKey (-258), ExtMouse (-316)
        for pseudo in [
            PseudoEncoding::QemuExtendedKeyEvent,
            PseudoEncoding::ExtendedMouseButtons,
        ] {
            RectHeader {
                rect: Rect::new(0, 0, 0, 0),
                encoding: EncodingId::Pseudo(pseudo),
            }
            .encode(&mut upd);
        }

        // 4. QEMU LED State (-261): CapsLock + NumLock
        RectHeader {
            rect: Rect::new(0, 0, 0, 0),
            encoding: EncodingId::Pseudo(PseudoEncoding::QemuLedState),
        }
        .encode(&mut upd);
        upd.extend_from_slice(&[led_state::CAPS_LOCK | led_state::NUM_LOCK]);

        // 5. Tight Fill (0x80) filling 8x6 with [12, 34, 56]
        RectHeader {
            rect: Rect::new(0, 0, 8, 6),
            encoding: EncodingId::Encoding(Encoding::Tight),
        }
        .encode(&mut upd);
        upd.extend_from_slice(&[0x80, 12, 34, 56]);

        // 6. LastRect (-224)
        RectHeader {
            rect: Rect::new(0, 0, 0, 0),
            encoding: EncodingId::Pseudo(PseudoEncoding::LastRect),
        }
        .encode(&mut upd);

        // 7. ServerFence REQUEST (echo check) + ExtendedClipboard CAPS + PROVIDE UTF-8
        ServerMessage::ServerFence {
            flags: fence_flags::REQUEST | fence_flags::BLOCK_BEFORE,
            payload: b"ping".to_vec(),
        }
        .encode(&mut upd)
        .map_err(|e| std::io::Error::other(e.to_string()))?;

        ServerMessage::ExtendedCutText(encode_ext_caps(4096))
            .encode(&mut upd)
            .map_err(|e| std::io::Error::other(e.to_string()))?;

        let provide = encode_ext_provide_text("Merhaba P3 ğşİı")
            .map_err(|e| std::io::Error::other(e.to_string()))?;
        ServerMessage::ExtendedCutText(provide)
            .encode(&mut upd)
            .map_err(|e| std::io::Error::other(e.to_string()))?;

        s.write_all(&upd).await?;
        s.flush().await?;

        // Collect client replies: ClientFence replies (x2), EnableContinuousUpdates and the full
        // refresh after the resize,
        // ExtendedCutText CAPS reply, SetDesktopSize, QemuExtendedKeyEvent,
        // ExtendedPointerEvent, ExtendedCutText PROVIDE, and KeyEvent pairs from TypeText.
        let mut received = Vec::new();
        for _ in 0..11 {
            match read_client_msg(&mut s).await {
                Ok(m) => {
                    if matches!(m, ClientMessage::FramebufferUpdateRequest { .. }) {
                        // An empty update. Streaming starts after the refresh has arrived.
                        s.write_all(&[0; 4]).await?;
                    }
                    received.push(m);
                }
                Err(_) => break,
            }
        }
        Ok::<Vec<ClientMessage>, std::io::Error>(received)
    });

    let mut cfg = SessionConfig::new("mock-p3:5900");
    cfg.pointer_event_interval = std::time::Duration::ZERO;
    let mut handle = connect_with_stream(BoxedStream::new(client_io, "duplex-p3"), cfg).await?;

    let mut got_name = false;
    let mut got_ext_resize = false;
    let mut got_leds = false;
    let mut got_frame = false;
    let mut got_clip = false;

    while !(got_name && got_ext_resize && got_leds && got_frame && got_clip) {
        let ev = handle
            .event_rx
            .recv()
            .await
            .ok_or_else(|| RfbError::ProtocolViolation("event channel closed early".into()))?;
        match ev {
            SessionEvent::DesktopNameChanged(n) => {
                assert_eq!(n, "RenamedP3");
                got_name = true;
            }
            SessionEvent::ExtendedDesktopResized {
                width,
                height,
                screens,
                ..
            } => {
                assert_eq!((width, height), (8, 6));
                assert_eq!(screens.len(), 1);
                assert_eq!(screens[0].id, 42);
                got_ext_resize = true;
            }
            SessionEvent::LedStateChanged(bits) => {
                assert_eq!(bits, led_state::CAPS_LOCK | led_state::NUM_LOCK);
                got_leds = true;
            }
            SessionEvent::FrameUpdated { rect_count } => {
                assert_eq!(rect_count, 1);
                assert_eq!(handle.framebuffer.pixel_at(7, 5), Some([12, 34, 56, 255]));
                got_frame = true;
            }
            SessionEvent::ClipboardText(text) => {
                assert_eq!(text, "Merhaba P3 ğşİı");
                got_clip = true;
            }
            _ => {}
        }
    }

    // Exercise P3 client-to-server messages now that server capabilities are confirmed:
    let _ = handle.input_tx.send(SessionInput::RequestDesktopSize {
        width: 1280,
        height: 720,
    });
    let _ = handle.input_tx.send(SessionInput::ExtendedKeyEvent {
        down: true,
        keysym: 0x0061,
        keycode: Some(0x1E),
    });
    let _ = handle.input_tx.send(SessionInput::ExtendedPointerEvent {
        button_mask: 0,
        extended_buttons: pointer_buttons::EXT_BACK,
        x: 3,
        y: 2,
    });
    let _ = handle
        .input_tx
        .send(SessionInput::SetClipboardText("Yeni pano".to_owned()));
    let _ = handle
        .input_tx
        .send(SessionInput::TypeText(Zeroizing::new("A".to_owned())));

    let received = server_task
        .await
        .map_err(|e| RfbError::ProtocolViolation(e.to_string()))??;

    // Streaming is enabled once, after the refresh and with the size the update announced.
    let streaming: Vec<_> = received
        .iter()
        .filter(|m| matches!(m, ClientMessage::EnableContinuousUpdates { .. }))
        .collect();
    assert_eq!(
        streaming,
        [&ClientMessage::EnableContinuousUpdates {
            enable: true,
            rect: Rect::new(0, 0, 8, 6),
        }]
    );
    assert!(received.iter().any(|m| matches!(
        m,
        ClientMessage::ClientFence { flags, payload }
            if (*flags & fence_flags::REQUEST) == 0 && payload == b"ping"
    )));
    assert!(received.iter().any(|m| matches!(
        m,
        ClientMessage::SetDesktopSize { width: 1280, height: 720, screens }
            if screens.len() == 1 && screens[0].id == 42
    )));
    assert!(received.iter().any(|m| matches!(
        m,
        ClientMessage::QemuExtendedKeyEvent {
            down: true,
            keysym: 0x0061,
            keycode: 0x1E
        }
    )));
    assert!(received.iter().any(|m| matches!(
        m,
        ClientMessage::ExtendedPointerEvent {
            extended_buttons,
            x: 3,
            y: 2,
            ..
        } if *extended_buttons == pointer_buttons::EXT_BACK
    )));
    assert!(received.iter().any(|m| match m {
        ClientMessage::ExtendedCutText(p) => matches!(
            decode_ext_clipboard(p),
            Ok(ExtendedClipboardAction::ProvideText(ref t)) if t == "Yeni pano"
        ),
        _ => false,
    }));
    assert!(received.iter().any(|m| matches!(
        m,
        ClientMessage::KeyEvent {
            down: true,
            key: 0x0041
        }
    )));

    let _ = handle.input_tx.send(SessionInput::Disconnect);
    let _ = handle.task.await;
    Ok(())
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn mock_rfb38_p4_xvp_audio_chat_and_file_transfer() -> Result<(), RfbError> {
    use rfb_core::{
        FileTransferOp, QemuAudioSampleFormat, RemoteFileEntry, TextChatPayload, XvpCode,
        file_transfer, ft_param,
    };

    let (client_io, server_io) = tokio::io::duplex(65_536);

    let server_task = tokio::spawn(async move {
        let mut s = server_io;
        s.write_all(RFB_38_BANNER).await?;
        s.flush().await?;
        let mut cver = [0u8; 12];
        s.read_exact(&mut cver).await?;
        s.write_all(&[1, 1]).await?; // SecurityType::None
        s.flush().await?;
        let _chosen = s.read_u8().await?;
        s.write_all(&0u32.to_be_bytes()).await?;
        s.flush().await?;
        let _shared = s.read_u8().await?;

        let mut init = BytesMut::new();
        init.extend_from_slice(&4u16.to_be_bytes());
        init.extend_from_slice(&4u16.to_be_bytes());
        PixelFormat::rgba8888().encode(&mut init);
        let name = b"MockP4";
        init.extend_from_slice(&(u32::try_from(name.len()).unwrap_or(0)).to_be_bytes());
        init.extend_from_slice(name);
        s.write_all(&init).await?;
        s.flush().await?;

        let _ = read_client_msg(&mut s).await?; // SetPixelFormat
        let _ = read_client_msg(&mut s).await?; // SetEncodings
        let _ = read_client_msg(&mut s).await?; // FramebufferUpdateRequest

        // Send Xvp Init, QemuAudioBegin + Data, TextChat, and FileTransfer ListDirResponse.
        let mut out = BytesMut::new();
        ServerMessage::Xvp {
            version: 1,
            code: XvpCode::Init,
        }
        .encode(&mut out)
        .map_err(|e| std::io::Error::other(e.to_string()))?;

        ServerMessage::QemuAudioBegin
            .encode(&mut out)
            .map_err(|e| std::io::Error::other(e.to_string()))?;

        ServerMessage::QemuAudioData(vec![0x10, 0x00, 0x20, 0x00])
            .encode(&mut out)
            .map_err(|e| std::io::Error::other(e.to_string()))?;

        ServerMessage::TextChat(TextChatPayload::Text("Merhaba P4!".to_owned()))
            .encode(&mut out)
            .map_err(|e| std::io::Error::other(e.to_string()))?;

        let entry_payload = file_transfer::encode_win32_find_data(&RemoteFileEntry {
            name: "readme.txt".to_owned(),
            is_dir: false,
            size: 1234,
            modified_unix: 1_700_000_000,
        });
        ServerMessage::FileTransfer {
            op: FileTransferOp::DirPacket,
            param: ft_param::A_DIRECTORY,
            size: 0,
            payload: entry_payload,
        }
        .encode(&mut out)
        .map_err(|e| std::io::Error::other(e.to_string()))?;

        s.write_all(&out).await?;
        s.flush().await?;

        let mut received = Vec::new();
        for _ in 0..5 {
            match read_client_msg(&mut s).await {
                Ok(m) => received.push(m),
                Err(_) => break,
            }
        }
        Ok::<Vec<ClientMessage>, std::io::Error>(received)
    });

    let cfg = SessionConfig::new("mock-p4:5900");
    let mut handle = connect_with_stream(BoxedStream::new(client_io, "duplex-p4"), cfg).await?;

    let mut got_xvp = false;
    let mut got_audio = false;
    let mut got_chat = false;
    let mut got_files = false;

    while !(got_xvp && got_audio && got_chat && got_files) {
        let ev = handle
            .event_rx
            .recv()
            .await
            .ok_or_else(|| RfbError::ProtocolViolation("event channel closed early".into()))?;
        match ev {
            SessionEvent::XvpStatus(XvpCode::Init) => got_xvp = true,
            SessionEvent::AudioData {
                sample_format, pcm, ..
            } => {
                assert_eq!(sample_format, QemuAudioSampleFormat::S16);
                assert_eq!(pcm, vec![0x10, 0x00, 0x20, 0x00]);
                got_audio = true;
            }
            SessionEvent::ChatReceived(TextChatPayload::Text(t)) => {
                assert_eq!(t, "Merhaba P4!");
                got_chat = true;
            }
            SessionEvent::FileTransferReceived {
                op: FileTransferOp::DirPacket,
                param: ft_param::A_DIRECTORY,
                payload,
                ..
            } => {
                let entry = file_transfer::decode_win32_find_data(&payload)
                    .ok_or_else(|| RfbError::ProtocolViolation("bad dir entry".into()))?;
                assert_eq!(entry.name, "readme.txt");
                assert_eq!(entry.size, 1234);
                got_files = true;
            }
            _ => {}
        }
    }

    let _ = handle.input_tx.send(SessionInput::SendXvp(XvpCode::Reboot));
    let _ = handle.input_tx.send(SessionInput::SetAudio {
        enabled: true,
        channels: 2,
        frequency: 48_000,
    });
    let _ = handle
        .input_tx
        .send(SessionInput::SendChat(TextChatPayload::Text(
            "Selam sunucu".to_owned(),
        )));
    let _ = handle.input_tx.send(SessionInput::SendFileTransfer {
        op: FileTransferOp::DirContentRequest,
        param: ft_param::R_DIR_CONTENT,
        size: 0,
        payload: b"/".to_vec(),
    });

    let received = server_task
        .await
        .map_err(|e| RfbError::ProtocolViolation(e.to_string()))??;

    assert!(received.iter().any(|m| matches!(
        m,
        ClientMessage::Xvp {
            version: 1,
            code: XvpCode::Reboot
        }
    )));
    assert!(received.iter().any(|m| matches!(
        m,
        ClientMessage::QemuAudioSetFormat {
            frequency: 48_000,
            channels: 2,
            ..
        }
    )));
    assert!(
        received
            .iter()
            .any(|m| matches!(m, ClientMessage::QemuAudioEnable { enabled: true }))
    );
    assert!(received.iter().any(|m| matches!(
        m,
        ClientMessage::TextChat(TextChatPayload::Text(t)) if t == "Selam sunucu"
    )));
    assert!(received.iter().any(|m| matches!(
        m,
        ClientMessage::FileTransfer {
            op: FileTransferOp::DirContentRequest,
            param: ft_param::R_DIR_CONTENT,
            ..
        }
    )));

    let _ = handle.input_tx.send(SessionInput::Disconnect);
    let _ = handle.task.await;
    Ok(())
}

#[tokio::test]
async fn mock_rfb38_drops_unnegotiated_file_transfer_without_disconnecting() -> Result<(), RfbError>
{
    use rfb_core::{FileTransferOp, ft_param};

    let (client_io, server_io) = tokio::io::duplex(65_536);

    let server_task = tokio::spawn(async move {
        let mut s = server_io;
        s.write_all(RFB_38_BANNER).await?;
        s.flush().await?;
        let mut cver = [0u8; 12];
        s.read_exact(&mut cver).await?;
        s.write_all(&[1, 1]).await?; // SecurityType::None
        s.flush().await?;
        let _chosen = s.read_u8().await?;
        s.write_all(&0u32.to_be_bytes()).await?;
        s.flush().await?;
        let _shared = s.read_u8().await?;

        let mut init = BytesMut::new();
        init.extend_from_slice(&4u16.to_be_bytes());
        init.extend_from_slice(&4u16.to_be_bytes());
        PixelFormat::rgba8888().encode(&mut init);
        let name = b"WayVNC-NoFT";
        init.extend_from_slice(&(u32::try_from(name.len()).unwrap_or(0)).to_be_bytes());
        init.extend_from_slice(name);
        s.write_all(&init).await?;
        s.flush().await?;

        let _ = read_client_msg(&mut s).await?; // SetPixelFormat
        let _ = read_client_msg(&mut s).await?; // SetEncodings
        let _ = read_client_msg(&mut s).await?; // FramebufferUpdateRequest

        // Server does NOT advertise FileTransfer; if it receives msg type 7 it errors out.
        let next = read_client_msg(&mut s).await?;
        Ok::<ClientMessage, std::io::Error>(next)
    });

    let cfg = SessionConfig::new("raspi-wayvnc:5900");
    let handle = connect_with_stream(BoxedStream::new(client_io, "duplex-no-ft"), cfg).await?;

    // Attempt to send FileTransfer before server ever advertised it, followed by a normal KeyEvent.
    let _ = handle.input_tx.send(SessionInput::SendFileTransfer {
        op: FileTransferOp::DirContentRequest,
        param: ft_param::R_DIR_CONTENT,
        size: 0,
        payload: b"/".to_vec(),
    });
    let _ = handle.input_tx.send(SessionInput::KeyEvent {
        down: true,
        keysym: 0x0061,
    });

    let first_msg = server_task
        .await
        .map_err(|e| RfbError::ProtocolViolation(e.to_string()))??;
    assert_eq!(
        first_msg,
        ClientMessage::KeyEvent {
            down: true,
            key: 0x0061,
        }
    );

    let _ = handle.input_tx.send(SessionInput::Disconnect);
    let _ = handle.task.await;
    Ok(())
}

#[tokio::test]
async fn pixel_format_changes_while_streaming_use_a_single_barrier() -> Result<(), RfbError> {
    use rfb_decode::QualityMode;

    let (client_io, mut s) = tokio::io::duplex(32 * 1024);
    let encode = |msg: ServerMessage| -> Result<BytesMut, RfbError> {
        let mut out = BytesMut::new();
        msg.encode(&mut out)?;
        Ok(out)
    };

    let client = tokio::spawn(connect_with_stream(
        BoxedStream::new(client_io, "duplex-cu"),
        SessionConfig::new("mock-cu:5900"),
    ));
    s.write_all(RFB_38_BANNER).await?;
    s.read_exact(&mut [0u8; 12]).await?;
    s.write_all(&[1, 1]).await?;
    let _chosen = s.read_u8().await?;
    s.write_all(&0u32.to_be_bytes()).await?;
    let _shared = s.read_u8().await?;
    let mut init = BytesMut::from(&[0u8, 4, 0, 4][..]);
    PixelFormat::rgba8888().encode(&mut init);
    init.extend_from_slice(&[0, 0, 0, 1, b'x']);
    s.write_all(&init).await?;
    // SetPixelFormat, SetEncodings, initial FramebufferUpdateRequest
    for _ in 0..3 {
        let _ = read_client_msg(&mut s).await?;
    }
    let handle = client
        .await
        .map_err(|e| RfbError::ProtocolViolation(e.to_string()))??;

    // The announcement alone starts nothing. The first update does.
    s.write_all(&encode(ServerMessage::EndOfContinuousUpdates)?)
        .await?;
    s.write_all(&encode(ServerMessage::FramebufferUpdate {
        number_of_rectangles: 0,
    })?)
    .await?;
    let rect = Rect::new(0, 0, 4, 4);
    let start = ClientMessage::EnableContinuousUpdates { enable: true, rect };
    assert_eq!(read_client_msg(&mut s).await?, start);

    // Three changes arrive before the server confirms the first pause.
    for mode in [QualityMode::Low, QualityMode::High, QualityMode::Low] {
        let _ = handle.input_tx.send(SessionInput::SetQualityMode(mode));
    }
    let mut pauses = 0;
    let mut encodings = 0;
    while encodings < 3 || pauses < 1 {
        match read_client_msg(&mut s).await? {
            ClientMessage::SetEncodings(_) => encodings += 1,
            ClientMessage::EnableContinuousUpdates { enable: false, .. } => pauses += 1,
            other => panic!("unexpected {other:?}"),
        }
    }

    s.write_all(&encode(ServerMessage::EndOfContinuousUpdates)?)
        .await?;
    let ClientMessage::SetPixelFormat(pf) = read_client_msg(&mut s).await? else {
        panic!("the switch must directly follow the confirmation");
    };
    assert_eq!(pf.bits_per_pixel, 16, "the last requested mode wins");
    let full = ClientMessage::FramebufferUpdateRequest {
        incremental: false,
        rect,
    };
    assert_eq!(read_client_msg(&mut s).await?, full);

    // The answer to this request still uses the 16-bit format, so another change waits for it.
    let input = SessionInput::SetQualityMode(QualityMode::High);
    let _ = handle.input_tx.send(input);
    let encodings = read_client_msg(&mut s).await?;
    assert!(matches!(encodings, ClientMessage::SetEncodings(_)));
    let update = encode(ServerMessage::FramebufferUpdate {
        number_of_rectangles: 0,
    })?;
    s.write_all(&update).await?;
    let ClientMessage::SetPixelFormat(pf) = read_client_msg(&mut s).await? else {
        panic!("the switch must directly follow the update");
    };
    assert_eq!(pf.bits_per_pixel, 32);
    assert_eq!(read_client_msg(&mut s).await?, full);
    s.write_all(&update).await?;
    assert_eq!(read_client_msg(&mut s).await?, start);

    // A full refresh is not mixed with streamed updates either.
    let _ = handle.input_tx.send(SessionInput::RequestFullRefresh);
    let stop = ClientMessage::EnableContinuousUpdates {
        enable: false,
        rect,
    };
    assert_eq!(read_client_msg(&mut s).await?, stop);
    s.write_all(&encode(ServerMessage::EndOfContinuousUpdates)?)
        .await?;
    assert_eq!(read_client_msg(&mut s).await?, full);
    s.write_all(&update).await?;
    assert_eq!(read_client_msg(&mut s).await?, start);
    handle.cancel.cancel();
    Ok(())
}

/// Finishes the handshake after the security type was agreed on.
async fn finish_handshake<S: AsyncRead + AsyncWrite + Unpin>(s: &mut S) -> Result<(), RfbError> {
    s.write_all(&0u32.to_be_bytes()).await?;
    let _shared = s.read_u8().await?;
    let mut init = BytesMut::from(&[0u8, 4, 0, 4][..]);
    PixelFormat::rgba8888().encode(&mut init);
    init.extend_from_slice(&[0, 0, 0, 1, b'x']);
    s.write_all(&init).await?;
    // SetPixelFormat, SetEncodings, initial FramebufferUpdateRequest
    for _ in 0..3 {
        let _ = read_client_msg(s).await?;
    }
    Ok(())
}

async fn offer_types<S: AsyncRead + AsyncWrite + Unpin>(
    s: &mut S,
    types: &[u8],
) -> Result<u8, RfbError> {
    s.write_all(RFB_38_BANNER).await?;
    s.read_exact(&mut [0u8; 12]).await?;
    s.write_all(types).await?;
    Ok(s.read_u8().await?)
}

/// Performs the `VeNCrypt` version exchange and offers `subtypes`.
async fn offer_vencrypt<S: AsyncRead + AsyncWrite + Unpin>(
    s: &mut S,
    subtypes: &[u32],
) -> Result<(), RfbError> {
    s.write_all(&[0, 2]).await?;
    s.read_exact(&mut [0u8; 2]).await?;
    s.write_all(&[0, u8::try_from(subtypes.len()).unwrap_or(0)])
        .await?;
    for subtype in subtypes {
        s.write_all(&subtype.to_be_bytes()).await?;
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_cancelled_session_still_releases_keys_and_buttons() -> Result<(), RfbError> {
    let (client_io, mut s) = tokio::io::duplex(65536);
    let client = tokio::spawn(connect_with_stream(
        BoxedStream::new(client_io, "duplex-cancel"),
        SessionConfig::new("mock-cancel:5900"),
    ));
    assert_eq!(offer_types(&mut s, &[1, 1]).await?, 1);
    finish_handshake(&mut s).await?;
    let handle = client
        .await
        .map_err(|e| RfbError::ProtocolViolation(e.to_string()))??;

    let button = |button_mask| SessionInput::PointerEvent {
        button_mask,
        x: 1,
        y: 2,
    };
    let key = |down| SessionInput::KeyEvent { down, keysym: 0x61 };
    let send = |input| assert!(handle.input_tx.send(input).is_ok());
    send(key(true));
    send(button(1));
    assert_eq!(
        read_client_msg(&mut s).await?,
        ClientMessage::KeyEvent {
            down: true,
            key: 0x61
        }
    );
    let pointer = |button_mask| ClientMessage::PointerEvent {
        button_mask,
        x: 1,
        y: 2,
    };
    assert_eq!(read_client_msg(&mut s).await?, pointer(1));

    // More than a bounded queue would hold, then the way a tab is closed.
    for _ in 0..1000 {
        send(SessionInput::RequestFullRefresh);
    }
    send(key(false));
    send(button(0));
    send(SessionInput::Disconnect);
    handle.cancel.cancel();
    let mut last = Vec::new();
    while let Ok(msg) = read_client_msg(&mut s).await {
        if !matches!(msg, ClientMessage::FramebufferUpdateRequest { .. }) {
            last.push(msg);
        }
    }
    let released = ClientMessage::KeyEvent {
        down: false,
        key: 0x61,
    };
    assert_eq!(last, [released, pointer(0)]);
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn servers_with_anonymous_tls_are_used_without_it() -> Result<(), RfbError> {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let target = listener.local_addr()?.to_string();
    let config = |level| SessionConfig {
        password: Some(Zeroizing::new("pw".to_owned())),
        security_policy: SecurityPolicy::new(level),
        ..SessionConfig::new(target.clone())
    };
    let join = |e: tokio::task::JoinError| RfbError::ProtocolViolation(e.to_string());

    // TigerVNC also offers VncAuth inside VeNCrypt (TLSVnc = 258, VncAuth = 2).
    let client = tokio::spawn(connect(config(EncryptionLevel::PreferOn)));
    let (mut s, _) = listener.accept().await?;
    assert_eq!(offer_types(&mut s, &[2, 19, 2]).await?, 19);
    offer_vencrypt(&mut s, &[258, 2]).await?;
    assert_eq!(s.read_u32().await?, 2);
    s.write_all(&[7; 16]).await?;
    let mut response = [0u8; 16];
    s.read_exact(&mut response).await?;
    assert_eq!(response, SecTypeVncAuth::compute_response(b"pw", &[7; 16]));
    finish_handshake(&mut s).await?;
    let handle = client.await.map_err(join)??;
    assert!(!handle.info.encrypted);
    handle.cancel.cancel();

    // Others only offer it outside, which takes a second connection.
    let client = tokio::spawn(connect(config(EncryptionLevel::PreferOn)));
    let (mut s, _) = listener.accept().await?;
    assert_eq!(offer_types(&mut s, &[2, 19, 2]).await?, 19);
    offer_vencrypt(&mut s, &[257, 258]).await?;
    let (mut s, _) = listener.accept().await?;
    assert_eq!(offer_types(&mut s, &[2, 19, 2]).await?, 2);
    s.write_all(&[7; 16]).await?;
    s.read_exact(&mut response).await?;
    finish_handshake(&mut s).await?;
    let handle = client.await.map_err(join)??;
    assert_eq!(handle.info.security_type, SecurityTypeId::VncAuth);
    handle.cancel.cancel();

    // Required encryption must not fall back.
    let client = tokio::spawn(connect(config(EncryptionLevel::AlwaysMaximum)));
    let (mut s, _) = listener.accept().await?;
    assert_eq!(offer_types(&mut s, &[2, 19, 2]).await?, 19);
    offer_vencrypt(&mut s, &[258, 2]).await?;
    let err = client.await.map_err(join)?.err();
    assert!(
        matches!(&err, Some(RfbError::AnonymousTlsOnly { offered }) if offered.contains("TlsVnc")),
        "{err:?}"
    );
    Ok(())
}
