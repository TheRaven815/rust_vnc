//! From an open connection to a running session: version, security and server settings.

use bytes::BytesMut;
use rfb_core::protocol::{MAX_DESKTOP_NAME_LEN, MAX_SECURITY_REASON_LEN};
use rfb_core::{
    ClientInit, ClientMessage, HandshakeMachine, PixelFormat, ProtoHandler, Rect, RfbError,
    RfbVersion, SecurityTypeId, ServerInit, branding,
};
use rfb_crypto::{
    Credentials, HostFingerprint, Ra2Variant, SecTypeArd, SecTypeNone, SecTypeVncAuth,
    SecurityType, complete_security_result, negotiate_ra2, negotiate_vencrypt,
};
use rfb_decode::offer_video;
use rfb_framebuffer::FullFramePixelBuffer;
use rfb_transport::{BufferedStream, parse_target};

use super::{ConnectStage, SessionConfig, SessionInfo};

pub(super) struct AuthOutcome {
    pub(super) stream: BufferedStream,
    pub(super) security_type: SecurityTypeId,
    pub(super) security_detail: String,
    pub(super) encrypted: bool,
    fingerprint: Option<HostFingerprint>,
}

pub(super) async fn perform_handshake(
    mut stream: BufferedStream,
    config: &SessionConfig,
) -> Result<(BufferedStream, SessionInfo, FullFramePixelBuffer), RfbError> {
    let allowed = config
        .security_policy
        .allowed_security_types(config.password.is_some());
    let mut machine = HandshakeMachine::new(config.max_version, allowed);

    // 1. ProtocolVersion handshake
    config.report_stage(ConnectStage::HandshakeVersion);
    let mut server_banner = [0u8; RfbVersion::WIRE_LEN];
    stream.read_exact(&mut server_banner).await?;
    let client_banner = machine.on_server_version(&server_banner)?;
    stream.write_and_flush(&client_banner).await?;
    let negotiated_ver = machine.negotiated_version().unwrap_or(RfbVersion::V3_8);
    tracing::info!(target: "RfbClient", %negotiated_ver, "RFB version negotiated");

    // 2–4. Security negotiation, authentication (with optional TLS/AES-EAX upgrade), and SecurityResult
    config.report_stage(ConnectStage::Authenticating);
    let auth = negotiate_and_authenticate(stream, &mut machine, negotiated_ver, config).await?;
    let mut stream = auth.stream;

    // 5. ClientInit
    config.report_stage(ConnectStage::InitializingDesktop);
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
    let mut encodings = config.encodings.clone();
    if config.video_decoder.is_some() {
        offer_video(&mut encodings);
    }
    ClientMessage::SetEncodings(encodings).encode(&mut setup_buf)?;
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
