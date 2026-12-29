//! Core RFB protocol definitions, codecs, state machines, X11 `KeySym` tables,
//! and product branding constants.

#![forbid(unsafe_code)]

pub mod clipboard;
pub mod error;
pub mod file_transfer;
pub mod keysym;
pub mod messages;
pub mod pixel_format;
pub mod protocol;
pub mod state;

pub use error::{CloseReason, RfbError};
pub use file_transfer::{FT_ERROR_SIZE, FT_PROTOCOL_VERSION_1, ft_param};
pub use keysym::{AltGrTracker, NamedKey, char_to_keysym, named_key_to_keysym, text_to_keystrokes};
pub use messages::{
    ClientMessage, ColourMapEntry, FileTransferOp, QemuAudioSampleFormat, Rect, RectHeader,
    RemoteFileEntry, Screen, ServerMessage, TEXT_CHAT_CLOSE, TEXT_CHAT_FINISHED, TEXT_CHAT_OPEN,
    TextChatPayload, XvpCode, pointer_buttons,
};
pub use pixel_format::{ClientInit, PixelFormat, ServerInit};
pub use protocol::{
    ClientMessageType, Encoding, EncodingId, PseudoEncoding, RfbVersion, SecurityTypeId,
    ServerMessageType, extended_clipboard_flags, fence_flags, led_state,
};
pub use state::{HandshakeMachine, ProtoHandler, RfbState};

/// Centralized product branding and default port constants.
///
/// Keeping these in a single module allows renaming the temporary `rustvnc`
/// product/URI identifier before a public release without scattering changes
/// across crates.
pub mod branding {
    /// Temporary CLI / binary identifier.
    pub const APP_NAME: &str = "rustvnc";
    /// Human-readable desktop application title.
    pub const APP_DISPLAY_NAME: &str = "RustVNC Viewer";
    /// Custom URI scheme (e.g., `rustvnc://host:5900`).
    pub const URI_SCHEME: &str = "rustvnc";
    /// Workspace package version.
    pub const APP_VERSION: &str = env!("CARGO_PKG_VERSION");
    /// Official GitHub `owner/repo` slug used for release checks and updates.
    pub const GITHUB_REPO: &str = "TheRaven815/rust_vnc";
    /// Official GitHub Releases web URL.
    pub const GITHUB_RELEASES_URL: &str = "https://github.com/TheRaven815/rust_vnc/releases";
    /// Standard RFB / VNC TCP port (display `:0`).
    pub const DEFAULT_RFB_PORT: u16 = 5900;
    /// Standard Reverse VNC (Listening Viewer) TCP port.
    pub const DEFAULT_REVERSE_PORT: u16 = 5500;
}

#[cfg(test)]
mod tests {
    use bytes::BytesMut;
    use proptest::prelude::*;

    use super::*;

    #[test]
    fn branding_constants_are_populated() {
        assert_ne!(branding::APP_NAME, "");
        assert_ne!(branding::APP_DISPLAY_NAME, "");
        assert_ne!(branding::URI_SCHEME, "");
        assert_eq!(branding::DEFAULT_RFB_PORT, 5900);
        assert_eq!(branding::DEFAULT_REVERSE_PORT, 5500);
    }

    #[test]
    fn set_encodings_has_exact_1_byte_padding_per_rfc_6143() -> Result<(), RfbError> {
        let encodings = vec![
            EncodingId::Encoding(Encoding::Hextile),
            EncodingId::Encoding(Encoding::CopyRect),
            EncodingId::Encoding(Encoding::Raw),
        ];
        let msg = ClientMessage::SetEncodings(encodings.clone());
        let mut buf = BytesMut::new();
        msg.encode(&mut buf)?;

        // RFC 6143 §7.5.2: 1 byte type (2) + 1 byte pad (0) + 2 bytes count + 4*N bytes.
        assert_eq!(buf.len(), 4 + 4 * encodings.len());
        assert_eq!(buf[0], 2);
        assert_eq!(buf[1], 0);
        assert_eq!(u16::from_be_bytes([buf[2], buf[3]]), 3);
        assert_eq!(i32::from_be_bytes([buf[4], buf[5], buf[6], buf[7]]), 5);
        assert_eq!(i32::from_be_bytes([buf[8], buf[9], buf[10], buf[11]]), 1);
        assert_eq!(i32::from_be_bytes([buf[12], buf[13], buf[14], buf[15]]), 0);

        let decoded = ClientMessage::decode(&mut buf.freeze())?;
        assert_eq!(decoded, msg);
        Ok(())
    }

    #[test]
    fn rfb_version_negotiation_handles_33_37_38_and_caps() -> Result<(), RfbError> {
        assert_eq!(
            RfbVersion::negotiate(RfbVersion::V3_3, RfbVersion::V3_8)?,
            RfbVersion::V3_3
        );
        assert_eq!(
            RfbVersion::negotiate(RfbVersion { major: 3, minor: 5 }, RfbVersion::V3_8)?,
            RfbVersion::V3_3
        );
        assert_eq!(
            RfbVersion::negotiate(RfbVersion::V3_7, RfbVersion::V3_8)?,
            RfbVersion::V3_7
        );
        assert_eq!(
            RfbVersion::negotiate(RfbVersion::V3_8, RfbVersion::V3_8)?,
            RfbVersion::V3_8
        );
        assert_eq!(
            RfbVersion::negotiate(RfbVersion::V5_0, RfbVersion::V3_8)?,
            RfbVersion::V3_8
        );
        assert_eq!(
            RfbVersion::negotiate(RfbVersion::V3_8, RfbVersion::V3_7)?,
            RfbVersion::V3_7
        );
        assert!(
            RfbVersion::negotiate(RfbVersion { major: 3, minor: 2 }, RfbVersion::V3_8).is_err()
        );
        Ok(())
    }

    #[test]
    fn handshake_state_machine_transitions_38_and_33() -> Result<(), RfbError> {
        // RFB 3.8 + None -> expects SecurityResult
        let mut hm = HandshakeMachine::new(
            RfbVersion::V3_8,
            vec![SecurityTypeId::VncAuth, SecurityTypeId::None],
        );
        assert_eq!(hm.state(), RfbState::ReadingVersion);
        let reply = hm.on_server_version(b"RFB 003.008\n")?;
        assert_eq!(&reply, b"RFB 003.008\n");
        assert_eq!(hm.state(), RfbState::NegotiatingSecurity);

        let chosen = hm.on_security_types_offered(&[1, 2])?;
        assert_eq!(chosen, SecurityTypeId::VncAuth);
        assert_eq!(
            hm.state(),
            RfbState::Authenticating(SecurityTypeId::VncAuth)
        );

        assert_eq!(
            hm.on_auth_exchange_complete()?,
            RfbState::ReadingSecurityResult
        );
        hm.on_security_result(0, None)?;
        assert_eq!(hm.state(), RfbState::Initializing);

        hm.on_server_init(ServerInit {
            framebuffer_width: 1280,
            framebuffer_height: 720,
            pixel_format: PixelFormat::bgra8888(),
            desktop_name: "Test".to_owned(),
        })?;
        assert_eq!(hm.state(), RfbState::Normal);

        // RFB 3.3 + None -> skips SecurityResult directly to Initializing
        let mut hm33 = HandshakeMachine::new(RfbVersion::V3_8, vec![SecurityTypeId::None]);
        let reply33 = hm33.on_server_version(b"RFB 003.003\n")?;
        assert_eq!(&reply33, b"RFB 003.003\n");
        assert_eq!(hm33.on_security_type_v33(1)?, SecurityTypeId::None);
        assert!(!hm33.expects_security_result(SecurityTypeId::None));
        assert_eq!(hm33.on_auth_exchange_complete()?, RfbState::Initializing);
        Ok(())
    }

    #[test]
    fn turkish_characters_and_special_keys_map_to_x11_keysyms() {
        assert_eq!(char_to_keysym('a'), Some(0x0061));
        assert_eq!(char_to_keysym('ç'), Some(0x00E7));
        assert_eq!(char_to_keysym('Ç'), Some(0x00C7));
        assert_eq!(char_to_keysym('ö'), Some(0x00F6));
        assert_eq!(char_to_keysym('Ö'), Some(0x00D6));
        assert_eq!(char_to_keysym('ü'), Some(0x00FC));
        assert_eq!(char_to_keysym('Ü'), Some(0x00DC));
        assert_eq!(char_to_keysym('ğ'), Some(0x0100_011F));
        assert_eq!(char_to_keysym('Ğ'), Some(0x0100_011E));
        assert_eq!(char_to_keysym('ş'), Some(0x0100_015F));
        assert_eq!(char_to_keysym('Ş'), Some(0x0100_015E));
        assert_eq!(char_to_keysym('ı'), Some(0x0100_0131));
        assert_eq!(char_to_keysym('İ'), Some(0x0100_0130));
        assert_eq!(named_key_to_keysym(NamedKey::Enter), Some(0xFF0D));
        assert_eq!(named_key_to_keysym(NamedKey::Delete), Some(0xFFFF));
        assert_eq!(named_key_to_keysym(NamedKey::Function(1)), Some(0xFFBE));
        assert_eq!(named_key_to_keysym(NamedKey::Function(12)), Some(0xFFC9));
        assert_eq!(named_key_to_keysym(NamedKey::Function(13)), Some(0xFFCA));
        assert_eq!(named_key_to_keysym(NamedKey::Function(24)), Some(0xFFD5));
        assert_eq!(named_key_to_keysym(NamedKey::Function(25)), None);
        assert_eq!(
            named_key_to_keysym(NamedKey::AudioVolumeMute),
            Some(keysym::sym::XF86_AUDIO_MUTE)
        );
        assert_eq!(
            named_key_to_keysym(NamedKey::ZenkakuHankaku),
            Some(keysym::sym::ZENKAKU_HANKAKU)
        );
    }

    #[test]
    fn pointer_event_bit7_only_decodes_extended_when_negotiated() -> Result<(), RfbError> {
        let raw = [5u8, 0x80, 0x00, 0x10, 0x00, 0x20];
        let mut s = &raw[..];
        assert_eq!(
            ClientMessage::decode(&mut s)?,
            ClientMessage::PointerEvent {
                button_mask: 0x80,
                x: 16,
                y: 32,
            }
        );
        let raw_ext = [5u8, 0x81, 0x00, 0x10, 0x00, 0x20, 0x02];
        let mut s2 = &raw_ext[..];
        assert_eq!(
            ClientMessage::decode_with_extended_pointer(&mut s2, true)?,
            ClientMessage::ExtendedPointerEvent {
                button_mask: 0x01,
                extended_buttons: 0x02,
                x: 16,
                y: 32,
            }
        );
        Ok(())
    }

    #[test]
    fn altgr_tracker_detects_windows_chord() {
        let mut tracker = AltGrTracker::new();
        assert!(!tracker.is_altgr_chord_active());
        tracker.on_modifier(keysym::sym::CONTROL_L, true);
        assert!(!tracker.is_altgr_chord_active());
        tracker.on_modifier(keysym::sym::ALT_R, true);
        assert!(tracker.is_altgr_chord_active());
        tracker.on_modifier(keysym::sym::CONTROL_L, false);
        assert!(!tracker.is_altgr_chord_active());
    }

    #[test]
    fn malformed_packets_are_rejected() {
        assert!(RfbVersion::parse_banner(b"HTTP/1.1 200").is_err());

        // Invalid bpp = 24
        let bad_pf = [24u8, 24, 0, 1, 0, 255, 0, 255, 0, 255, 16, 8, 0, 0, 0, 0];
        let mut slice: &[u8] = &bad_pf;
        assert!(PixelFormat::decode(&mut slice).is_err());

        // Truncated ClientMessage
        let mut trunc: &[u8] = &[3, 1, 0, 0];
        assert!(matches!(
            ClientMessage::decode(&mut trunc),
            Err(RfbError::IncompletePacket { .. })
        ));

        // Oversized ServerCutText (> 16 MiB)
        let mut huge = [3u8, 0, 0, 0, 0x7F, 0xFF, 0xFF, 0xFF].as_slice();
        assert!(matches!(
            ServerMessage::decode(&mut huge),
            Err(RfbError::LimitExceeded { .. })
        ));

        // Rect out of bounds (including u16 overflow guard)
        let rect = Rect::new(65_530, 0, 20, 10);
        assert!(matches!(
            rect.validate_bounds(1920, 1080),
            Err(RfbError::RectOutOfBounds { .. })
        ));
    }

    fn arb_pixel_format() -> impl Strategy<Value = PixelFormat> {
        prop_oneof![
            Just(PixelFormat::bgra8888()),
            Just(PixelFormat::rgba8888()),
            Just(PixelFormat::rgb565()),
            Just(PixelFormat::rgb332()),
            (any::<bool>(), 1u8..=8u8).prop_map(|(big_endian, depth)| PixelFormat {
                bits_per_pixel: 8,
                depth,
                big_endian,
                true_colour: false,
                red_max: 0,
                green_max: 0,
                blue_max: 0,
                red_shift: 0,
                green_shift: 0,
                blue_shift: 0,
            }),
        ]
    }

    fn arb_rect() -> impl Strategy<Value = Rect> {
        (any::<u16>(), any::<u16>(), any::<u16>(), any::<u16>())
            .prop_map(|(x, y, width, height)| Rect::new(x, y, width, height))
    }

    proptest! {
        #[test]
        fn prop_pixel_format_roundtrip(pf in arb_pixel_format()) {
            let mut buf = BytesMut::new();
            pf.encode(&mut buf);
            prop_assert_eq!(buf.len(), PixelFormat::WIRE_LEN);
            let decoded = PixelFormat::decode(&mut buf.freeze());
            prop_assert_eq!(decoded.ok(), Some(pf));
        }

        #[test]
        fn prop_version_banner_roundtrip(major in 0u16..=999, minor in 0u16..=999) {
            let ver = RfbVersion { major, minor };
            let banner = ver.to_banner();
            prop_assert_eq!(RfbVersion::parse_banner(&banner).ok(), Some(ver));
        }

        #[test]
        fn prop_client_messages_roundtrip(
            pf in arb_pixel_format(),
            rect in arb_rect(),
            incremental in any::<bool>(),
            down in any::<bool>(),
            key in any::<u32>(),
            button_mask in 0u8..128u8,
            ext_buttons in any::<u8>(),
            px in any::<u16>(),
            py in any::<u16>(),
            enc_ids in prop::collection::vec(any::<i32>(), 0..32),
            cut_text in prop::collection::vec(any::<u8>(), 0..128),
            fence_flags in any::<u32>(),
            fence_payload in prop::collection::vec(any::<u8>(), 0..=64),
            keycode in any::<u32>(),
        ) {
            let msgs = [
                ClientMessage::SetPixelFormat(pf),
                ClientMessage::SetEncodings(enc_ids.into_iter().map(EncodingId::from).collect()),
                ClientMessage::FramebufferUpdateRequest { incremental, rect },
                ClientMessage::KeyEvent { down, key },
                ClientMessage::PointerEvent { button_mask, x: px, y: py },
                ClientMessage::ExtendedPointerEvent {
                    button_mask,
                    extended_buttons: ext_buttons,
                    x: px,
                    y: py,
                },
                ClientMessage::ClientCutText(cut_text),
                ClientMessage::ExtendedCutText(vec![0x01, 0x00, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00]),
                ClientMessage::EnableContinuousUpdates { enable: incremental, rect },
                ClientMessage::ClientFence { flags: fence_flags, payload: fence_payload },
                ClientMessage::SetDesktopSize {
                    width: 1920,
                    height: 1080,
                    screens: vec![Screen { id: 1, x: 0, y: 0, width: 1920, height: 1080, flags: 0 }],
                },
                ClientMessage::QemuExtendedKeyEvent { down, keysym: key, keycode },
                ClientMessage::QemuAudioEnable { enabled: down },
                ClientMessage::QemuAudioSetFormat {
                    sample_format: QemuAudioSampleFormat::S16,
                    channels: 2,
                    frequency: 44_100,
                },
                ClientMessage::Xvp { version: 1, code: XvpCode::Reboot },
                ClientMessage::TextChat(TextChatPayload::Open),
                ClientMessage::TextChat(TextChatPayload::Text("hello".to_owned())),
                ClientMessage::FileTransfer {
                    op: FileTransferOp::DirContentRequest,
                    param: ft_param::R_DIR_CONTENT,
                    size: 0,
                    payload: b"/home".to_vec(),
                },
            ];
            for msg in msgs {
                let mut buf = BytesMut::new();
                prop_assert!(msg.encode(&mut buf).is_ok());
                let allow_ext = matches!(msg, ClientMessage::ExtendedPointerEvent { .. });
                let decoded =
                    ClientMessage::decode_with_extended_pointer(&mut buf.freeze(), allow_ext);
                prop_assert_eq!(decoded.ok(), Some(msg));
            }
        }

        #[test]
        fn prop_server_messages_roundtrip(
            n_rects in any::<u16>(),
            first_colour in any::<u16>(),
            colours in prop::collection::vec((any::<u16>(), any::<u16>(), any::<u16>()), 0..32),
            cut_text in prop::collection::vec(any::<u8>(), 0..128),
        ) {
            let entries: Vec<ColourMapEntry> = colours
                .into_iter()
                .map(|(red, green, blue)| ColourMapEntry { red, green, blue })
                .collect();
            let msgs = [
                ServerMessage::FramebufferUpdate { number_of_rectangles: n_rects },
                ServerMessage::SetColourMapEntries { first_colour, colours: entries },
                ServerMessage::Bell,
                ServerMessage::ServerCutText(cut_text),
                ServerMessage::ExtendedCutText(vec![0x01, 0x00, 0x00, 0x01]),
                ServerMessage::EndOfContinuousUpdates,
                ServerMessage::ServerFence {
                    flags: fence_flags::REQUEST,
                    payload: vec![1, 2, 3, 4],
                },
                ServerMessage::Xvp { version: 1, code: XvpCode::Init },
                ServerMessage::QemuAudioBegin,
                ServerMessage::QemuAudioData(vec![0, 1, 2, 3]),
                ServerMessage::QemuAudioEnd,
                ServerMessage::TextChat(TextChatPayload::Text("hi".to_owned())),
                ServerMessage::FileTransfer {
                    op: FileTransferOp::CommandReturn,
                    param: ft_param::C_DIR_CREATE,
                    size: 0,
                    payload: b"ok".to_vec(),
                },
            ];
            for msg in msgs {
                let mut buf = BytesMut::new();
                prop_assert!(msg.encode(&mut buf).is_ok());
                let decoded = ServerMessage::decode(&mut buf.freeze());
                prop_assert_eq!(decoded.ok(), Some(msg));
            }
        }

        #[test]
        fn prop_rect_header_roundtrip(rect in arb_rect(), enc in any::<i32>()) {
            let hdr = RectHeader { rect, encoding: EncodingId::from(enc) };
            let mut buf = BytesMut::new();
            hdr.encode(&mut buf);
            prop_assert_eq!(buf.len(), RectHeader::WIRE_LEN);
            prop_assert_eq!(RectHeader::decode(&mut buf.freeze()).ok(), Some(hdr));
        }
    }
}
