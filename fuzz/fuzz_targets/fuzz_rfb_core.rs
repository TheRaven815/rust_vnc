#![no_main]
#![forbid(unsafe_code)]

use libfuzzer_sys::fuzz_target;
use rfb_core::{
    ClientInit, ClientMessage, HandshakeMachine, PixelFormat, RectHeader, RfbVersion,
    SecurityTypeId, ServerInit, ServerMessage,
};

fuzz_target!(|data: &[u8]| {
    if data.is_empty() {
        return;
    }

    // 1. Protocol version banner & handshake state machine.
    if let Some(banner) = data.get(..12).and_then(|s| <[u8; 12]>::try_from(s).ok()) {
        let _ = RfbVersion::parse_banner(&banner);
        let mut hm = HandshakeMachine::new(
            RfbVersion::V3_8,
            vec![
                SecurityTypeId::Ra256,
                SecurityTypeId::VeNCrypt,
                SecurityTypeId::Ra2,
                SecurityTypeId::VncAuth,
                SecurityTypeId::None,
            ],
        );
        if hm.on_server_version(&banner).is_ok() {
            let _ = hm.on_security_types_offered(&data[12..]);
        }
    }

    // 2. Core structs: PixelFormat, ServerInit, ClientInit, RectHeader.
    let mut slice = data;
    let _ = PixelFormat::decode(&mut slice);
    let mut slice = data;
    let _ = ServerInit::decode(&mut slice);
    let mut slice = data;
    let _ = ClientInit::decode(&mut slice);
    let mut slice = data;
    let _ = RectHeader::decode(&mut slice);

    // 3. C2S and S2C wire message decoders.
    let mut slice = data;
    let _ = ClientMessage::decode(&mut slice);
    let mut slice = data;
    let _ = ServerMessage::decode(&mut slice);

    // 4. Custom URI parser (`rustvnc://` / `vnc://`).
    if let Ok(s) = std::str::from_utf8(data) {
        let _ = rfb_ipc::parse_vnc_uri(s);
    }
});
