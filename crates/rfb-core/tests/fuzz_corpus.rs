//! Deterministic in-workspace adversarial fuzzing harness for `rfb-core`.
//!
//! Mirrors `fuzz/fuzz_targets/fuzz_rfb_core.rs` so untrusted wire-parser resilience
//! is verified on every `cargo test` run (Windows & Linux) in addition to `cargo-fuzz`.

#![forbid(unsafe_code)]

use rfb_core::{
    ClientInit, ClientMessage, HandshakeMachine, PixelFormat, Rect, RectHeader, RfbVersion,
    SecurityTypeId, ServerInit, ServerMessage,
};

struct XorShift64(u64);

impl XorShift64 {
    const fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }

    fn fill_bytes(&mut self, buf: &mut [u8]) {
        for chunk in buf.chunks_mut(8) {
            let v = self.next_u64().to_le_bytes();
            let n = chunk.len();
            chunk.copy_from_slice(&v[..n]);
        }
    }
}

fn exercise_rfb_core_parsers(data: &[u8]) {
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

    let mut slice = data;
    let _ = PixelFormat::decode(&mut slice);
    let mut slice = data;
    let _ = ServerInit::decode(&mut slice);
    let mut slice = data;
    let _ = ClientInit::decode(&mut slice);
    let mut slice = data;
    let _ = RectHeader::decode(&mut slice);
    let mut slice = data;
    let _ = ClientMessage::decode(&mut slice);
    let mut slice = data;
    let _ = ServerMessage::decode(&mut slice);

    if data.len() >= 8 {
        let x = u16::from_be_bytes([data[0], data[1]]);
        let y = u16::from_be_bytes([data[2], data[3]]);
        let w = u16::from_be_bytes([data[4], data[5]]);
        let h = u16::from_be_bytes([data[6], data[7]]);
        let _ = Rect::new(x, y, w, h).validate_bounds(4096, 4096);
    }
}

#[test]
fn fuzz_rfb_core_never_panics_on_adversarial_wire_inputs() {
    // Targeted edge-case seeds (max lengths, integer overflows, all message opcodes).
    let seeds: &[&[u8]] = &[
        b"",
        b"RFB 003.008\n",
        b"RFB 999.999\n\xFF\x01\x02\x13\x81",
        &[0xFF; 64],
        &[0x00; 64],
        // ServerCutText with 0x7FFF_FFFF length (decompression / allocation bomb)
        &[3, 0, 0, 0, 0x7F, 0xFF, 0xFF, 0xFF, b'A', b'B'],
        // ExtendedCutText with negative length (-100)
        &[3, 0, 0, 0, 0xFF, 0xFF, 0xFF, 0x9C, 0, 0, 0, 1],
        // SetEncodings with 0xFFFF count
        &[2, 0, 0xFF, 0xFF, 0, 0, 0, 0],
        // SetColourMapEntries with 0xFFFF count
        &[1, 0, 0, 0, 0xFF, 0xFF, 0, 0, 0, 0, 0, 0],
        // ServerFence with oversized payload (255 bytes > 64 limit)
        &[248, 0, 0, 0, 0, 0, 0, 1, 255, 1, 2, 3],
        // TextChat with huge length
        &[11, 0, 0, 0, 0x7F, 0xFF, 0xFF, 0xFF],
        // FileTransfer with huge length (12-byte UltraVNC header)
        &[7, 1, 1, 0, 0, 0, 0, 0, 0x7F, 0xFF, 0xFF, 0xFF],
        // QEMU Audio data with huge length
        &[255, 1, 0, 2, 0x7F, 0xFF, 0xFF, 0xFF],
    ];
    for seed in seeds {
        exercise_rfb_core_parsers(seed);
    }

    // 10,000 deterministic pseudo-random + opcode-targeted fuzz cases.
    let mut rng = XorShift64(0x5255_5354_564E_4301);
    let mut buf = vec![0u8; 256];
    for iter in 0..10_000u32 {
        let len = usize::try_from(rng.next_u64() % 256).unwrap_or(0);
        rng.fill_bytes(&mut buf[..len]);
        if len > 0 && iter % 2 == 0 {
            // Force known S2C / C2S opcodes to explore deeper parser branches.
            const OPCODES: &[u8] = &[0, 1, 2, 3, 4, 5, 6, 7, 11, 150, 248, 250, 251, 255];
            let idx = usize::try_from(iter).unwrap_or(0) % OPCODES.len();
            buf[0] = OPCODES[idx];
        }
        exercise_rfb_core_parsers(&buf[..len]);
    }
}
