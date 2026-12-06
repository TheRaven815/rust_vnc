//! Deterministic in-workspace adversarial fuzzing harness for `rfb-config`.
//!
//! Mirrors `fuzz/fuzz_targets/fuzz_rfb_config.rs`, covering `.vnc` INI parsing,
//! password hex deobfuscation, TOML config loading, signed `.pkg` envelopes, and PNG thumbnails.

#![forbid(unsafe_code)]

use ed25519_dalek::SigningKey;
use rfb_config::{
    ConfigPriority, ConfigRegistry, SignedConfigPackage, decode_rgba_png,
    deobfuscate_vnc_password_hex, parse_vnc_file,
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

#[test]
fn fuzz_rfb_config_parsers_never_panic_on_adversarial_inputs() {
    let vk = SigningKey::from_bytes(&[7u8; 32]).verifying_key();

    let text_seeds = [
        "",
        "[Connection]\nHost=\nPort=999999999\nPassword=ZZZZ\n",
        "Host=::1\nPort=-1\nEncryption=Invalid\nViewOnly=maybe\n",
        "Encryption = 12345\nListenPort = -999\nSecurityTypes = [1, 2, 3]\n",
        r#"{"version":999,"expires_unix":-1,"algorithm":"Ed25519","payload":"","signature_b64":"!!!"}"#,
    ];
    for s in text_seeds {
        let _ = parse_vnc_file(s);
        let _ = deobfuscate_vnc_password_hex(s);
        let mut reg = ConfigRegistry::with_standard_defaults();
        let _ = reg.load_toml_str(s, ConfigPriority::UserSetting, "fuzz.toml");
        if let Ok(pkg) = serde_json::from_str::<SignedConfigPackage>(s) {
            let _ = pkg.verify_ed25519(&vk, 1_700_000_000);
        }
    }

    // Crafted malformed PNG headers (huge dimensions, truncated chunks, invalid zlib).
    let png_seeds: &[&[u8]] = &[
        b"",
        b"\x89PNG\r\n\x1a\n",
        // PNG signature + IHDR declaring 65535x65535 RGBA
        b"\x89PNG\r\n\x1a\n\x00\x00\x00\x0dIHDR\x00\x00\xff\xff\x00\x00\xff\xff\x08\x06\x00\x00\x00\x00\x00\x00\x00",
    ];
    for seed in png_seeds {
        let _ = decode_rgba_png(seed);
    }

    let mut rng = XorShift64(0x434F_4E46_4947_0007);
    let mut buf = vec![0u8; 512];
    for iter in 0..5_000usize {
        let len = usize::try_from(rng.next_u64() % 512).unwrap_or(0);
        rng.fill_bytes(&mut buf[..len]);
        if len >= 8 && iter % 4 == 0 {
            buf[..8].copy_from_slice(b"\x89PNG\r\n\x1a\n");
        }
        let _ = decode_rgba_png(&buf[..len]);
        let s = String::from_utf8_lossy(&buf[..len]);
        let _ = parse_vnc_file(&s);
        let _ = deobfuscate_vnc_password_hex(&s);
        let mut reg = ConfigRegistry::with_standard_defaults();
        let _ = reg.load_toml_str(&s, ConfigPriority::UserSetting, "fuzz.toml");
        if let Ok(pkg) = serde_json::from_str::<SignedConfigPackage>(&s) {
            let _ = pkg.verify_ed25519(&vk, 1_700_000_000);
        }
    }
}
