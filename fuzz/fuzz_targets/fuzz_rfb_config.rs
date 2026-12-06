#![no_main]
#![forbid(unsafe_code)]

use ed25519_dalek::SigningKey;
use libfuzzer_sys::fuzz_target;
use rfb_config::{
    ConfigPriority, ConfigRegistry, SignedConfigPackage, decode_rgba_png,
    deobfuscate_vnc_password_hex, parse_vnc_file,
};

fuzz_target!(|data: &[u8]| {
    // 1. Pure-Rust PNG thumbnail decoder (untrusted zlib / chunk framing).
    let _ = decode_rgba_png(data);

    // 2. UTF-8 text parsers: `.vnc` INI, hex password deobfuscation, TOML config, signed `.pkg`.
    if let Ok(text) = std::str::from_utf8(data) {
        let _ = parse_vnc_file(text);
        let _ = deobfuscate_vnc_password_hex(text);

        let mut reg = ConfigRegistry::with_standard_defaults();
        let _ = reg.load_toml_str(text, ConfigPriority::UserSetting, "fuzz.toml");

        if let Ok(pkg) = serde_json::from_str::<SignedConfigPackage>(text) {
            let vk = SigningKey::from_bytes(&[7u8; 32]).verifying_key();
            let _ = pkg.verify_ed25519(&vk, 1_700_000_000);
        }
    }
});
