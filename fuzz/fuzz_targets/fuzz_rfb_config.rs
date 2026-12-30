#![no_main]
#![forbid(unsafe_code)]

use libfuzzer_sys::fuzz_target;
use rfb_config::{
    ConfigPriority, ConfigRegistry, decode_rgba_png, deobfuscate_vnc_password_hex, parse_vnc_file,
};

fuzz_target!(|data: &[u8]| {
    // 1. Pure-Rust PNG thumbnail decoder (untrusted zlib / chunk framing).
    let _ = decode_rgba_png(data);

    // 2. UTF-8 text parsers: `.vnc` INI, hex password deobfuscation, TOML config.
    if let Ok(text) = std::str::from_utf8(data) {
        let _ = parse_vnc_file(text);
        let _ = deobfuscate_vnc_password_hex(text);

        let mut reg = ConfigRegistry::with_standard_defaults();
        let _ = reg.load_toml_str(text, ConfigPriority::UserSetting, "fuzz.toml");
    }
});
