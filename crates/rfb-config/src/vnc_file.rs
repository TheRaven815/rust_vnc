//! `.vnc` INI-style connection profile parser and exporter (`RealVNC` / `TigerVNC` compatible).
//!
//! Includes legacy VNC fixed-key DES password obfuscation/deobfuscation with an explicit
//! security warning — callers should prefer OS Keyring or the Master Password vault.

use std::collections::BTreeMap;
use std::fmt::{self, Write as _};

use des::Des;
use des::cipher::{Block, BlockCipherDecrypt, BlockCipherEncrypt, KeyInit};
use rfb_core::branding;
use zeroize::Zeroizing;

use crate::ConfigError;

/// Classic `RealVNC`/`TigerVNC` fixed 8-byte DES obfuscation key (`23, 82, 107, 6, 35, 78, 88, 7`).
///
/// **NOT cryptographically secure** — anyone with access to the `.vnc` file can reverse it!
const VNC_OBFUSCATION_KEY: [u8; 8] = [0x17, 0x52, 0x6B, 0x06, 0x23, 0x4E, 0x58, 0x07];

/// Parsed `.vnc` connection file.
#[derive(Clone, Default)]
pub struct VncConnectionFile {
    /// Target host (may include `:port` or `:display`).
    pub host: String,
    /// Optional separate `Port=` override.
    pub port: Option<u16>,
    /// Friendly display name.
    pub friendly_name: Option<String>,
    /// Default username (`UserName=`).
    pub username: Option<String>,
    /// Scaling mode (`Scaling=`).
    pub scaling: Option<String>,
    /// Quality level (`Quality=`).
    pub quality: Option<String>,
    /// Encryption policy (`Encryption=`).
    pub encryption: Option<String>,
    /// View-only flag (`ViewOnly=`).
    pub view_only: Option<bool>,
    /// Shared flag (`Shared=`).
    pub shared: Option<bool>,
    /// Deobfuscated password from legacy `Password=` hex field, if present.
    pub password: Option<Zeroizing<String>>,
    /// Any additional preserved key/value entries.
    pub extra: BTreeMap<String, String>,
}

impl fmt::Debug for VncConnectionFile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VncConnectionFile")
            .field("host", &self.host)
            .field("port", &self.port)
            .field("friendly_name", &self.friendly_name)
            .field("username", &self.username)
            .field("encryption", &self.encryption)
            .field("password", &self.password.as_ref().map(|_| "[REDACTED]"))
            .finish_non_exhaustive()
    }
}

impl VncConnectionFile {
    /// Resolves the effective `host:port` connection target string, preserving IPv6 brackets
    /// and separate `Port=` entries.
    #[must_use]
    pub fn effective_target(&self) -> String {
        let host = self.host.trim();
        let default_port = self.port.unwrap_or(branding::DEFAULT_RFB_PORT);
        if host.starts_with('[') {
            // Bracketed IPv6: `[addr]:port`, `[addr]::port`, or `[addr]`.
            if host.contains("]:") {
                host.to_owned()
            } else {
                format!("{host}:{default_port}")
            }
        } else if host.matches(':').count() > 1 {
            // Bare IPv6 address (e.g. `::1` or `2001:db8::1`) with optional `Port=`.
            format!("[{host}]:{default_port}")
        } else if host.contains(':') {
            // IPv4/hostname already carrying `:port` or `:display`.
            host.to_owned()
        } else {
            format!("{host}:{default_port}")
        }
    }
}

/// Parses a `.vnc` INI-like file (`[Connection]` / `[Options]` sections or flat `Key=Value` lines).
pub fn parse_vnc_file(input: &str) -> Result<VncConnectionFile, ConfigError> {
    let mut file = VncConnectionFile::default();

    for raw_line in input.lines() {
        let line = raw_line.trim();
        if line.is_empty()
            || line.starts_with('#')
            || line.starts_with(';')
            || (line.starts_with('[') && line.ends_with(']'))
        {
            continue;
        }
        let Some((k, v)) = line.split_once('=') else {
            return Err(ConfigError::Parse(format!(
                "invalid .vnc line (missing '='): {line}"
            )));
        };
        let key = k.trim();
        let val = v.trim();

        match key.to_ascii_lowercase().as_str() {
            "host" => val.clone_into(&mut file.host),
            "port" => {
                if !val.is_empty() {
                    let parsed = val.parse::<u16>().map_err(|_| {
                        ConfigError::Parse(format!("invalid Port value in .vnc file: '{val}'"))
                    })?;
                    file.port = Some(parsed);
                }
            }
            "friendlyname" => file.friendly_name = Some(val.to_owned()),
            "username" => {
                if !val.is_empty() {
                    file.username = Some(val.to_owned());
                }
            }
            "scaling" => file.scaling = Some(val.to_owned()),
            "quality" => file.quality = Some(val.to_owned()),
            "encryption" => file.encryption = Some(val.to_owned()),
            "viewonly" => file.view_only = parse_vnc_bool(val),
            "shared" => file.shared = parse_vnc_bool(val),
            "password" => {
                if !val.is_empty() {
                    tracing::warn!(
                        target: "VncFile",
                        "Imported legacy DES-obfuscated Password from .vnc file; \
                         prefer OS Keyring or Master Password vault instead"
                    );
                    file.password = Some(deobfuscate_vnc_password_hex(val)?);
                }
            }
            _ => {
                file.extra.insert(key.to_owned(), val.to_owned());
            }
        }
    }

    if file.host.is_empty() {
        return Err(ConfigError::Parse(
            ".vnc file is missing required 'Host=' entry".to_owned(),
        ));
    }
    Ok(file)
}

/// Formats a [`VncConnectionFile`] into standard `.vnc` INI text.
///
/// Set `include_obfuscated_password` to `false` (recommended) to omit the weak DES `Password=` line.
#[must_use]
pub fn format_vnc_file(file: &VncConnectionFile, include_obfuscated_password: bool) -> String {
    let mut out = String::from("[Connection]\n");
    let _ = writeln!(out, "Host={}", file.host);
    if let Some(port) = file.port {
        let _ = writeln!(out, "Port={port}");
    }
    if let Some(name) = &file.friendly_name {
        let _ = writeln!(out, "FriendlyName={name}");
    }
    if let Some(user) = &file.username {
        let _ = writeln!(out, "UserName={user}");
    }
    if include_obfuscated_password && let Some(pw) = &file.password {
        let _ = writeln!(out, "Password={}", obfuscate_vnc_password_hex(pw.as_str()));
    }

    out.push_str("\n[Options]\n");
    if let Some(enc) = &file.encryption {
        let _ = writeln!(out, "Encryption={enc}");
    }
    if let Some(scaling) = &file.scaling {
        let _ = writeln!(out, "Scaling={scaling}");
    }
    if let Some(quality) = &file.quality {
        let _ = writeln!(out, "Quality={quality}");
    }
    if let Some(vo) = file.view_only {
        let _ = writeln!(out, "ViewOnly={}", u8::from(vo));
    }
    if let Some(sh) = file.shared {
        let _ = writeln!(out, "Shared={}", u8::from(sh));
    }
    for (k, v) in &file.extra {
        let _ = writeln!(out, "{k}={v}");
    }
    out
}

/// Obfuscates an up-to-8-byte VNC password into the legacy 16-char hex string used by `.vnc` files.
#[must_use]
pub fn obfuscate_vnc_password_hex(password: &str) -> String {
    let mut block = Zeroizing::new([0u8; 8]);
    let bytes = password.as_bytes();
    let copy_len = bytes.len().min(8);
    block[..copy_len].copy_from_slice(&bytes[..copy_len]);

    let cipher = Des::new_from_slice(&VNC_OBFUSCATION_KEY)
        .unwrap_or_else(|_| unreachable!("static 8-byte DES key"));
    cipher.encrypt_block((&mut *block).into());
    hex::encode(*block)
}

/// Reverses the legacy `.vnc` 16-char DES-obfuscated hex password.
pub fn deobfuscate_vnc_password_hex(hex_str: &str) -> Result<Zeroizing<String>, ConfigError> {
    let bytes = hex::decode(hex_str.trim())
        .map_err(|err| ConfigError::Parse(format!("invalid hex in .vnc Password: {err}")))?;
    let mut block = Block::<Des>::try_from(bytes.as_slice()).map_err(|_| {
        ConfigError::Parse(format!(
            ".vnc Password must decode to 8 bytes, got {}",
            bytes.len()
        ))
    })?;

    let cipher = Des::new_from_slice(&VNC_OBFUSCATION_KEY)
        .unwrap_or_else(|_| unreachable!("static 8-byte DES key"));
    cipher.decrypt_block(&mut block);
    let end = block.iter().position(|&b| b == 0).unwrap_or(block.len());
    let text = String::from_utf8_lossy(&block[..end]).into_owned();
    Ok(Zeroizing::new(text))
}

fn parse_vnc_bool(val: &str) -> Option<bool> {
    match val.trim().to_ascii_lowercase().as_str() {
        "1" | "true" | "yes" | "on" => Some(true),
        "0" | "false" | "no" | "off" => Some(false),
        _ => None,
    }
}
