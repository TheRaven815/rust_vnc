//! Secret-redacted diagnostics ZIP bundle generator (`P7.6`).
//!
//! Produces a standards-compliant PKZIP v2.0 archive (pure Rust, Deflate via `flate2`/`zlib-rs`,
//! IEEE CRC-32) containing redacted logs, effective configuration summary, redacted bookmark
//! inventory, and OS/hardening system metadata.

use std::io::Write;
use std::path::Path;

use flate2::Compression;
use flate2::write::DeflateEncoder;
use serde::Serialize;

use crate::ConfigError;

/// Redaction placeholder inserted whenever a credential, password, or token is scrubbed.
pub const REDACTED_PLACEHOLDER: &str = "[REDACTED]";

/// Input data assembled into a diagnostics ZIP archive.
#[derive(Debug, Clone, Default)]
pub struct DiagnosticsBundleInput {
    /// Application version string (`branding::APP_VERSION`).
    pub app_version: String,
    /// Target OS (`std::env::consts::OS`).
    pub os: String,
    /// Target CPU architecture (`std::env::consts::ARCH`).
    pub arch: String,
    /// Optional serialized JSON of `rfb_hardening::HardeningReport`.
    pub hardening_report_json: Option<String>,
    /// Effective configuration dump (will be scrubbed before inclusion).
    pub config_summary: String,
    /// Startup & runtime logs (will be scrubbed before inclusion).
    pub logs_text: String,
    /// Bookmarks inventory JSON (will be scrubbed before inclusion).
    pub bookmarks_json: String,
    /// Extra environment / build flags metadata.
    pub build_features: Vec<String>,
}

#[derive(Debug, Serialize)]
struct SystemInfoDoc<'a> {
    app: &'static str,
    version: &'a str,
    os: &'a str,
    arch: &'a str,
    build_features: &'a [String],
    hardening_report: Option<serde_json::Value>,
}

/// Scrubs passwords, tokens, secret keys, auth headers, and embedded URL credentials from text.
#[must_use]
pub fn redact_sensitive_text(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for (idx, line) in input.lines().enumerate() {
        if idx > 0 {
            out.push('\n');
        }
        out.push_str(&redact_line(line));
    }
    if input.ends_with('\n') {
        out.push('\n');
    }
    out
}

fn redact_line(line: &str) -> String {
    // 1. Scrub `scheme://user:pass@host` embedded URL credentials (all occurrences on line).
    let mut working = redact_url_credentials(line);

    // 2. Scrub ALL `Bearer <tok>` / `Basic <b64>` inline authorization tokens on the line.
    for prefix in ["Bearer ", "bearer ", "Basic ", "basic "] {
        let mut search_from = 0usize;
        while let Some(rel) = working[search_from..].find(prefix) {
            let start = search_from + rel + prefix.len();
            let end = working[start..]
                .find(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | ',' | ';'))
                .map_or(working.len(), |r| start + r);
            working.replace_range(start..end, REDACTED_PLACEHOLDER);
            search_from = start + REDACTED_PLACEHOLDER.len();
        }
    }

    // 3. Scrub ALL sensitive `key=value` / `key: value` assignments on the line (INI, TOML, JSON, log kv).
    let sensitive_keys = [
        "password",
        "passwd",
        "vnc_password",
        "master_password",
        "passphrase",
        "secret",
        "token",
        "api_key",
        "apikey",
        "authorization",
        "private_key",
    ];
    for key in sensitive_keys {
        let mut search_from = 0usize;
        loop {
            let lower = working.to_ascii_lowercase();
            let Some(rel) = lower[search_from..].find(key) else {
                break;
            };
            let kpos = search_from + rel;
            let after_key = kpos + key.len();
            let Some(sep_rel) = find_assignment_separator(&working[after_key..]) else {
                search_from = after_key;
                continue;
            };
            let val_start = after_key + sep_rel + 1;
            let trimmed_ws = working[val_start..]
                .bytes()
                .take_while(|b| *b == b' ' || *b == b'\t')
                .count();
            let start = val_start + trimmed_ws;
            if start >= working.len() {
                break;
            }
            let bytes = working.as_bytes();
            let (end, replacement) = if bytes[start] == b'"' || bytes[start] == b'\'' {
                let quote = bytes[start];
                let mut i = start + 1;
                while i < bytes.len() {
                    if bytes[i] == b'\\' && i + 1 < bytes.len() {
                        i += 2;
                        continue;
                    }
                    if bytes[i] == quote {
                        i += 1;
                        break;
                    }
                    i += 1;
                }
                let q = char::from(quote);
                (i, format!("{q}{REDACTED_PLACEHOLDER}{q}"))
            } else {
                let end_rel = working[start..]
                    .find(|c: char| c.is_whitespace() || matches!(c, ',' | ';' | '}' | ']'))
                    .unwrap_or(working.len() - start);
                (start + end_rel, REDACTED_PLACEHOLDER.to_owned())
            };
            working.replace_range(start..end, &replacement);
            search_from = start + replacement.len();
        }
    }

    working
}

/// Scrubs PII (hostnames, friendly names, usernames, labels, scopes, IDs) from bookmark JSON
/// while keeping non-identifying diagnostic properties (port, encryption, quality, scaling).
fn redact_bookmarks_json(raw: &str) -> String {
    const PII_FIELDS: &[&str] = &["id", "host", "friendly_name", "username", "labels", "scope"];
    fn scrub_value(v: &mut serde_json::Value) {
        match v {
            serde_json::Value::Array(items) => {
                for item in items {
                    scrub_value(item);
                }
            }
            serde_json::Value::Object(map) => {
                for (k, field_val) in map.iter_mut() {
                    if PII_FIELDS.iter().any(|p| p.eq_ignore_ascii_case(k)) {
                        if !field_val.is_null() {
                            *field_val = serde_json::Value::String(REDACTED_PLACEHOLDER.to_owned());
                        }
                    } else {
                        scrub_value(field_val);
                    }
                }
            }
            _ => {}
        }
    }
    let Ok(mut val) = serde_json::from_str::<serde_json::Value>(raw) else {
        return redact_sensitive_text(raw);
    };
    scrub_value(&mut val);
    let serialized = serde_json::to_string_pretty(&val).unwrap_or_else(|_| "[]".to_owned());
    redact_sensitive_text(&serialized)
}

fn find_assignment_separator(rest: &str) -> Option<usize> {
    for (idx, b) in rest.bytes().enumerate() {
        match b {
            b'=' | b':' => return Some(idx),
            b' ' | b'\t' | b'"' | b'\'' => {}
            _ => return None,
        }
    }
    None
}

fn redact_url_credentials(line: &str) -> String {
    let mut result = line.to_owned();
    let mut search_from = 0usize;
    while let Some(rel) = result[search_from..].find("://") {
        let auth_start = search_from + rel + 3;
        let rest = &result[auth_start..];
        // Authority ends at `/`, `?`, whitespace, or quote.
        let auth_end_rel = rest
            .find(['/', '?', ' ', '\t', '"', '\'', ')'])
            .unwrap_or(rest.len());
        let authority = &rest[..auth_end_rel];
        if let Some(at_rel) = authority.rfind('@') {
            let userinfo = &authority[..at_rel];
            if userinfo.contains(':') {
                let replace_start = auth_start;
                let replace_end = auth_start + at_rel;
                result.replace_range(replace_start..replace_end, "***:[REDACTED]");
                search_from = replace_start + "***:[REDACTED]".len() + 1;
                continue;
            }
        }
        search_from = auth_start;
    }
    result
}

/// Builds a secret-redacted PKZIP v2.0 diagnostics archive in memory.
pub fn build_redacted_diagnostics_zip(
    input: &DiagnosticsBundleInput,
) -> Result<Vec<u8>, ConfigError> {
    let hardening_val = input
        .hardening_report_json
        .as_deref()
        .and_then(|s| serde_json::from_str::<serde_json::Value>(s).ok());

    let sys_doc = SystemInfoDoc {
        app: rfb_core::branding::APP_NAME,
        version: &input.app_version,
        os: &input.os,
        arch: &input.arch,
        build_features: &input.build_features,
        hardening_report: hardening_val,
    };
    let sys_json = serde_json::to_string_pretty(&sys_doc)
        .map_err(|err| ConfigError::Parse(format!("diagnostics system_info serialize: {err}")))?;

    let redacted_config = redact_sensitive_text(&input.config_summary);
    let redacted_logs = redact_sensitive_text(&input.logs_text);
    let redacted_bookmarks = redact_bookmarks_json(&input.bookmarks_json);

    let readme = "RustVNC Viewer Diagnostics Bundle\n\
        All detected passwords, tokens, authorization headers, and URL credentials have been automatically redacted.\n\
        Please review logs.txt before sharing publicly.\n";

    let entries: &[(&str, &[u8])] = &[
        ("README.txt", readme.as_bytes()),
        ("system_info.json", sys_json.as_bytes()),
        ("config_summary.toml", redacted_config.as_bytes()),
        ("bookmarks_redacted.json", redacted_bookmarks.as_bytes()),
        ("logs.txt", redacted_logs.as_bytes()),
    ];

    build_zip_archive(entries)
}

/// Writes a redacted diagnostics ZIP archive to `path`, returning total bytes written.
pub fn write_redacted_diagnostics_zip(
    path: &Path,
    input: &DiagnosticsBundleInput,
) -> Result<usize, ConfigError> {
    let bytes = build_redacted_diagnostics_zip(input)?;
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)?;
    }
    std::fs::write(path, &bytes)?;
    Ok(bytes.len())
}

/// Pure-Rust PKZIP 2.0 archive writer using raw Deflate (`flate2` / `zlib-rs`) and IEEE CRC-32.
fn build_zip_archive(entries: &[(&str, &[u8])]) -> Result<Vec<u8>, ConfigError> {
    let mut out = Vec::new();
    let mut central_dir = Vec::new();
    let mut entry_count = 0u16;

    for (name, data) in entries {
        let name_bytes = name.as_bytes();
        let name_len = u16::try_from(name_bytes.len())
            .map_err(|_| ConfigError::Parse("ZIP entry filename too long".to_owned()))?;
        let uncomp_len = u32::try_from(data.len())
            .map_err(|_| ConfigError::Parse("ZIP entry exceeds 4 GiB".to_owned()))?;
        let crc = crc32_ieee(data);

        let mut enc = DeflateEncoder::new(Vec::new(), Compression::default());
        enc.write_all(data)?;
        let compressed = enc.finish()?;
        let comp_len = u32::try_from(compressed.len())
            .map_err(|_| ConfigError::Parse("ZIP compressed entry exceeds 4 GiB".to_owned()))?;

        let local_offset = u32::try_from(out.len())
            .map_err(|_| ConfigError::Parse("ZIP archive exceeds 4 GiB".to_owned()))?;

        // Local File Header (PK\x03\x04)
        out.extend_from_slice(&0x0403_4b50u32.to_le_bytes());
        out.extend_from_slice(&20u16.to_le_bytes()); // version needed (2.0)
        out.extend_from_slice(&0x0800u16.to_le_bytes()); // UTF-8 filename flag
        out.extend_from_slice(&8u16.to_le_bytes()); // compression method: Deflate (8)
        out.extend_from_slice(&0u16.to_le_bytes()); // mod time
        out.extend_from_slice(&0x0021u16.to_le_bytes()); // mod date (1980-01-01)
        out.extend_from_slice(&crc.to_le_bytes());
        out.extend_from_slice(&comp_len.to_le_bytes());
        out.extend_from_slice(&uncomp_len.to_le_bytes());
        out.extend_from_slice(&name_len.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes()); // extra len
        out.extend_from_slice(name_bytes);
        out.extend_from_slice(&compressed);

        // Central Directory File Header (PK\x01\x02)
        central_dir.extend_from_slice(&0x0201_4b50u32.to_le_bytes());
        central_dir.extend_from_slice(&20u16.to_le_bytes()); // version made by
        central_dir.extend_from_slice(&20u16.to_le_bytes()); // version needed
        central_dir.extend_from_slice(&0x0800u16.to_le_bytes()); // UTF-8 flag
        central_dir.extend_from_slice(&8u16.to_le_bytes()); // Deflate
        central_dir.extend_from_slice(&0u16.to_le_bytes());
        central_dir.extend_from_slice(&0x0021u16.to_le_bytes());
        central_dir.extend_from_slice(&crc.to_le_bytes());
        central_dir.extend_from_slice(&comp_len.to_le_bytes());
        central_dir.extend_from_slice(&uncomp_len.to_le_bytes());
        central_dir.extend_from_slice(&name_len.to_le_bytes());
        central_dir.extend_from_slice(&0u16.to_le_bytes()); // extra len
        central_dir.extend_from_slice(&0u16.to_le_bytes()); // comment len
        central_dir.extend_from_slice(&0u16.to_le_bytes()); // disk number
        central_dir.extend_from_slice(&0u16.to_le_bytes()); // internal attrs
        central_dir.extend_from_slice(&0u32.to_le_bytes()); // external attrs
        central_dir.extend_from_slice(&local_offset.to_le_bytes());
        central_dir.extend_from_slice(name_bytes);

        entry_count = entry_count.saturating_add(1);
    }

    let cd_offset = u32::try_from(out.len())
        .map_err(|_| ConfigError::Parse("ZIP archive exceeds 4 GiB".to_owned()))?;
    let cd_size = u32::try_from(central_dir.len())
        .map_err(|_| ConfigError::Parse("ZIP central directory exceeds 4 GiB".to_owned()))?;
    out.extend_from_slice(&central_dir);

    // End of Central Directory Record (PK\x05\x06)
    out.extend_from_slice(&0x0605_4b50u32.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes()); // disk number
    out.extend_from_slice(&0u16.to_le_bytes()); // cd start disk
    out.extend_from_slice(&entry_count.to_le_bytes());
    out.extend_from_slice(&entry_count.to_le_bytes());
    out.extend_from_slice(&cd_size.to_le_bytes());
    out.extend_from_slice(&cd_offset.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes()); // comment len

    Ok(out)
}

fn crc32_ieee(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &byte in data {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
        }
    }
    !crc
}

#[cfg(test)]
mod tests {
    use std::io::Read;

    use flate2::read::DeflateDecoder;

    use super::*;

    #[test]
    fn redaction_scrubs_passwords_tokens_and_proxy_urls() {
        let raw = "\
            Host = \"192.0.2.10\"\n\
            Password=1234567890abcdef\n\
            VNC_PASSWORD=\"SuperSecret!\"\n\
            ProxyServer = \"http://alice:hunter2@proxy.corp:8080\"\n\
            Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.secret\n\
            \"api_key\": \"sk-live-99999\",\n\
            NormalLine = \"ok\"\n";

        let scrubbed = redact_sensitive_text(raw);
        assert!(scrubbed.contains("Host = \"192.0.2.10\""));
        assert!(scrubbed.contains("NormalLine = \"ok\""));
        assert!(!scrubbed.contains("1234567890abcdef"));
        assert!(!scrubbed.contains("SuperSecret!"));
        assert!(!scrubbed.contains("hunter2"));
        assert!(!scrubbed.contains("eyJhbGciOiJIUzI1NiJ9"));
        assert!(!scrubbed.contains("sk-live-99999"));
        assert!(scrubbed.contains("http://***:[REDACTED]@proxy.corp:8080"));

        // Multiple secrets on the same line must ALL be scrubbed.
        let multi = "token=first_secret password=second_secret Bearer tok1 Bearer tok2";
        let scrubbed_multi = redact_sensitive_text(multi);
        assert!(!scrubbed_multi.contains("first_secret"));
        assert!(!scrubbed_multi.contains("second_secret"));
        assert!(!scrubbed_multi.contains("tok1"));
        assert!(!scrubbed_multi.contains("tok2"));

        // Bookmark PII fields (host, friendly_name, username, labels) must be scrubbed.
        let bm = r#"[{"id":"1","host":"secret.internal","port":5900,"friendly_name":"CEO Laptop","username":"alice","labels":"prod","encryption":"PreferOn"}]"#;
        let scrubbed_bm = redact_bookmarks_json(bm);
        assert!(!scrubbed_bm.contains("secret.internal"));
        assert!(!scrubbed_bm.contains("CEO Laptop"));
        assert!(!scrubbed_bm.contains("alice"));
        assert!(!scrubbed_bm.contains("prod"));
        assert!(scrubbed_bm.contains("5900"));
        assert!(scrubbed_bm.contains("PreferOn"));
    }

    #[test]
    fn diagnostics_zip_has_valid_pkzip_structure_and_redacted_contents() -> Result<(), ConfigError>
    {
        let zip = build_redacted_diagnostics_zip(&DiagnosticsBundleInput {
            app_version: "0.1.0".to_owned(),
            os: "windows".to_owned(),
            arch: "x86_64".to_owned(),
            hardening_report_json: Some(r#"{"platform":"windows","policies":[]}"#.to_owned()),
            config_summary: "Encryption = \"AlwaysMaximum\"\nPassword = \"leaked123\"\n".to_owned(),
            logs_text: "INFO connected\nDEBUG token=topsecret999\n".to_owned(),
            bookmarks_json: r#"[{"host":"192.0.2.10","port":5900}]"#.to_owned(),
            build_features: vec!["pure-rust".to_owned()],
        })?;

        // Check PKZIP local header and EOCD magic signatures.
        assert_eq!(&zip[..4], b"PK\x03\x04");
        assert!(zip.windows(4).any(|w| w == b"PK\x01\x02"));
        assert!(zip.windows(4).any(|w| w == b"PK\x05\x06"));

        // Walk every local file entry, inflate it, and confirm secrets are gone.
        let mut cursor = 0usize;
        let mut names = Vec::new();
        while cursor + 30 <= zip.len() && &zip[cursor..cursor + 4] == b"PK\x03\x04" {
            let comp_len = usize::try_from(u32::from_le_bytes(
                zip[cursor + 18..cursor + 22].try_into().unwrap_or([0; 4]),
            ))
            .unwrap_or(0);
            let name_len = usize::from(u16::from_le_bytes(
                zip[cursor + 26..cursor + 28].try_into().unwrap_or([0; 2]),
            ));
            let extra_len = usize::from(u16::from_le_bytes(
                zip[cursor + 28..cursor + 30].try_into().unwrap_or([0; 2]),
            ));
            let name_start = cursor + 30;
            let data_start = name_start + name_len + extra_len;
            let name = std::str::from_utf8(&zip[name_start..name_start + name_len]).unwrap_or("");
            names.push(name.to_owned());

            let mut dec = DeflateDecoder::new(&zip[data_start..data_start + comp_len]);
            let mut text = String::new();
            dec.read_to_string(&mut text)?;
            assert!(!text.contains("leaked123"), "secret leaked in {name}");
            assert!(!text.contains("topsecret999"), "token leaked in {name}");
            cursor = data_start + comp_len;
        }

        assert_eq!(
            names,
            vec![
                "README.txt",
                "system_info.json",
                "config_summary.toml",
                "bookmarks_redacted.json",
                "logs.txt",
            ]
        );
        Ok(())
    }
}
