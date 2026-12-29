//! Custom URI scheme (`rustvnc://`) parser and OS file/URI association descriptors (P4.1.5).

use std::path::PathBuf;

use rfb_core::branding;

/// Parsed connection launch parameters extracted from a `rustvnc://` (or `vnc://`) URI.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedVncUri {
    /// Target host (IPv4, hostname, or bracketed IPv6).
    pub host: String,
    /// Target port (`5900` by default).
    pub port: u16,
    /// Optional username from `user@host` or `?username=...`.
    pub username: Option<String>,
    /// Optional encryption policy (`AlwaysMaximum`, `PreferOn`, `PreferOff`, `AlwaysOff`).
    pub encryption: Option<String>,
    /// Optional view-only override (`?view_only=true`).
    pub view_only: Option<bool>,
    /// Optional shared session override (`?shared=false`).
    pub shared: Option<bool>,
    /// Optional quality preset (`?quality=High`).
    pub quality: Option<String>,
}

impl ParsedVncUri {
    /// Formats the canonical `host:port` target string.
    #[must_use]
    pub fn target_string(&self) -> String {
        if self.host.contains(':') && !self.host.starts_with('[') {
            format!("[{}]:{}", self.host, self.port)
        } else {
            format!("{}:{}", self.host, self.port)
        }
    }
}

/// Parses a `rustvnc://[user@]host[:port][?query]` (or `vnc://...`) URI.
///
/// Returns `None` if `input` does not start with a supported VNC URI scheme or has an empty host.
#[must_use]
pub fn parse_vnc_uri(input: &str) -> Option<ParsedVncUri> {
    let trimmed = input.trim();
    let custom_prefix = format!("{}://", branding::URI_SCHEME);
    let rest = strip_prefix_ignore_case(trimmed, &custom_prefix)
        .or_else(|| strip_prefix_ignore_case(trimmed, "vnc://"))?;

    let (authority_and_path, query) = match rest.split_once('?') {
        Some((a, q)) => (a, Some(q)),
        None => (rest, None),
    };
    let authority = authority_and_path.split('/').next().unwrap_or("").trim();
    if authority.is_empty() {
        return None;
    }

    let (mut username, host_port) = match authority.rsplit_once('@') {
        Some((user_part, hp)) => {
            let user = percent_decode(user_part.split(':').next().unwrap_or(user_part));
            let user_opt = (!user.is_empty()).then_some(user);
            (user_opt, hp)
        }
        None => (None, authority),
    };

    let (host, port) = split_host_port(host_port)?;
    if host.is_empty() {
        return None;
    }

    let mut encryption = None;
    let mut view_only = None;
    let mut shared = None;
    let mut quality = None;

    if let Some(q) = query {
        for pair in q.split('&') {
            if let Some((k, v)) = pair.split_once('=') {
                let key = k.trim().to_ascii_lowercase();
                let val = percent_decode(v.trim());
                match key.as_str() {
                    "user" | "username" if !val.is_empty() => username = Some(val),
                    "encryption" if !val.is_empty() => encryption = Some(val),
                    "view_only" | "viewonly" => view_only = parse_bool(&val),
                    "shared" => shared = parse_bool(&val),
                    "quality" if !val.is_empty() => quality = Some(val),
                    _ => {}
                }
            }
        }
    }

    Some(ParsedVncUri {
        host,
        port,
        username,
        encryption,
        view_only,
        shared,
        quality,
    })
}

/// Parses a `file://` URI (as passed by desktop file managers via `%u`) into a local [`PathBuf`].
///
/// Handles `file:///path/to/file.vnc`, `file://localhost/path`, percent-encoded UTF-8 sequences
/// (e.g. `%20`), and Windows drive URIs (`file:///C:/Users/...`).
#[must_use]
pub fn parse_file_uri(input: &str) -> Option<PathBuf> {
    let trimmed = input.trim();
    let rest = strip_prefix_ignore_case(trimmed, "file://")?;
    let path_part = if let Some(after_local) = strip_prefix_ignore_case(rest, "localhost/") {
        format!("/{after_local}")
    } else if rest.starts_with('/') {
        rest.to_owned()
    } else {
        return None;
    };
    let decoded = percent_decode(&path_part);
    if decoded.is_empty() {
        return None;
    }
    // On Windows, `file:///C:/foo` has a leading slash before the drive letter.
    #[cfg(windows)]
    {
        let bytes = decoded.as_bytes();
        if bytes.len() >= 3
            && bytes[0] == b'/'
            && bytes[1].is_ascii_alphabetic()
            && bytes[2] == b':'
        {
            return Some(PathBuf::from(&decoded[1..]));
        }
    }
    Some(PathBuf::from(decoded))
}

/// `str::strip_prefix` that ignores ASCII case. `get` keeps multi-byte input from panicking.
fn strip_prefix_ignore_case<'a>(s: &'a str, prefix: &str) -> Option<&'a str> {
    s.get(..prefix.len())?
        .eq_ignore_ascii_case(prefix)
        .then(|| &s[prefix.len()..])
}

/// Generates a Windows HKCU `.reg` registration script for `rustvnc://` URLs and `.vnc` files.
#[must_use]
pub fn generate_windows_registration_reg(exe_path: &str) -> String {
    let escaped = exe_path.replace('\\', "\\\\");
    let scheme = branding::URI_SCHEME;
    let display = branding::APP_DISPLAY_NAME;
    format!(
        "Windows Registry Editor Version 5.00\r\n\r\n\
[HKEY_CURRENT_USER\\Software\\Classes\\{scheme}]\r\n\
@=\"URL:{display} Protocol\"\r\n\
\"URL Protocol\"=\"\"\r\n\r\n\
[HKEY_CURRENT_USER\\Software\\Classes\\{scheme}\\shell\\open\\command]\r\n\
@=\"\\\"{escaped}\\\" open \\\"%1\\\"\"\r\n\r\n\
[HKEY_CURRENT_USER\\Software\\Classes\\.vnc]\r\n\
@=\"RustVNC.Profile\"\r\n\r\n\
[HKEY_CURRENT_USER\\Software\\Classes\\RustVNC.Profile]\r\n\
@=\"{display} Connection Profile\"\r\n\r\n\
[HKEY_CURRENT_USER\\Software\\Classes\\RustVNC.Profile\\shell\\open\\command]\r\n\
@=\"\\\"{escaped}\\\" open \\\"%1\\\"\"\r\n"
    )
}

fn split_host_port(hp: &str) -> Option<(String, u16)> {
    if let Some(after_open) = hp.strip_prefix('[') {
        let (addr, remainder) = after_open.split_once(']')?;
        if remainder.is_empty() {
            return Some((addr.to_owned(), branding::DEFAULT_RFB_PORT));
        }
        let port_str = remainder.strip_prefix(':')?;
        let port = port_str.parse::<u16>().ok()?;
        return Some((addr.to_owned(), port));
    }
    if let Some((h, p)) = hp.rsplit_once(':')
        && let Ok(port) = p.parse::<u16>()
    {
        return Some((h.to_owned(), port));
    }
    Some((hp.to_owned(), branding::DEFAULT_RFB_PORT))
}

fn parse_bool(s: &str) -> Option<bool> {
    match s.to_ascii_lowercase().as_str() {
        "1" | "true" | "yes" | "on" => Some(true),
        "0" | "false" | "no" | "off" => Some(false),
        _ => None,
    }
}

fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let Ok(pair) = std::str::from_utf8(&bytes[i + 1..i + 3])
            && let Ok(val) = u8::from_str_radix(pair, 16)
        {
            out.push(val);
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_rustvnc_and_vnc_uris_with_ipv6_and_query() {
        let u = parse_vnc_uri(
            "rustvnc://testuser@192.0.2.10:5901?encryption=AlwaysMaximum&view_only=true&quality=High",
        );
        assert_eq!(
            u,
            Some(ParsedVncUri {
                host: "192.0.2.10".to_owned(),
                port: 5901,
                username: Some("testuser".to_owned()),
                encryption: Some("AlwaysMaximum".to_owned()),
                view_only: Some(true),
                shared: None,
                quality: Some("High".to_owned()),
            })
        );

        let ipv6 = parse_vnc_uri("vnc://[::1]:5900");
        assert_eq!(
            ipv6.as_ref().map(ParsedVncUri::target_string).as_deref(),
            Some("[::1]:5900")
        );

        assert!(parse_vnc_uri("https://example.com").is_none());
    }

    #[test]
    fn non_ascii_input_is_parsed_without_panicking() {
        // A multi-byte character starts before and ends after every candidate prefix length.
        for input in [
            "",
            "şube",
            "vnc:/ş",
            "müdür",
            "rustvnc:/şube",
            "ğğğğğğğğğğ",
            "vnc://",
            "%ş",
        ] {
            assert_eq!(parse_vnc_uri(input), None, "{input:?}");
        }
        let host = |uri| parse_vnc_uri(uri).map(|u| u.host);
        assert_eq!(host("vnc://şube.example").as_deref(), Some("şube.example"));
        assert_eq!(host("RustVNC://ğ:5901").as_deref(), Some("ğ"));
        assert_eq!(host("vnc://%ş@ü").as_deref(), Some("ü"));
    }

    #[test]
    fn generates_windows_registration_script() {
        let reg = generate_windows_registration_reg(r"C:\Program Files\RustVNC\rustvnc.exe");
        assert!(reg.contains("Software\\Classes\\rustvnc"));
        assert!(reg.contains("Software\\Classes\\.vnc"));
        assert!(reg.contains("C:\\\\Program Files\\\\RustVNC\\\\rustvnc.exe"));
    }
}
