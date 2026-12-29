//! Outbound proxy support: system environment proxy (`HTTPS_PROXY` / `ALL_PROXY` / `NO_PROXY`),
//! HTTP `CONNECT` tunnel (with Basic auth), and `SOCKS5` (RFC 1928 / RFC 1929).

use std::fmt::{self, Write as _};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use rfb_core::RfbError;
use rustls::pki_types::ServerName;
use tokio_rustls::TlsConnector;
use zeroize::Zeroizing;

use crate::buffered::BufferedStream;
use crate::stream::BoxedStream;
use crate::tcp::{TcpConfig, connect_tcp};

/// Maximum HTTP `CONNECT` proxy response header length (defensive cap).
const MAX_HTTP_HEADER_LEN: usize = 8 * 1024;

/// Optional username/password credentials for an HTTP or `SOCKS5` proxy.
#[derive(Clone)]
pub struct ProxyAuth {
    /// Proxy username.
    pub username: String,
    /// Proxy password (zeroized on drop).
    pub password: Zeroizing<String>,
}

impl fmt::Debug for ProxyAuth {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProxyAuth")
            .field("username", &self.username)
            .field("password", &"[REDACTED]")
            .finish()
    }
}

/// Outbound connection proxy configuration.
#[derive(Debug, Clone, Default)]
pub enum ProxyConfig {
    /// Direct TCP connection with no proxy.
    #[default]
    Direct,
    /// Auto-detect from system environment (`ALL_PROXY`, `HTTPS_PROXY`, `HTTP_PROXY`, `NO_PROXY`).
    System,
    /// Explicit HTTP(S) `CONNECT` proxy server.
    HttpConnect {
        /// Proxy hostname or IP.
        host: String,
        /// Proxy TCP port.
        port: u16,
        /// Optional HTTP Basic authentication credentials.
        auth: Option<ProxyAuth>,
        /// Connect to the proxy over TLS (`https://` proxy URL).
        tls: bool,
    },
    /// Explicit `SOCKS5` proxy server (RFC 1928 / RFC 1929).
    Socks5 {
        /// Proxy hostname or IP.
        host: String,
        /// Proxy TCP port.
        port: u16,
        /// Optional username/password credentials.
        auth: Option<ProxyAuth>,
    },
}

impl ProxyConfig {
    /// Parses a proxy setting string (`""`/`"none"`/`"direct"`, `"system"`,
    /// `"http://[user:pass@]host:port"`, or `"socks5://[user:pass@]host:port"`).
    pub fn parse_setting(raw: &str) -> Result<Self, RfbError> {
        let trimmed = raw.trim();
        if trimmed.is_empty()
            || trimmed.eq_ignore_ascii_case("none")
            || trimmed.eq_ignore_ascii_case("direct")
        {
            return Ok(Self::Direct);
        }
        if trimmed.eq_ignore_ascii_case("system") {
            return Ok(Self::System);
        }

        let (scheme, rest) = trimmed.split_once("://").ok_or_else(|| {
            RfbError::ProtocolViolation(format!(
                "invalid proxy URL '{trimmed}' (expected http:// or socks5://)"
            ))
        })?;

        let (auth, host_port) = if let Some((userinfo, hp)) = rest.rsplit_once('@') {
            let (u, p) = userinfo.split_once(':').unwrap_or((userinfo, ""));
            (
                Some(ProxyAuth {
                    username: percent_decode(u),
                    password: Zeroizing::new(percent_decode(p)),
                }),
                hp,
            )
        } else {
            (None, rest)
        };

        let host_port = host_port.trim_end_matches('/');
        let scheme_lower = scheme.to_ascii_lowercase();
        let default_port = match scheme_lower.as_str() {
            "http" => 8080,
            "https" => 443,
            "socks5" | "socks5h" => 1080,
            other => {
                return Err(RfbError::ProtocolViolation(format!(
                    "unsupported proxy scheme '{other}'"
                )));
            }
        };

        let (host, port) = parse_proxy_host_port(host_port, default_port)?;
        match scheme_lower.as_str() {
            "http" => Ok(Self::HttpConnect {
                host,
                port,
                auth,
                tls: false,
            }),
            "https" => Ok(Self::HttpConnect {
                host,
                port,
                auth,
                tls: true,
            }),
            "socks5" | "socks5h" => Ok(Self::Socks5 { host, port, auth }),
            _ => unreachable!("scheme validated above"),
        }
    }

    /// Resolves `ProxyConfig::System` against environment variables and `NO_PROXY` rules.
    #[must_use]
    pub fn resolve_for_target(&self, target_host: &str) -> Self {
        match self {
            Self::System => detect_system_proxy(target_host),
            other => other.clone(),
        }
    }

    /// Async-safe version of [`Self::resolve_for_target`] that offloads blocking OS WPAD/PAC
    /// lookups to Tokio's blocking thread pool.
    pub async fn resolve_for_target_async(&self, target_host: &str) -> Self {
        match self {
            Self::System => {
                let host = target_host.to_owned();
                tokio::task::spawn_blocking(move || detect_system_proxy(&host))
                    .await
                    .unwrap_or(Self::Direct)
            }
            other => other.clone(),
        }
    }
}

fn percent_decode(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Some(hi), Some(lo)) = (hex_nibble(bytes[i + 1]), hex_nibble(bytes[i + 2]))
        {
            out.push((hi << 4) | lo);
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

const fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn parse_proxy_host_port(hp: &str, default_port: u16) -> Result<(String, u16), RfbError> {
    if let Some(rest) = hp.strip_prefix('[') {
        let Some((addr, after)) = rest.split_once(']') else {
            return Err(RfbError::ProtocolViolation(format!(
                "unterminated IPv6 bracket in proxy '{hp}'"
            )));
        };
        if after.is_empty() {
            return Ok((addr.to_owned(), default_port));
        }
        let port_str = after
            .strip_prefix(':')
            .ok_or_else(|| RfbError::ProtocolViolation(format!("invalid proxy host '{hp}'")))?;
        let port = port_str
            .parse::<u16>()
            .map_err(|_| RfbError::ProtocolViolation(format!("invalid proxy port '{port_str}'")))?;
        return Ok((addr.to_owned(), port));
    }

    if let Some((host, port_str)) = hp.rsplit_once(':') {
        let port = port_str
            .parse::<u16>()
            .map_err(|_| RfbError::ProtocolViolation(format!("invalid proxy port '{port_str}'")))?;
        if host.is_empty() {
            return Err(RfbError::ProtocolViolation(format!(
                "missing proxy host in '{hp}'"
            )));
        }
        return Ok((host.to_owned(), port));
    }
    if hp.is_empty() {
        return Err(RfbError::ProtocolViolation("empty proxy host".to_owned()));
    }
    Ok((hp.to_owned(), default_port))
}

fn detect_system_proxy(target_host: &str) -> ProxyConfig {
    if is_bypassed_by_no_proxy(target_host) {
        return ProxyConfig::Direct;
    }

    for var in [
        "ALL_PROXY",
        "all_proxy",
        "HTTPS_PROXY",
        "https_proxy",
        "HTTP_PROXY",
        "http_proxy",
    ] {
        if let Ok(val) = std::env::var(var) {
            let trimmed = val.trim();
            if !trimmed.is_empty()
                && let Ok(cfg) = ProxyConfig::parse_setting(trimmed)
                && !matches!(cfg, ProxyConfig::Direct | ProxyConfig::System)
            {
                tracing::info!(target: "Proxy", env = var, "Using system environment proxy");
                return cfg;
            }
        }
    }

    // Fallback to OS-native WinHTTP (WPAD / PAC auto-config + Windows manual IE proxy settings).
    let probe_url = format!("https://{target_host}/");
    let win = rfb_hardening::resolve_windows_system_proxy(&probe_url);
    if let Some(ref bypass) = win.bypass_list
        && matches_winhttp_bypass(target_host, bypass)
    {
        return ProxyConfig::Direct;
    }
    if let Some(ref list) = win.proxy_list
        && let Some(cfg) = parse_winhttp_proxy_list(list)
    {
        tracing::info!(
            target: "Proxy",
            source = ?win.source,
            "Using Windows WinHTTP/PAC system proxy"
        );
        return cfg;
    }
    ProxyConfig::Direct
}

/// Parses a Windows `WinHTTP` / `WinINET` proxy list string into a [`ProxyConfig`].
///
/// Handles:
/// - Bare `host:port` (treated as HTTP `CONNECT`)
/// - Protocol-prefixed entries (`"http=a:8080;https=b:8443;socks=c:1080"`)
/// - PAC-style directives (`"PROXY a:8080"`, `"SOCKS5 b:1080"`, `"DIRECT"`)
#[must_use]
pub fn parse_winhttp_proxy_list(raw: &str) -> Option<ProxyConfig> {
    let mut plain_http: Option<ProxyConfig> = None;
    let mut secure_proxy: Option<ProxyConfig> = None;
    let mut socks_proxy: Option<ProxyConfig> = None;

    for token in raw.split([';', ',']) {
        let entry = token.trim();
        if entry.is_empty() || entry.eq_ignore_ascii_case("direct") {
            continue;
        }

        // PAC directive syntax: "PROXY host:port" / "HTTPS host:port" / "SOCKS5 host:port"
        if let Some(rest) = entry
            .strip_prefix("HTTPS ")
            .or_else(|| entry.strip_prefix("https "))
        {
            if let Ok(cfg) = ProxyConfig::parse_setting(&format!("https://{}", rest.trim())) {
                secure_proxy.get_or_insert(cfg);
            }
            continue;
        }
        if let Some(rest) = entry
            .strip_prefix("PROXY ")
            .or_else(|| entry.strip_prefix("proxy "))
        {
            if let Ok(cfg) = ProxyConfig::parse_setting(&format!("http://{}", rest.trim())) {
                secure_proxy.get_or_insert(cfg);
            }
            continue;
        }
        if let Some(rest) = entry
            .strip_prefix("SOCKS5 ")
            .or_else(|| entry.strip_prefix("socks5 "))
            .or_else(|| entry.strip_prefix("SOCKS "))
            .or_else(|| entry.strip_prefix("socks "))
        {
            if let Ok(cfg) = ProxyConfig::parse_setting(&format!("socks5://{}", rest.trim())) {
                socks_proxy.get_or_insert(cfg);
            }
            continue;
        }

        // WinINET per-scheme syntax: "https=host:port", "http=host:port", "socks=host:port"
        if let Some((scheme, addr)) = entry.split_once('=') {
            let addr = addr.trim();
            match scheme.trim().to_ascii_lowercase().as_str() {
                "https" => {
                    let url = if addr.contains("://") {
                        addr.to_owned()
                    } else {
                        format!("http://{addr}")
                    };
                    if let Ok(cfg) = ProxyConfig::parse_setting(&url) {
                        secure_proxy = Some(cfg);
                    }
                }
                "http" => {
                    let url = if addr.contains("://") {
                        addr.to_owned()
                    } else {
                        format!("http://{addr}")
                    };
                    if let Ok(cfg) = ProxyConfig::parse_setting(&url) {
                        plain_http = Some(cfg);
                    }
                }
                "socks" | "socks5" => {
                    let url = if addr.contains("://") {
                        addr.to_owned()
                    } else {
                        format!("socks5://{addr}")
                    };
                    if let Ok(cfg) = ProxyConfig::parse_setting(&url) {
                        socks_proxy = Some(cfg);
                    }
                }
                _ => {}
            }
            continue;
        }

        // Bare host:port or full URL
        let url = if entry.contains("://") {
            entry.to_owned()
        } else {
            format!("http://{entry}")
        };
        if let Ok(cfg) = ProxyConfig::parse_setting(&url)
            && !matches!(cfg, ProxyConfig::Direct | ProxyConfig::System)
        {
            secure_proxy.get_or_insert(cfg);
        }
    }

    secure_proxy.or(socks_proxy).or(plain_http)
}

/// Evaluates Windows `WinHTTP` / `WinINET` semicolon-separated proxy bypass patterns
/// (`<local>`, exact hostnames, and `*` wildcards such as `*.corp.local`).
#[must_use]
pub fn matches_winhttp_bypass(target_host: &str, bypass_list: &str) -> bool {
    let host_lower = target_host.trim().to_ascii_lowercase();
    for rule in bypass_list.split([';', ',']) {
        let pat = rule.trim().to_ascii_lowercase();
        if pat.is_empty() {
            continue;
        }
        if pat == "*" || pat == host_lower {
            return true;
        }
        if pat == "<local>" && (!host_lower.contains('.') || host_lower == "localhost") {
            return true;
        }
        if let Some(suffix) = pat.strip_prefix("*.") {
            if host_lower == suffix || host_lower.ends_with(&format!(".{suffix}")) {
                return true;
            }
        } else if let Some(prefix) = pat.strip_suffix('*')
            && host_lower.starts_with(prefix)
        {
            return true;
        }
    }
    false
}

fn is_bypassed_by_no_proxy(target_host: &str) -> bool {
    let raw = std::env::var("NO_PROXY")
        .or_else(|_| std::env::var("no_proxy"))
        .unwrap_or_default();
    if raw.trim().is_empty() {
        return false;
    }
    let host_lower = target_host.to_ascii_lowercase();
    for entry in raw.split(',') {
        let pat = entry.trim().to_ascii_lowercase();
        if pat.is_empty() {
            continue;
        }
        if pat == "*" || host_lower == pat {
            return true;
        }
        let suffix = pat.strip_prefix('.').unwrap_or(&pat);
        if host_lower == suffix || host_lower.ends_with(&format!(".{suffix}")) {
            return true;
        }
    }
    false
}

/// Connects to `target_host:target_port`, optionally tunneling through an HTTP `CONNECT`
/// or `SOCKS5` proxy according to `proxy_cfg`.
pub async fn connect_via_proxy(
    target_host: &str,
    target_port: u16,
    tcp_cfg: &TcpConfig,
    proxy_cfg: &ProxyConfig,
) -> Result<(BoxedStream, SocketAddr), RfbError> {
    match proxy_cfg.resolve_for_target_async(target_host).await {
        ProxyConfig::Direct | ProxyConfig::System => {
            connect_tcp(target_host, target_port, tcp_cfg).await
        }
        ProxyConfig::HttpConnect {
            host,
            port,
            auth,
            tls,
        } => {
            connect_http_proxy(
                &host,
                port,
                auth.as_ref(),
                tls,
                target_host,
                target_port,
                tcp_cfg,
            )
            .await
        }
        ProxyConfig::Socks5 { host, port, auth } => {
            connect_socks5_proxy(
                &host,
                port,
                auth.as_ref(),
                target_host,
                target_port,
                tcp_cfg,
            )
            .await
        }
    }
}

async fn connect_http_proxy(
    proxy_host: &str,
    proxy_port: u16,
    auth: Option<&ProxyAuth>,
    use_tls: bool,
    target_host: &str,
    target_port: u16,
    tcp_cfg: &TcpConfig,
) -> Result<(BoxedStream, SocketAddr), RfbError> {
    let (raw_stream, proxy_addr) = connect_tcp(proxy_host, proxy_port, tcp_cfg).await?;
    let transport_stream = if use_tls {
        let mut roots = rustls::RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let tls_cfg = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|e| RfbError::ProtocolViolation(format!("proxy TLS init failed: {e}")))?
            .with_root_certificates(roots)
            .with_no_client_auth();
        let server_name = ServerName::try_from(proxy_host.to_owned()).map_err(|_| {
            RfbError::ProtocolViolation(format!("invalid HTTPS proxy host '{proxy_host}'"))
        })?;
        let connector = TlsConnector::from(Arc::new(tls_cfg));
        let tls = tokio::time::timeout(
            tcp_cfg.connect_timeout,
            connector.connect(server_name, raw_stream),
        )
        .await
        .map_err(|_| RfbError::Timeout)?
        .map_err(RfbError::Io)?;
        BoxedStream::new(tls, "https-proxy-tls")
    } else {
        raw_stream
    };
    let mut stream = BufferedStream::new(transport_stream)
        .with_timeouts(Some(tcp_cfg.connect_timeout), Some(tcp_cfg.connect_timeout));

    let authority = if target_host.contains(':') && !target_host.starts_with('[') {
        format!("[{target_host}]:{target_port}")
    } else {
        format!("{target_host}:{target_port}")
    };

    let mut req = Zeroizing::new(format!(
        "CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\nProxy-Connection: keep-alive\r\n"
    ));
    if let Some(creds) = auth {
        let pair = Zeroizing::new(format!("{}:{}", creds.username, creds.password.as_str()));
        let b64 = BASE64.encode(pair.as_bytes());
        let _ = write!(req, "Proxy-Authorization: Basic {b64}\r\n");
    }
    req.push_str("\r\n");

    stream.write_and_flush(req.as_bytes()).await?;

    // Read response header bytes until `\r\n\r\n` (bounded by MAX_HTTP_HEADER_LEN).
    let mut resp_bytes = Vec::with_capacity(256);
    while !resp_bytes.ends_with(b"\r\n\r\n") {
        if resp_bytes.len() >= MAX_HTTP_HEADER_LEN {
            return Err(RfbError::LimitExceeded {
                context: "HttpProxy.response_headers",
                actual: resp_bytes.len(),
                limit: MAX_HTTP_HEADER_LEN,
            });
        }
        resp_bytes.push(stream.read_u8().await?);
    }

    let resp_text = String::from_utf8_lossy(&resp_bytes);
    let status_line = resp_text.lines().next().unwrap_or("");
    let status_code = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|code| code.parse::<u16>().ok())
        .unwrap_or(0);

    if !(200..300).contains(&status_code) {
        return Err(RfbError::ProtocolViolation(format!(
            "HTTP CONNECT proxy rejected tunnel to {authority}: '{status_line}'"
        )));
    }

    tracing::info!(target: "Proxy", %proxy_addr, %authority, "HTTP CONNECT tunnel established");
    let tunneled = stream.into_inner_flushed().await?;
    Ok((tunneled, proxy_addr))
}

async fn connect_socks5_proxy(
    proxy_host: &str,
    proxy_port: u16,
    auth: Option<&ProxyAuth>,
    target_host: &str,
    target_port: u16,
    tcp_cfg: &TcpConfig,
) -> Result<(BoxedStream, SocketAddr), RfbError> {
    let (raw_stream, proxy_addr) = connect_tcp(proxy_host, proxy_port, tcp_cfg).await?;
    let mut stream = BufferedStream::new(raw_stream)
        .with_timeouts(Some(tcp_cfg.connect_timeout), Some(tcp_cfg.connect_timeout));

    // 1. RFC 1928 method negotiation
    if auth.is_some() {
        stream.write_and_flush(&[0x05, 0x02, 0x00, 0x02]).await?;
    } else {
        stream.write_and_flush(&[0x05, 0x01, 0x00]).await?;
    }

    let mut method_resp = [0u8; 2];
    stream.read_exact(&mut method_resp).await?;
    if method_resp[0] != 0x05 {
        return Err(RfbError::ProtocolViolation(format!(
            "unexpected SOCKS version {}",
            method_resp[0]
        )));
    }
    match method_resp[1] {
        0x00 => {}
        0x02 => {
            let Some(creds) = auth else {
                return Err(RfbError::AuthFailed {
                    reason: "SOCKS5 proxy requires username/password".to_owned(),
                });
            };
            socks5_userpass_auth(&mut stream, creds).await?;
        }
        0xFF => {
            return Err(RfbError::AuthFailed {
                reason: "SOCKS5 proxy rejected all authentication methods".to_owned(),
            });
        }
        other => {
            return Err(RfbError::ProtocolViolation(format!(
                "unsupported SOCKS5 auth method {other:#x}"
            )));
        }
    }

    // 2. RFC 1928 CONNECT request
    let mut req = Vec::with_capacity(6 + target_host.len());
    req.extend_from_slice(&[0x05, 0x01, 0x00]); // VER=5, CMD=CONNECT, RSV=0
    if let Ok(ip) = target_host.parse::<IpAddr>() {
        match ip {
            IpAddr::V4(v4) => {
                req.push(0x01);
                req.extend_from_slice(&v4.octets());
            }
            IpAddr::V6(v6) => {
                req.push(0x04);
                req.extend_from_slice(&v6.octets());
            }
        }
    } else {
        let host_bytes = target_host.as_bytes();
        let host_len = u8::try_from(host_bytes.len()).map_err(|_| RfbError::LimitExceeded {
            context: "Socks5.domain",
            actual: host_bytes.len(),
            limit: usize::from(u8::MAX),
        })?;
        req.push(0x03);
        req.push(host_len);
        req.extend_from_slice(host_bytes);
    }
    req.extend_from_slice(&target_port.to_be_bytes());
    stream.write_and_flush(&req).await?;

    // 3. RFC 1928 CONNECT reply
    read_socks5_connect_reply(&mut stream).await?;

    tracing::info!(
        target: "Proxy",
        %proxy_addr,
        %target_host,
        target_port,
        "SOCKS5 tunnel established"
    );
    let tunneled = stream.into_inner_flushed().await?;
    Ok((tunneled, proxy_addr))
}

async fn read_socks5_connect_reply(stream: &mut BufferedStream) -> Result<(), RfbError> {
    let mut hdr = [0u8; 4];
    stream.read_exact(&mut hdr).await?;
    if hdr[0] != 0x05 {
        return Err(RfbError::ProtocolViolation(format!(
            "invalid SOCKS5 reply version {}",
            hdr[0]
        )));
    }
    if hdr[1] != 0x00 {
        return Err(RfbError::ProtocolViolation(format!(
            "SOCKS5 CONNECT failed with reply code {:#04x}",
            hdr[1]
        )));
    }

    match hdr[3] {
        0x01 => {
            let mut skip = [0u8; 6];
            stream.read_exact(&mut skip).await?;
        }
        0x03 => {
            let len = usize::from(stream.read_u8().await?);
            let _ = stream
                .read_vec_bounded(len + 2, 260, "Socks5.bind_domain")
                .await?;
        }
        0x04 => {
            let mut skip = [0u8; 18];
            stream.read_exact(&mut skip).await?;
        }
        other => {
            return Err(RfbError::ProtocolViolation(format!(
                "invalid SOCKS5 BND.ATYP {other:#x}"
            )));
        }
    }
    Ok(())
}

async fn socks5_userpass_auth(
    stream: &mut BufferedStream,
    creds: &ProxyAuth,
) -> Result<(), RfbError> {
    let u = creds.username.as_bytes();
    let p = creds.password.as_bytes();
    let ulen = u8::try_from(u.len()).map_err(|_| RfbError::LimitExceeded {
        context: "Socks5.username",
        actual: u.len(),
        limit: usize::from(u8::MAX),
    })?;
    let plen = u8::try_from(p.len()).map_err(|_| RfbError::LimitExceeded {
        context: "Socks5.password",
        actual: p.len(),
        limit: usize::from(u8::MAX),
    })?;

    let mut msg = Zeroizing::new(Vec::with_capacity(3 + u.len() + p.len()));
    msg.push(0x01); // RFC 1929 subnegotiation version 1
    msg.push(ulen);
    msg.extend_from_slice(u);
    msg.push(plen);
    msg.extend_from_slice(p);
    stream.write_and_flush(&msg).await?;

    let mut resp = [0u8; 2];
    stream.read_exact(&mut resp).await?;
    if resp[1] != 0x00 {
        return Err(RfbError::AuthFailed {
            reason: format!(
                "SOCKS5 username/password authentication failed (status={})",
                resp[1]
            ),
        });
    }
    Ok(())
}
