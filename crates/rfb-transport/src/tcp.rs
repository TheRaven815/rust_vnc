//! Dual-stack TCP connection management (`TCP_NODELAY`, keepalive, timeouts, target parsing).

use std::net::SocketAddr;
use std::time::Duration;

use rfb_core::{RfbError, branding};
use socket2::{SockRef, TcpKeepalive};
use tokio::net::{TcpStream, lookup_host};
use tokio::time::timeout;

use crate::stream::BoxedStream;

/// Configuration parameters for outbound TCP connections.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TcpConfig {
    /// Maximum time to establish a TCP connection.
    pub connect_timeout: Duration,
    /// Enable `TCP_NODELAY` (disables Nagle's algorithm for low-latency input events).
    pub nodelay: bool,
    /// Optional TCP keepalive idle time.
    pub keepalive_time: Option<Duration>,
    /// Optional TCP keepalive probe interval.
    pub keepalive_interval: Option<Duration>,
}

impl Default for TcpConfig {
    fn default() -> Self {
        Self {
            connect_timeout: Duration::from_secs(15),
            nodelay: true,
            keepalive_time: Some(Duration::from_secs(30)),
            keepalive_interval: Some(Duration::from_secs(10)),
        }
    }
}

/// Parses a VNC target string into `(host, port)`.
///
/// Supports:
/// - `host` -> `(host, default_port)`
/// - `host:5901` -> `(host, 5901)`
/// - `host:1` (VNC display number `< 100`) -> `(host, 5900 + 1)`
/// - `host::5901` (explicit port syntax used by `RealVNC`/`TigerVNC`) -> `(host, 5901)`
/// - `[::1]:5900` or `[::1]` (bracketed IPv6)
pub fn parse_target(target: &str, default_port: u16) -> Result<(String, u16), RfbError> {
    let trimmed = target.trim();
    if trimmed.is_empty() {
        return Err(RfbError::ProtocolViolation(
            "empty target host string".to_owned(),
        ));
    }

    // Bracketed IPv6: `[addr]`, `[addr]:port`, or `[addr]::port`.
    if let Some(rest) = trimmed.strip_prefix('[') {
        let Some((addr, after)) = rest.split_once(']') else {
            return Err(RfbError::ProtocolViolation(format!(
                "unterminated IPv6 bracket in target '{trimmed}'"
            )));
        };
        if after.is_empty() {
            return Ok((addr.to_owned(), default_port));
        }
        if let Some(port_str) = after.strip_prefix("::") {
            let port = parse_port(port_str)?;
            return Ok((addr.to_owned(), port));
        }
        if let Some(port_str) = after.strip_prefix(':') {
            let port = parse_vnc_port_or_display(port_str)?;
            return Ok((addr.to_owned(), port));
        }
        return Err(RfbError::ProtocolViolation(format!(
            "invalid suffix '{after}' after IPv6 address in '{trimmed}'"
        )));
    }

    // Explicit `host::port` syntax (always literal port, never display offset).
    if let Some((host, port_str)) = trimmed.rsplit_once("::")
        && !host.is_empty()
        && !host.contains(':')
        && !port_str.contains(':')
        && !port_str.is_empty()
    {
        let port = parse_port(port_str)?;
        return Ok((host.to_owned(), port));
    }

    // Bare IPv6 address (contains multiple colons without brackets) -> use default port.
    if trimmed.matches(':').count() > 1 {
        return Ok((trimmed.to_owned(), default_port));
    }

    // `host:port` or `host:display`
    if let Some((host, port_str)) = trimmed.rsplit_once(':') {
        if host.is_empty() {
            return Err(RfbError::ProtocolViolation(format!(
                "missing hostname before ':' in '{trimmed}'"
            )));
        }
        let port = parse_vnc_port_or_display(port_str)?;
        return Ok((host.to_owned(), port));
    }

    Ok((trimmed.to_owned(), default_port))
}

fn parse_port(s: &str) -> Result<u16, RfbError> {
    let port: u16 = s
        .parse()
        .map_err(|_| RfbError::ProtocolViolation(format!("invalid TCP port number '{s}'")))?;
    if port == 0 {
        return Err(RfbError::ProtocolViolation(
            "TCP port cannot be 0".to_owned(),
        ));
    }
    Ok(port)
}

fn parse_vnc_port_or_display(s: &str) -> Result<u16, RfbError> {
    let raw: u16 = s.parse().map_err(|_| {
        RfbError::ProtocolViolation(format!("invalid port or display number '{s}'"))
    })?;
    if raw < 100 {
        Ok(branding::DEFAULT_RFB_PORT + raw)
    } else {
        Ok(raw)
    }
}

/// Interleaves IPv6 and IPv4 addresses per RFC 8305 (Happy Eyeballs) so a blackholed address
/// family never blocks the alternate family for a full connect timeout.
fn interleave_dual_stack(addrs: Vec<SocketAddr>) -> Vec<SocketAddr> {
    let mut v6 = Vec::new();
    let mut v4 = Vec::new();
    for addr in addrs {
        if addr.is_ipv6() {
            v6.push(addr);
        } else {
            v4.push(addr);
        }
    }
    let mut out = Vec::with_capacity(v6.len() + v4.len());
    let (mut i6, mut i4) = (v6.into_iter(), v4.into_iter());
    loop {
        let a = i6.next();
        let b = i4.next();
        if a.is_none() && b.is_none() {
            break;
        }
        if let Some(addr) = a {
            out.push(addr);
        }
        if let Some(addr) = b {
            out.push(addr);
        }
    }
    out
}

/// Connects to `host:port` using RFC 8305 Happy Eyeballs (staggered parallel IPv6/IPv4 attempts)
/// with `TCP_NODELAY`, TCP keepalive, and timeout enforcement.
pub async fn connect_tcp(
    host: &str,
    port: u16,
    config: &TcpConfig,
) -> Result<(BoxedStream, SocketAddr), RfbError> {
    const HAPPY_EYEBALLS_DELAY: Duration = Duration::from_millis(250);

    let raw_addrs: Vec<SocketAddr> = timeout(config.connect_timeout, lookup_host((host, port)))
        .await
        .map_err(|_| RfbError::Timeout)?
        .map_err(RfbError::Io)?
        .collect();

    if raw_addrs.is_empty() {
        return Err(RfbError::Io(std::io::Error::new(
            std::io::ErrorKind::AddrNotAvailable,
            format!("DNS lookup for {host}:{port} returned no addresses"),
        )));
    }

    let addrs = interleave_dual_stack(raw_addrs);
    if addrs.len() == 1 {
        let addr = addrs[0];
        let stream = timeout(config.connect_timeout, TcpStream::connect(addr))
            .await
            .map_err(|_| RfbError::Timeout)?
            .map_err(RfbError::Io)?;
        configure_socket(&stream, config)?;
        tracing::info!(target: "TcpTransport", %addr, nodelay = config.nodelay, "TCP connected");
        return Ok((BoxedStream::new(stream, "tcp"), addr));
    }

    let mut join_set = tokio::task::JoinSet::new();
    let mut next_idx = 0usize;
    let mut last_err = None;
    let per_attempt_timeout = config.connect_timeout;

    // Launch the first attempt immediately, then stagger subsequent attempts by 250ms
    // (or immediately when an in-flight attempt fails).
    let spawn_next = |set: &mut tokio::task::JoinSet<(SocketAddr, Result<TcpStream, RfbError>)>,
                      idx: &mut usize| {
        if let Some(&addr) = addrs.get(*idx) {
            *idx += 1;
            tracing::debug!(target: "TcpTransport", %addr, "Attempting TCP connection");
            set.spawn(async move {
                let res = match timeout(per_attempt_timeout, TcpStream::connect(addr)).await {
                    Ok(Ok(stream)) => Ok(stream),
                    Ok(Err(err)) => Err(RfbError::Io(err)),
                    Err(_) => Err(RfbError::Timeout),
                };
                (addr, res)
            });
            true
        } else {
            false
        }
    };

    spawn_next(&mut join_set, &mut next_idx);

    while !join_set.is_empty() {
        if next_idx < addrs.len() {
            tokio::select! {
                res = join_set.join_next() => {
                    if let Some(Ok((addr, Ok(stream)))) = res {
                        join_set.abort_all();
                        configure_socket(&stream, config)?;
                        tracing::info!(target: "TcpTransport", %addr, nodelay = config.nodelay, "TCP connected");
                        return Ok((BoxedStream::new(stream, "tcp"), addr));
                    } else if let Some(Ok((addr, Err(err)))) = res {
                        tracing::debug!(target: "TcpTransport", %addr, %err, "TCP connect attempt failed");
                        last_err = Some(err);
                        // Immediately launch the next address without waiting for the stagger delay.
                        spawn_next(&mut join_set, &mut next_idx);
                    }
                }
                () = tokio::time::sleep(HAPPY_EYEBALLS_DELAY) => {
                    spawn_next(&mut join_set, &mut next_idx);
                }
            }
        } else if let Some(res) = join_set.join_next().await {
            if let Ok((addr, Ok(stream))) = res {
                join_set.abort_all();
                configure_socket(&stream, config)?;
                tracing::info!(target: "TcpTransport", %addr, nodelay = config.nodelay, "TCP connected");
                return Ok((BoxedStream::new(stream, "tcp"), addr));
            } else if let Ok((addr, Err(err))) = res {
                tracing::debug!(target: "TcpTransport", %addr, %err, "TCP connect attempt failed");
                last_err = Some(err);
            }
        }
    }

    Err(last_err.unwrap_or(RfbError::Timeout))
}

/// Applies `TCP_NODELAY` and keepalive to a connected or accepted socket. Keepalive is what
/// ends a session whose peer vanished without closing the connection.
pub fn configure_socket(stream: &TcpStream, config: &TcpConfig) -> Result<(), RfbError> {
    stream.set_nodelay(config.nodelay)?;
    if let Some(keepalive_time) = config.keepalive_time {
        let mut ka = TcpKeepalive::new().with_time(keepalive_time);
        if let Some(interval) = config.keepalive_interval {
            ka = ka.with_interval(interval);
        }
        let sock_ref = SockRef::from(stream);
        sock_ref.set_tcp_keepalive(&ka)?;
    }
    Ok(())
}
