//! Finds and announces VNC servers on the local network via mDNS / Bonjour (`_rfb._tcp.local.`).

use std::collections::BTreeMap;
use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant};

use mdns_sd::{ServiceDaemon, ServiceEvent, ServiceInfo, instance_name_unescaped};
use rfb_core::RfbError;

/// Standard DNS-SD service type advertised by VNC servers (RFC 6763 / Apple Screen Sharing / `RealVNC`).
pub const RFB_MDNS_SERVICE_TYPE: &str = "_rfb._tcp.local.";

/// A VNC server discovered on the local network via mDNS.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiscoveredServer {
    /// Human-readable service instance name.
    pub name: String,
    /// Advertised mDNS hostname (e.g. `"raspberrypi.local"`).
    pub hostname: String,
    /// Resolved IPv4/IPv6 addresses.
    pub addresses: Vec<IpAddr>,
    /// Advertised RFB TCP port (typically `5900`).
    pub port: u16,
}

impl DiscoveredServer {
    /// Returns the preferred connection target string (`ip:port` or `hostname:port`).
    #[must_use]
    pub fn target_string(&self) -> String {
        if let Some(v4) = self.addresses.iter().find(|ip| ip.is_ipv4()) {
            return format!("{v4}:{}", self.port);
        }
        if let Some(v6) = self.addresses.first() {
            return format!("[{v6}]:{}", self.port);
        }
        format!("{}:{}", self.hostname.trim_end_matches('.'), self.port)
    }
}

/// Scans the local network for `_rfb._tcp.local.` VNC servers for up to `scan_duration`.
pub async fn discover_vnc_servers(
    scan_duration: Duration,
) -> Result<Vec<DiscoveredServer>, RfbError> {
    tokio::task::spawn_blocking(move || discover_blocking(scan_duration))
        .await
        .map_err(|err| RfbError::ProtocolViolation(format!("mDNS discovery task failed: {err}")))?
}

fn discover_blocking(scan_duration: Duration) -> Result<Vec<DiscoveredServer>, RfbError> {
    let daemon = ServiceDaemon::new()
        .map_err(|err| RfbError::ProtocolViolation(format!("mDNS daemon init failed: {err}")))?;
    let receiver = daemon
        .browse(RFB_MDNS_SERVICE_TYPE)
        .map_err(|err| RfbError::ProtocolViolation(format!("mDNS browse failed: {err}")))?;

    let deadline = Instant::now() + scan_duration;
    let mut found: BTreeMap<String, DiscoveredServer> = BTreeMap::new();

    while let Some(remaining) = deadline.checked_duration_since(Instant::now()) {
        if remaining.is_zero() {
            break;
        }
        let step = remaining.min(Duration::from_millis(150));
        if let Ok(ServiceEvent::ServiceResolved(info)) = receiver.recv_timeout(step) {
            let fullname = info.get_fullname().to_owned();
            let name = instance_name_unescaped(&fullname);
            let hostname = info.get_hostname().trim_end_matches('.').to_owned();
            let mut addresses: Vec<IpAddr> = info
                .get_addresses()
                .iter()
                .map(mdns_sd::ScopedIp::to_ip_addr)
                .collect();
            addresses.sort();
            addresses.dedup();
            found.insert(
                fullname,
                DiscoveredServer {
                    name,
                    hostname,
                    addresses,
                    port: info.get_port(),
                },
            );
        }
    }

    let _ = daemon.stop_browse(RFB_MDNS_SERVICE_TYPE);
    let _ = daemon.shutdown();
    Ok(found.into_values().collect())
}

/// Longest name of a server or computer that fits in a DNS record.
const MAX_LABEL_BYTES: usize = 63;

/// Shows a server to programs that search the local network, until it is stopped or dropped.
pub struct ServerAnnouncement {
    daemon: Option<ServiceDaemon>,
    fullname: String,
}

impl std::fmt::Debug for ServerAnnouncement {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ServerAnnouncement")
            .field("fullname", &self.fullname)
            .finish_non_exhaustive()
    }
}

impl ServerAnnouncement {
    /// Announces the server `name` on the computer `hostname`, which listens on `local_addr`.
    ///
    /// Returns `None` if only this computer can reach the server.
    pub fn start(
        name: &str,
        hostname: &str,
        local_addr: SocketAddr,
    ) -> Result<Option<Self>, RfbError> {
        let Some(service) = service_info(name, hostname, local_addr)? else {
            return Ok(None);
        };
        let fullname = service.get_fullname().to_owned();
        let daemon = ServiceDaemon::new().map_err(|err| mdns_error(&err))?;
        daemon.register(service).map_err(|err| mdns_error(&err))?;
        Ok(Some(Self {
            daemon: Some(daemon),
            fullname,
        }))
    }

    /// Tells the network that the server is gone.
    pub async fn stop(mut self) {
        let Some(daemon) = self.daemon.take() else {
            return;
        };
        let done = daemon
            .unregister(&self.fullname)
            .and_then(|_| daemon.shutdown());
        if let Ok(done) = done {
            // The goodbye message is only a courtesy: other programs also notice on their own.
            let _ = tokio::time::timeout(Duration::from_millis(500), done.recv_async()).await;
        }
    }
}

impl Drop for ServerAnnouncement {
    fn drop(&mut self) {
        if let Some(daemon) = self.daemon.take() {
            let _ = daemon.unregister(&self.fullname);
            let _ = daemon.shutdown();
        }
    }
}

fn mdns_error(err: &mdns_sd::Error) -> RfbError {
    RfbError::ProtocolViolation(format!("mDNS announcement failed: {err}"))
}

fn service_info(
    name: &str,
    hostname: &str,
    local_addr: SocketAddr,
) -> Result<Option<ServiceInfo>, RfbError> {
    let ip = local_addr.ip().to_canonical();
    if ip.is_loopback() {
        return Ok(None);
    }
    let name = match name.trim() {
        "" => hostname,
        name => name,
    };
    // A name of its own, because the operating system may already answer for `hostname`.
    let host: String = hostname
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
        .collect();
    let host = format!(
        "{}-rustvnc.local.",
        shorten(&host, MAX_LABEL_BYTES - "-rustvnc".len())
    );
    let every_address = ip.is_unspecified();
    let address = if every_address {
        String::new()
    } else {
        ip.to_string()
    };
    let service = ServiceInfo::new(
        RFB_MDNS_SERVICE_TYPE,
        shorten(name, MAX_LABEL_BYTES),
        &host,
        address.as_str(),
        local_addr.port(),
        None,
    )
    .map_err(|err| mdns_error(&err))?;
    Ok(Some(if every_address {
        service.enable_addr_auto()
    } else {
        service
    }))
}

/// Cuts `text` to at most `max_bytes` bytes between two characters.
fn shorten(text: &str, max_bytes: usize) -> &str {
    let mut end = text.len().min(max_bytes);
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    text[..end].trim_end()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn info(name: &str, hostname: &str, addr: &str) -> Option<ServiceInfo> {
        let addr = addr.parse().ok()?;
        service_info(name, hostname, addr).ok().flatten()
    }

    #[test]
    fn only_reachable_servers_are_announced() {
        for addr in ["127.0.0.1:5900", "[::1]:5900", "[::ffff:127.0.0.1]:5900"] {
            assert!(info("PC", "pc", addr).is_none(), "{addr}");
        }
        let one = info("PC", "pc", "192.0.2.7:5901");
        assert!(one.is_some_and(|service| {
            service.get_port() == 5901
                && service.get_addresses_v4().len() == 1
                && !service.is_addr_auto()
        }));
        let every = info("PC", "pc", "0.0.0.0:5900");
        assert!(every.is_some_and(|service| service.is_addr_auto()));
    }

    #[test]
    fn names_fit_in_dns_records_and_stay_readable() {
        let name = "Ofis 2.5 (RustVNC)";
        let service = info(name, "MASA ÜSTÜ.example", "0.0.0.0:5900");
        assert!(service.is_some_and(|service| {
            instance_name_unescaped(service.get_fullname()) == name
                && service.get_hostname() == "MASA--ST--example-rustvnc.local."
        }));

        let long = "ğ".repeat(60);
        let service = info(&long, &"a".repeat(80), "0.0.0.0:5900");
        assert!(service.is_some_and(|service| {
            instance_name_unescaped(service.get_fullname()) == "ğ".repeat(31)
                && service.get_hostname().split('.').next().map(str::len) == Some(63)
        }));
        let unnamed = info("  ", "pc", "0.0.0.0:5900");
        assert!(
            unnamed
                .is_some_and(|service| { instance_name_unescaped(service.get_fullname()) == "pc" })
        );
    }
}
