//! Local-network VNC server discovery via mDNS / Bonjour (`_rfb._tcp.local.`).

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::time::{Duration, Instant};

use mdns_sd::{ServiceDaemon, ServiceEvent};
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
            let name = fullname
                .strip_suffix(&format!(".{RFB_MDNS_SERVICE_TYPE}"))
                .unwrap_or(&fullname)
                .to_owned();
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
