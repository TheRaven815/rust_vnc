//! Inbound Cloud Presence, NAT-traversing Relay Tunnel, and 9-digit **Code Connect** (`P6.8`).
//!
//! Allows an `rfb-server` behind NAT/firewall to:
//! 1. Establish an outbound TLS/TCP control & relay connection to an `rfb-cloud-server` (P5),
//! 2. Publish live device Presence heartbeats (`Online`, `Busy`, viewer count, device ID),
//! 3. Mint & redeem one-time 9-digit **Code Connect** codes (`XXX-XXX-XXX`, TTL-bounded, single-use),
//! 4. Hand accepted relayed E2EE viewer streams directly into `RfbServer` so the relay never sees
//!    plaintext RFB traffic.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use rand::Rng;
use rfb_transport::BoxedStream;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio_util::sync::CancellationToken;

use crate::error::ServerError;

/// Device presence state reported to the cloud directory (`P6.8`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum PresenceState {
    /// Ready to accept inbound connections.
    Online,
    /// Hosting one or more active viewers.
    Busy,
    /// Gracefully shutting down / offline.
    Offline,
}

/// Outbound cloud agent configuration.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CloudInboundConfig {
    /// Cloud relay/control endpoint (`host:port`).
    pub relay_endpoint: String,
    /// Persistent host device identifier (UUID v4).
    pub device_id: String,
    /// Friendly host display name published in directory presence.
    pub friendly_name: String,
    /// Heartbeat interval between Presence updates.
    pub heartbeat_interval: Duration,
    /// Initial exponential backoff delay on reconnect.
    pub initial_backoff: Duration,
    /// Maximum exponential backoff delay.
    pub max_backoff: Duration,
}

impl Default for CloudInboundConfig {
    fn default() -> Self {
        Self {
            relay_endpoint: "127.0.0.1:4433".to_owned(),
            device_id: generate_device_id(),
            friendly_name: "RustVNC-Host".to_owned(),
            heartbeat_interval: Duration::from_secs(15),
            initial_backoff: Duration::from_secs(1),
            max_backoff: Duration::from_secs(60),
        }
    }
}

/// Generates a random hex-formatted device identifier.
#[must_use]
pub fn generate_device_id() -> String {
    let mut bytes = [0u8; 16];
    rand::thread_rng().fill(&mut bytes);
    // Mark UUID v4 version/variant bits cleanly.
    bytes[6] = (bytes[6] & 0x0F) | 0x40;
    bytes[8] = (bytes[8] & 0x3F) | 0x80;
    format!(
        "{}-{}-{}-{}-{}",
        hex::encode(&bytes[0..4]),
        hex::encode(&bytes[4..6]),
        hex::encode(&bytes[6..8]),
        hex::encode(&bytes[8..10]),
        hex::encode(&bytes[10..16]),
    )
}

/// One-time 9-digit **Code Connect** ticket (`XXX-XXX-XXX`) with strict TTL and single-use guard.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CodeConnectTicket {
    /// Canonical 9-digit numeric code (digits only, e.g. `"482910374"`).
    pub code_digits: String,
    /// Human-friendly grouped format (e.g. `"482-910-374"`).
    pub display_code: String,
    /// Host `device_id` bound to this ticket.
    pub device_id: String,
    /// UTC Unix timestamp when minted.
    pub created_unix: u64,
    /// UTC Unix timestamp when this code expires.
    pub expires_unix: u64,
    /// Whether the code has already been consumed by a viewer session.
    pub consumed: bool,
}

/// Registry managing single-use 9-digit **Code Connect** tickets on the server.
#[derive(Debug, Default)]
pub struct CodeConnectRegistry {
    tickets: Mutex<HashMap<String, CodeConnectTicket>>,
}

impl CodeConnectRegistry {
    /// Creates an empty [`CodeConnectRegistry`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Generates and registers a fresh 9-digit one-time Code Connect ticket valid for `ttl`.
    #[must_use]
    pub fn mint(&self, device_id: &str, ttl: Duration) -> CodeConnectTicket {
        let now = unix_now();
        let n: u32 = rand::thread_rng().gen_range(0..1_000_000_000);
        let digits = format!("{n:09}");
        let display = format!("{}-{}-{}", &digits[0..3], &digits[3..6], &digits[6..9]);
        let ticket = CodeConnectTicket {
            code_digits: digits.clone(),
            display_code: display,
            device_id: device_id.to_owned(),
            created_unix: now,
            expires_unix: now.saturating_add(ttl.as_secs().max(1)),
            consumed: false,
        };
        if let Ok(mut guard) = self.tickets.lock() {
            guard.retain(|_, t| !t.consumed && t.expires_unix >= now);
            guard.insert(digits, ticket.clone());
        }
        ticket
    }

    /// Validates and atomically consumes a 9-digit Code Connect code (accepts `"123-456-789"` or `"123456789"`).
    pub fn redeem(&self, raw_code: &str) -> Result<CodeConnectTicket, ServerError> {
        let normalized: String = raw_code.chars().filter(char::is_ascii_digit).collect();
        if normalized.len() != 9 {
            return Err(ServerError::Cloud(
                "Code Connect code must contain exactly 9 digits".to_owned(),
            ));
        }
        let now = unix_now();
        let mut guard = self
            .tickets
            .lock()
            .map_err(|_| ServerError::Cloud("Code Connect registry lock poisoned".to_owned()))?;
        let Some(ticket) = guard.get_mut(&normalized) else {
            return Err(ServerError::Cloud("unknown Code Connect code".to_owned()));
        };
        if ticket.consumed {
            return Err(ServerError::Cloud(
                "Code Connect code has already been used".to_owned(),
            ));
        }
        if now > ticket.expires_unix {
            return Err(ServerError::Cloud(
                "Code Connect code has expired".to_owned(),
            ));
        }
        ticket.consumed = true;
        Ok(ticket.clone())
    }
}

/// Framed control messages exchanged between [`InboundCloudAgent`] and an `rfb-cloud-server` relay.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum RelayControlMessage {
    /// Host announces itself online on the relay.
    RegisterHost {
        /// Persistent host device ID.
        device_id: String,
        /// Friendly host display name.
        friendly_name: String,
        /// Optional active 9-digit Code Connect code.
        code_connect: Option<String>,
    },
    /// Periodic host presence update.
    PresenceHeartbeat {
        /// Host device ID.
        device_id: String,
        /// Current availability state.
        state: PresenceState,
        /// Active viewer count.
        active_viewers: usize,
    },
    /// Relay acknowledges registration and announces an incoming viewer stream transition.
    RelayAck {
        /// `true` if relay accepted registration.
        accepted: bool,
        /// Optional human-readable status note.
        note: Option<String>,
    },
    /// Relay signals that this connection is now bridged byte-for-byte to an incoming viewer;
    /// immediately after this frame, the stream switches seamlessly to raw E2EE RFB protocol!
    BeginRfbBridge {
        /// Viewer session identifier assigned by the relay.
        relay_session_id: String,
        /// Optional Code Connect code presented by the viewer.
        presented_code: Option<String>,
    },
}

/// Writes one length-prefixed JSON [`RelayControlMessage`] frame (`u32 BE` + JSON).
pub async fn write_relay_control<W: tokio::io::AsyncWrite + Unpin>(
    stream: &mut W,
    msg: &RelayControlMessage,
) -> Result<(), ServerError> {
    let body = serde_json::to_vec(msg)
        .map_err(|e| ServerError::Cloud(format!("relay control serialize error: {e}")))?;
    let len_u32 = u32::try_from(body.len()).unwrap_or(0);
    stream.write_all(&len_u32.to_be_bytes()).await?;
    stream.write_all(&body).await?;
    stream.flush().await?;
    Ok(())
}

/// Reads one length-prefixed JSON [`RelayControlMessage`] frame (`u32 BE` + JSON).
pub async fn read_relay_control<R: tokio::io::AsyncRead + Unpin>(
    stream: &mut R,
) -> Result<RelayControlMessage, ServerError> {
    let mut hdr = [0u8; 4];
    stream.read_exact(&mut hdr).await?;
    let len = usize::try_from(u32::from_be_bytes(hdr)).unwrap_or(usize::MAX);
    if len > 64 * 1024 {
        return Err(ServerError::Cloud(format!(
            "relay control frame {len} exceeds 64 KiB cap"
        )));
    }
    let mut body = vec![0u8; len];
    stream.read_exact(&mut body).await?;
    serde_json::from_slice(&body)
        .map_err(|e| ServerError::Cloud(format!("relay control parse error: {e}")))
}

/// Outbound Cloud & Code Connect agent that registers with a relay and upgrades accepted streams
/// into E2EE RFB server sessions (`P6.8`).
#[derive(Debug)]
pub struct InboundCloudAgent {
    config: CloudInboundConfig,
    codes: Arc<CodeConnectRegistry>,
}

impl InboundCloudAgent {
    /// Creates a new [`InboundCloudAgent`] with `config` and shared `codes`.
    #[must_use]
    pub const fn new(config: CloudInboundConfig, codes: Arc<CodeConnectRegistry>) -> Self {
        Self { config, codes }
    }

    /// Runs a single relay control session over `stream` until either the relay triggers
    /// [`RelayControlMessage::BeginRfbBridge`] (returning the stream ready for `RfbServer`) or
    /// `cancel` fires.
    pub async fn negotiate_relay_stream(
        &self,
        mut stream: BoxedStream,
        active_code: Option<String>,
        cancel: CancellationToken,
    ) -> Result<Option<(BoxedStream, String)>, ServerError> {
        write_relay_control(
            &mut stream,
            &RelayControlMessage::RegisterHost {
                device_id: self.config.device_id.clone(),
                friendly_name: self.config.friendly_name.clone(),
                code_connect: active_code,
            },
        )
        .await?;

        let mut heartbeat = tokio::time::interval(self.config.heartbeat_interval);
        heartbeat.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let _ = heartbeat.tick().await;

        loop {
            tokio::select! {
                () = cancel.cancelled() => {
                    let _ = write_relay_control(
                        &mut stream,
                        &RelayControlMessage::PresenceHeartbeat {
                            device_id: self.config.device_id.clone(),
                            state: PresenceState::Offline,
                            active_viewers: 0,
                        },
                    ).await;
                    return Ok(None);
                }
                _ = heartbeat.tick() => {
                    write_relay_control(
                        &mut stream,
                        &RelayControlMessage::PresenceHeartbeat {
                            device_id: self.config.device_id.clone(),
                            state: PresenceState::Online,
                            active_viewers: 0,
                        },
                    ).await?;
                }
                msg = read_relay_control(&mut stream) => {
                    match msg? {
                        RelayControlMessage::RelayAck { accepted: false, note } => {
                            return Err(ServerError::Cloud(
                                note.unwrap_or_else(|| "relay rejected host registration".to_owned()),
                            ));
                        }
                        RelayControlMessage::BeginRfbBridge {
                            relay_session_id,
                            presented_code,
                        } => {
                            if let Some(code) = presented_code {
                                let _ = self.codes.redeem(&code)?;
                            }
                            return Ok(Some((stream, relay_session_id)));
                        }
                        RelayControlMessage::RelayAck { accepted: true, .. }
                        | RelayControlMessage::RegisterHost { .. }
                        | RelayControlMessage::PresenceHeartbeat { .. } => {}
                    }
                }
            }
        }
    }
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn code_connect_ticket_is_9_digits_and_single_use() {
        let reg = CodeConnectRegistry::new();
        let ticket = reg.mint("dev-1", Duration::from_secs(300));
        assert_eq!(ticket.code_digits.len(), 9);
        assert_eq!(ticket.display_code.len(), 11);

        let redeemed = reg.redeem(&ticket.display_code);
        assert!(matches!(redeemed, Ok(ref t) if t.device_id == "dev-1"));
        assert!(reg.redeem(&ticket.display_code).is_err());
    }
}
