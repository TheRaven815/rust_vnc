//! Pure, I/O-independent RFB handshake state machine (`ProtoHandler` + `RfbState`).

use crate::error::{CloseReason, RfbError};
use crate::pixel_format::ServerInit;
use crate::protocol::{RfbVersion, SecurityTypeId};

/// High-level RFB client connection lifecycle states (mirroring `RealVNC` `CConnection`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RfbState {
    /// Waiting to read the 12-byte `ProtocolVersion` banner from the server.
    ReadingVersion,
    /// Negotiating security types (3.3 single `u32` or 3.7/3.8 list).
    NegotiatingSecurity,
    /// Running the selected security type's authentication handshake.
    Authenticating(SecurityTypeId),
    /// Waiting for `SecurityResult` (`u32`, optionally followed by reason string in 3.8).
    ReadingSecurityResult,
    /// Sending `ClientInit` and awaiting `ServerInit`.
    Initializing,
    /// Fully authenticated and ready for normal RFB message exchange.
    Normal,
    /// Session is closing or closed with a terminal [`CloseReason`].
    Closing(CloseReason),
}

impl RfbState {
    /// Returns a static display label for diagnostics and error messages.
    #[must_use]
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::ReadingVersion => "ReadingVersion",
            Self::NegotiatingSecurity => "NegotiatingSecurity",
            Self::Authenticating(_) => "Authenticating",
            Self::ReadingSecurityResult => "ReadingSecurityResult",
            Self::Initializing => "Initializing",
            Self::Normal => "Normal",
            Self::Closing(_) => "Closing",
        }
    }
}

/// Protocol handler abstraction analogous to `RealVNC`'s `CProtoV3` / `V4Down` / `V4` hierarchy.
pub trait ProtoHandler {
    /// Returns the negotiated RFB protocol version, if version negotiation has completed.
    fn negotiated_version(&self) -> Option<RfbVersion>;

    /// Selects the highest-priority mutually supported security type from the server's offered list.
    fn select_security_type(&self, offered: &[SecurityTypeId]) -> Result<SecurityTypeId, RfbError>;

    /// Returns whether RFC 6143 expects a `SecurityResult` (`u32`) after the given security type.
    ///
    /// Rules:
    /// - RFB 3.3 + `None`: **no** `SecurityResult` is sent by the server.
    /// - RFB 3.7 + `None`: **no** `SecurityResult` is sent by the server.
    /// - RFB 3.8 + `None`: `SecurityResult` **is** sent.
    /// - All versions + `VncAuth` (or other auth types): `SecurityResult` **is** sent.
    fn expects_security_result(&self, sec_type: SecurityTypeId) -> bool;

    /// Returns whether a failed `SecurityResult` (or empty security list) is followed by a
    /// length-prefixed reason string (`u32 len + UTF-8 bytes`).
    ///
    /// In RFC 6143, reason strings were introduced in RFB 3.8 (and RFB 3.3 uses a reason string
    /// when `security_type == 0`).
    fn has_security_failure_reason(&self) -> bool;
}

/// Pure I/O-free RFB 3.3 / 3.7 / 3.8 client handshake state machine.
#[derive(Debug, Clone)]
pub struct HandshakeMachine {
    state: RfbState,
    max_version: RfbVersion,
    server_version: Option<RfbVersion>,
    negotiated_version: Option<RfbVersion>,
    allowed_security_types: Vec<SecurityTypeId>,
    selected_security_type: Option<SecurityTypeId>,
    server_init: Option<ServerInit>,
}

impl HandshakeMachine {
    /// Creates a new handshake machine with a maximum protocol version cap and preferred
    /// security type priority order (most preferred first).
    #[must_use]
    pub fn new(max_version: RfbVersion, allowed_security_types: Vec<SecurityTypeId>) -> Self {
        Self {
            state: RfbState::ReadingVersion,
            max_version,
            server_version: None,
            negotiated_version: None,
            allowed_security_types,
            selected_security_type: None,
            server_init: None,
        }
    }

    /// Returns the current [`RfbState`].
    #[must_use]
    pub const fn state(&self) -> RfbState {
        self.state
    }

    /// Returns the raw version banner advertised by the server, if received.
    #[must_use]
    pub const fn server_version(&self) -> Option<RfbVersion> {
        self.server_version
    }

    /// Returns the selected security type, if negotiation succeeded.
    #[must_use]
    pub const fn selected_security_type(&self) -> Option<SecurityTypeId> {
        self.selected_security_type
    }

    /// Returns the decoded `ServerInit` once in [`RfbState::Normal`].
    #[must_use]
    pub const fn server_init(&self) -> Option<&ServerInit> {
        self.server_init.as_ref()
    }

    /// Transitions the state machine to [`RfbState::Closing`].
    pub fn close(&mut self, reason: CloseReason) {
        self.state = RfbState::Closing(reason);
    }

    /// Processes the server's 12-byte `ProtocolVersion` banner and returns the 12-byte
    /// client response banner to send back.
    pub fn on_server_version(
        &mut self,
        server_banner: &[u8; RfbVersion::WIRE_LEN],
    ) -> Result<[u8; RfbVersion::WIRE_LEN], RfbError> {
        if self.state != RfbState::ReadingVersion {
            return Err(RfbError::InvalidState {
                state: self.state.as_str(),
                action: "on_server_version",
            });
        }
        let server_ver = match RfbVersion::parse_banner(server_banner) {
            Ok(v) => v,
            Err(err) => {
                self.close(err.close_reason());
                return Err(err);
            }
        };
        let negotiated = match RfbVersion::negotiate(server_ver, self.max_version) {
            Ok(v) => v,
            Err(err) => {
                self.close(err.close_reason());
                return Err(err);
            }
        };
        self.server_version = Some(server_ver);
        self.negotiated_version = Some(negotiated);
        self.state = RfbState::NegotiatingSecurity;
        Ok(negotiated.to_banner())
    }

    /// Processes the RFB 3.3 single `u32` security type word sent by the server.
    ///
    /// Note: if `raw_type == 0`, caller must read the server's reason string and call
    /// [`Self::on_security_rejected`].
    pub fn on_security_type_v33(&mut self, raw_type: u32) -> Result<SecurityTypeId, RfbError> {
        if self.state != RfbState::NegotiatingSecurity {
            return Err(RfbError::InvalidState {
                state: self.state.as_str(),
                action: "on_security_type_v33",
            });
        }
        let Ok(byte) = u8::try_from(raw_type) else {
            self.close(CloseReason::NoSecurityTypes);
            return Err(RfbError::NoSecurityTypes {
                reason: format!("invalid RFB 3.3 security type value {raw_type}"),
            });
        };
        let sec_id = SecurityTypeId::from(byte);
        if sec_id == SecurityTypeId::Invalid {
            self.close(CloseReason::NoSecurityTypes);
            return Err(RfbError::NoSecurityTypes {
                reason: "server returned security type 0 (connection failed)".to_owned(),
            });
        }
        if !self.allowed_security_types.contains(&sec_id) {
            self.close(CloseReason::NoSecurityTypes);
            return Err(RfbError::NoSecurityTypes {
                reason: format!("RFB 3.3 server chose disallowed security type {sec_id:?}"),
            });
        }
        self.selected_security_type = Some(sec_id);
        self.state = RfbState::Authenticating(sec_id);
        Ok(sec_id)
    }

    /// Processes the RFB 3.7 / 3.8 list of offered security types and returns the chosen type.
    pub fn on_security_types_offered(
        &mut self,
        offered_bytes: &[u8],
    ) -> Result<SecurityTypeId, RfbError> {
        if self.state != RfbState::NegotiatingSecurity {
            return Err(RfbError::InvalidState {
                state: self.state.as_str(),
                action: "on_security_types_offered",
            });
        }
        if offered_bytes.is_empty() {
            self.close(CloseReason::NoSecurityTypes);
            return Err(RfbError::NoSecurityTypes {
                reason: "server offered 0 security types".to_owned(),
            });
        }
        let offered: Vec<SecurityTypeId> = offered_bytes
            .iter()
            .copied()
            .map(SecurityTypeId::from)
            .collect();
        let chosen = match self.select_security_type(&offered) {
            Ok(id) => id,
            Err(err) => {
                self.close(err.close_reason());
                return Err(err);
            }
        };
        self.selected_security_type = Some(chosen);
        self.state = RfbState::Authenticating(chosen);
        Ok(chosen)
    }

    /// Records a server-provided rejection reason during security negotiation.
    pub fn on_security_rejected(&mut self, reason: String) -> RfbError {
        self.close(CloseReason::NoSecurityTypes);
        RfbError::NoSecurityTypes { reason }
    }

    /// Called after the selected security type's exchange finishes.
    ///
    /// Transitions either to [`RfbState::ReadingSecurityResult`] or directly to
    /// [`RfbState::Initializing`] (e.g., RFB 3.3/3.7 with `SecurityTypeId::None`).
    pub fn on_auth_exchange_complete(&mut self) -> Result<RfbState, RfbError> {
        let RfbState::Authenticating(sec_id) = self.state else {
            return Err(RfbError::InvalidState {
                state: self.state.as_str(),
                action: "on_auth_exchange_complete",
            });
        };
        if self.expects_security_result(sec_id) {
            self.state = RfbState::ReadingSecurityResult;
        } else {
            self.state = RfbState::Initializing;
        }
        Ok(self.state)
    }

    /// Processes the `SecurityResult` status word (`0 = OK`, `1 = Failed`, `2 = TooManyAttempts`).
    pub fn on_security_result(
        &mut self,
        status: u32,
        failure_reason: Option<String>,
    ) -> Result<(), RfbError> {
        if self.state != RfbState::ReadingSecurityResult {
            return Err(RfbError::InvalidState {
                state: self.state.as_str(),
                action: "on_security_result",
            });
        }
        match status {
            0 => {
                self.state = RfbState::Initializing;
                Ok(())
            }
            2 => {
                self.close(CloseReason::TooManyAttempts);
                Err(RfbError::TooManyAttempts)
            }
            other => {
                self.close(CloseReason::AuthFailed);
                let reason =
                    failure_reason.unwrap_or_else(|| format!("server returned status {other}"));
                Err(RfbError::AuthFailed { reason })
            }
        }
    }

    /// Completes initialization once `ServerInit` has been decoded.
    pub fn on_server_init(&mut self, init: ServerInit) -> Result<(), RfbError> {
        if self.state != RfbState::Initializing {
            return Err(RfbError::InvalidState {
                state: self.state.as_str(),
                action: "on_server_init",
            });
        }
        init.validate()?;
        self.server_init = Some(init);
        self.state = RfbState::Normal;
        Ok(())
    }
}

impl ProtoHandler for HandshakeMachine {
    fn negotiated_version(&self) -> Option<RfbVersion> {
        self.negotiated_version
    }

    fn select_security_type(&self, offered: &[SecurityTypeId]) -> Result<SecurityTypeId, RfbError> {
        for preferred in &self.allowed_security_types {
            if offered.contains(preferred) {
                return Ok(*preferred);
            }
        }
        Err(RfbError::NoSecurityTypes {
            reason: format!(
                "none of server's offered types ({offered:?}) match allowed policy ({:?})",
                self.allowed_security_types
            ),
        })
    }

    fn expects_security_result(&self, sec_type: SecurityTypeId) -> bool {
        !matches!(
            (self.negotiated_version, sec_type),
            (Some(v), SecurityTypeId::None) if v < RfbVersion::V3_8
        )
    }

    fn has_security_failure_reason(&self) -> bool {
        self.negotiated_version
            .is_some_and(|v| v >= RfbVersion::V3_8)
    }
}
