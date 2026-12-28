//! Security negotiation policies (`EncryptionLevel`, `VeNCryptSubtype`, `SecurityPolicy`).

use rfb_core::SecurityTypeId;

/// `RealVNC`-style encryption policy controlling which security types may be negotiated.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum EncryptionLevel {
    /// Require strong transport encryption (`RA256`, `RA2`, `VeNCrypt` TLS/X.509); reject plaintext.
    AlwaysMaximum,
    /// Prefer encrypted security types first, but permit unencrypted fallback with user confirmation.
    #[default]
    PreferOn,
    /// Prefer classic/unencrypted types when offered, while still accepting encrypted types.
    PreferOff,
    /// Allow only unencrypted security types (`VncAuth`, `None`, `RA2ne`, `Plain`).
    AlwaysOff,
}

impl EncryptionLevel {
    /// Human-readable display label.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::AlwaysMaximum => "AlwaysMaximum (Yalnızca şifreli)",
            Self::PreferOn => "PreferOn (Şifreli tercih et — Varsayılan)",
            Self::PreferOff => "PreferOff (Klasik tercih et)",
            Self::AlwaysOff => "AlwaysOff (Yalnızca şifresiz)",
        }
    }

    /// Parses a case-insensitive policy name (matching `RealVNC` / `.vnc` config values).
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "alwaysmaximum" | "alwayson" | "maximum" | "strict" => Some(Self::AlwaysMaximum),
            "preferon" | "auto" | "default" => Some(Self::PreferOn),
            "preferoff" => Some(Self::PreferOff),
            "alwaysoff" | "none" | "off" => Some(Self::AlwaysOff),
            _ => None,
        }
    }

    /// Canonical config string representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::AlwaysMaximum => "AlwaysMaximum",
            Self::PreferOn => "PreferOn",
            Self::PreferOff => "PreferOff",
            Self::AlwaysOff => "AlwaysOff",
        }
    }
}

/// `VeNCrypt 0.2` 32-bit security subtype identifiers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum VeNCryptSubtype {
    /// No authentication and no encryption (`1`, the top-level `None` type).
    None,
    /// Unencrypted `VncAuth` (`2`, the top-level `VncAuth` type).
    VncAuth,
    /// Unencrypted username + password (`256`). Only permitted when explicitly allowed & warned.
    Plain,
    /// Anonymous TLS without additional auth (`257`).
    ///
    /// The `TLS*` subtypes use a key exchange without a certificate (`ANON-DH`, `ANON-ECDH`).
    /// `rustls` does not implement it, so they are recognized but never selected.
    TlsNone,
    /// Anonymous TLS with `VncAuth` (`258`).
    TlsVnc,
    /// Anonymous TLS with `Plain` username + password (`259`).
    TlsPlain,
    /// X.509 certificate TLS without additional auth (`260`).
    X509None,
    /// X.509 certificate TLS with `VncAuth` (`261`).
    X509Vnc,
    /// X.509 certificate TLS with `Plain` username + password (`262`).
    X509Plain,
    /// Unknown or vendor-specific subtype code.
    Unknown(u32),
}

impl VeNCryptSubtype {
    /// Converts a raw wire `u32` into a [`VeNCryptSubtype`].
    #[must_use]
    pub const fn from_u32(value: u32) -> Self {
        match value {
            1 => Self::None,
            2 => Self::VncAuth,
            256 => Self::Plain,
            257 => Self::TlsNone,
            258 => Self::TlsVnc,
            259 => Self::TlsPlain,
            260 => Self::X509None,
            261 => Self::X509Vnc,
            262 => Self::X509Plain,
            other => Self::Unknown(other),
        }
    }

    /// Converts this subtype into its wire `u32` value.
    #[must_use]
    pub const fn to_u32(self) -> u32 {
        match self {
            Self::None => 1,
            Self::VncAuth => 2,
            Self::Plain => 256,
            Self::TlsNone => 257,
            Self::TlsVnc => 258,
            Self::TlsPlain => 259,
            Self::X509None => 260,
            Self::X509Vnc => 261,
            Self::X509Plain => 262,
            Self::Unknown(v) => v,
        }
    }

    /// Returns `true` if this subtype wraps the RFB session in TLS.
    #[must_use]
    pub const fn uses_tls(self) -> bool {
        matches!(
            self,
            Self::TlsNone
                | Self::TlsVnc
                | Self::TlsPlain
                | Self::X509None
                | Self::X509Vnc
                | Self::X509Plain
        )
    }

    /// Returns `true` if this subtype is TLS without a certificate, which is not supported.
    #[must_use]
    pub const fn is_anonymous_tls(self) -> bool {
        matches!(self, Self::TlsNone | Self::TlsVnc | Self::TlsPlain)
    }

    /// Returns `true` if this subtype requires a username and password (`Plain` auth).
    #[must_use]
    pub const fn requires_username_password(self) -> bool {
        matches!(self, Self::Plain | Self::TlsPlain | Self::X509Plain)
    }

    /// Returns `true` if this subtype uses classic `VncAuth` inside the transport.
    #[must_use]
    pub const fn uses_vnc_auth(self) -> bool {
        matches!(self, Self::VncAuth | Self::TlsVnc | Self::X509Vnc)
    }
}

/// Returns `true` if a top-level [`SecurityTypeId`] provides transport encryption for the RFB stream.
#[must_use]
pub const fn is_transport_encrypted(sec: SecurityTypeId) -> bool {
    matches!(
        sec,
        SecurityTypeId::Ra256
            | SecurityTypeId::Ra2
            | SecurityTypeId::VeNCrypt
            | SecurityTypeId::Tls
    )
}

/// Policy engine governing top-level RFB security types and `VeNCrypt` subtype preference order.
#[derive(Debug, Clone)]
pub struct SecurityPolicy {
    /// High-level encryption requirement.
    pub encryption_level: EncryptionLevel,
    /// Optional explicit ordered override for top-level security types.
    pub explicit_order: Option<Vec<SecurityTypeId>>,
    /// Whether unencrypted `VeNCrypt::Plain (256)` may be selected (requires user warning).
    pub allow_vencrypt_plain: bool,
}

impl Default for SecurityPolicy {
    fn default() -> Self {
        Self {
            encryption_level: EncryptionLevel::PreferOn,
            explicit_order: None,
            allow_vencrypt_plain: false,
        }
    }
}

impl SecurityPolicy {
    /// Creates a policy with the requested [`EncryptionLevel`].
    #[must_use]
    pub const fn new(encryption_level: EncryptionLevel) -> Self {
        Self {
            encryption_level,
            explicit_order: None,
            allow_vencrypt_plain: false,
        }
    }

    /// Returns the ordered list of allowed top-level [`SecurityTypeId`]s (most preferred first).
    ///
    /// `VeNCrypt` (TLS 1.3 via `rustls`/`ring` with ChaCha20-Poly1305 or hardware AES-GCM) is
    /// preferred ahead of `RA256` (`AES-256-EAX`) because on ARM/SBC servers without hardware AES
    /// instructions (such as Raspberry Pi running `WayVNC`), TLS 1.3 delivers 8x–15x higher frame
    /// throughput than double-pass software `AES-256-EAX`. Servers that do not advertise
    /// `VeNCrypt` (such as `RealVNC Server`) negotiate `RA256` / `RA2` automatically.
    #[must_use]
    pub fn allowed_security_types(&self, has_password: bool) -> Vec<SecurityTypeId> {
        if let Some(custom) = &self.explicit_order {
            return custom.clone();
        }

        let encrypted = [
            SecurityTypeId::VeNCrypt,
            SecurityTypeId::Ra256,
            SecurityTypeId::Ra2,
        ];
        let unencrypted: Vec<SecurityTypeId> = if has_password {
            vec![
                SecurityTypeId::Dh,
                SecurityTypeId::Ra2ne256,
                SecurityTypeId::Ra2ne,
                SecurityTypeId::VncAuth,
                SecurityTypeId::None,
            ]
        } else {
            vec![
                SecurityTypeId::None,
                SecurityTypeId::VncAuth,
                SecurityTypeId::Dh,
                SecurityTypeId::Ra2ne256,
                SecurityTypeId::Ra2ne,
            ]
        };

        match self.encryption_level {
            EncryptionLevel::AlwaysMaximum => encrypted.to_vec(),
            EncryptionLevel::PreferOn => encrypted.into_iter().chain(unencrypted).collect(),
            EncryptionLevel::PreferOff => unencrypted.into_iter().chain(encrypted).collect(),
            EncryptionLevel::AlwaysOff => {
                let mut out = unencrypted;
                if self.allow_vencrypt_plain {
                    out.push(SecurityTypeId::VeNCrypt);
                }
                out
            }
        }
    }

    /// Returns the ordered list of preferred [`VeNCryptSubtype`]s according to this policy.
    #[must_use]
    pub fn allowed_vencrypt_subtypes(
        &self,
        has_username: bool,
        has_password: bool,
    ) -> Vec<VeNCryptSubtype> {
        let mut subtypes = Vec::new();
        if self.encryption_level != EncryptionLevel::AlwaysOff {
            if has_username && has_password {
                subtypes.extend_from_slice(&[
                    VeNCryptSubtype::X509Plain,
                    VeNCryptSubtype::X509Vnc,
                    VeNCryptSubtype::X509None,
                ]);
            } else if has_password {
                subtypes.extend_from_slice(&[
                    VeNCryptSubtype::X509Vnc,
                    VeNCryptSubtype::X509Plain,
                    VeNCryptSubtype::X509None,
                ]);
            } else {
                subtypes.extend_from_slice(&[
                    VeNCryptSubtype::X509None,
                    VeNCryptSubtype::X509Vnc,
                    VeNCryptSubtype::X509Plain,
                ]);
            }
        }

        // TigerVNC also lists its unencrypted types here. With its default settings they are the
        // only ones we support, so the connection depends on them.
        if self.encryption_level != EncryptionLevel::AlwaysMaximum {
            subtypes.extend(if has_password {
                [VeNCryptSubtype::VncAuth, VeNCryptSubtype::None]
            } else {
                [VeNCryptSubtype::None, VeNCryptSubtype::VncAuth]
            });
        }
        if self.allow_vencrypt_plain && self.encryption_level != EncryptionLevel::AlwaysMaximum {
            subtypes.push(VeNCryptSubtype::Plain);
        }
        subtypes
    }

    /// Returns this policy without `VeNCrypt`, or `None` if it requires encryption or already
    /// has a fixed list of types.
    #[must_use]
    pub fn without_vencrypt(&self, has_password: bool) -> Option<Self> {
        if self.encryption_level == EncryptionLevel::AlwaysMaximum || self.explicit_order.is_some()
        {
            return None;
        }
        let mut types = self.allowed_security_types(has_password);
        types.retain(|ty| *ty != SecurityTypeId::VeNCrypt);
        Some(Self {
            explicit_order: Some(types),
            ..self.clone()
        })
    }

    /// Selects the highest-priority [`VeNCryptSubtype`] that appears in `offered`.
    #[must_use]
    pub fn select_vencrypt_subtype(
        &self,
        offered: &[VeNCryptSubtype],
        has_username: bool,
        has_password: bool,
    ) -> Option<VeNCryptSubtype> {
        let allowed = self.allowed_vencrypt_subtypes(has_username, has_password);
        allowed
            .into_iter()
            .find(|candidate| offered.contains(candidate))
    }
}
