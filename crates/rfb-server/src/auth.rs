//! Server-side RFB 3.3 / 3.7 / 3.8 security negotiation:
//! - **`VeNCrypt (19)` v0.2 TLS 1.3** (`X509Plain`, `X509Vnc`, `X509None`) — default mandatory transport
//! - **`RA256 (129)` & `RA2 (5)`** (`RSA-2048` + `AES-256-EAX` / `AES-128-EAX`)
//! - Optional **`VncAuth (2)`** (DES challenge-response) and **`None (1)`** (explicit opt-in only)

use std::fmt;
use std::sync::Arc;

use rand::Rng;
use rfb_core::protocol::MAX_SECURITY_REASON_LEN;
use rfb_core::{RfbError, RfbVersion, SecurityTypeId};
use rfb_crypto::ra2::{encode_rsa_public_key_wire, read_rsa_public_key_wire};
use rfb_crypto::{
    AesEaxStream, RA2_SUBTYPE_PASS_ONLY, RA2_SUBTYPE_USER_PASS, Ra2Variant, SecTypeVncAuth,
    VeNCryptSubtype,
};
use rfb_transport::{BoxedStream, BufferedStream};
use rsa::pkcs1::DecodeRsaPrivateKey;
use rsa::{Pkcs1v15Encrypt, PrivateKey, PublicKey};
use rustls::ServerConfig as RustlsServerConfig;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs1KeyDer, PrivatePkcs8KeyDer};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio_rustls::TlsAcceptor;
use zeroize::Zeroizing;

use crate::error::ServerError;
use crate::limits::{AuthCheckOutcome, AuthRateLimiter, ClientKey, HandshakeTimeouts};
use crate::password::Password;
use crate::rbac::{AuthenticatedPrincipal, Role, UserAccount};

/// Server-side authentication and transport encryption policy.
#[derive(Clone)]
#[allow(clippy::struct_excessive_bools)]
pub struct AuthConfig {
    /// Advertise `VeNCrypt (19)` TLS 1.3 (`X509Plain` / `X509Vnc` / `X509None`). Default: `true`.
    pub enable_vencrypt_tls: bool,
    /// Advertise `RA256 (129)` (`RSA-2048` + `AES-256-EAX`). Default: `true`.
    pub enable_ra256: bool,
    /// Advertise `RA2 (5)` (`RSA-2048` + `AES-128-EAX`). Default: `false`.
    pub enable_ra2: bool,
    /// Allow `VeNCrypt` `X509Vnc` (TLS + DES challenge-response, only the first 8 password bytes
    /// are used). Default: `true` for password-only servers; CLI `--username` setups disable it
    /// unless `--allow-x509-vnc` is passed.
    pub allow_x509_vnc: bool,
    /// Allow unencrypted `VncAuth (2)` (DES challenge-response). Default: `false` (TLS/RA256 first).
    pub allow_unencrypted_vnc_auth: bool,
    /// Allow unauthenticated access: `None (1)` and `VeNCrypt` `X509None`. Default: `false`
    /// (dev/local tests only).
    pub allow_none: bool,
    /// Optional password for viewers without a user name. `X509Vnc` and `VncAuth` need its text;
    /// with only a hash, `X509Plain` takes the place of `X509Vnc` and accepts any user name.
    pub vnc_password: Option<Password>,
    /// Role assigned to viewers authenticating with `vnc_password` or `None`.
    pub default_role: Role,
    /// Registered username/password accounts (`VncAuthUser` model for `X509Plain` and `RA2UserPass`).
    pub users: Vec<UserAccount>,
    /// Server hostname embedded in the auto-generated self-signed X.509 certificate.
    pub tls_subject_alt_names: Vec<String>,
}

impl fmt::Debug for AuthConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AuthConfig")
            .field("enable_vencrypt_tls", &self.enable_vencrypt_tls)
            .field("enable_ra256", &self.enable_ra256)
            .field("enable_ra2", &self.enable_ra2)
            .field("allow_x509_vnc", &self.allow_x509_vnc)
            .field(
                "allow_unencrypted_vnc_auth",
                &self.allow_unencrypted_vnc_auth,
            )
            .field("allow_none", &self.allow_none)
            .field("has_vnc_password", &self.vnc_password.is_some())
            .field("default_role", &self.default_role)
            .field("user_count", &self.users.len())
            .field("tls_subject_alt_names", &self.tls_subject_alt_names)
            .finish_non_exhaustive()
    }
}

impl Default for AuthConfig {
    fn default() -> Self {
        Self {
            enable_vencrypt_tls: true,
            enable_ra256: true,
            enable_ra2: false,
            allow_x509_vnc: true,
            allow_unencrypted_vnc_auth: false,
            allow_none: false,
            vnc_password: None,
            default_role: Role::Admin,
            users: Vec::new(),
            tls_subject_alt_names: vec!["localhost".to_owned(), "127.0.0.1".to_owned()],
        }
    }
}

impl AuthConfig {
    /// Rejects a policy that would let viewers in without credentials by accident, or that
    /// offers no usable security type at all. Unauthenticated access needs [`Self::allow_none`].
    pub fn validate(&self) -> Result<(), ServerError> {
        if self.vnc_password.as_ref().is_some_and(Password::is_empty) {
            return Err(ServerError::Config("the VNC password is empty".to_owned()));
        }
        if let Some(user) = self.users.iter().find(|user| user.password.is_empty()) {
            return Err(ServerError::Config(format!(
                "user '{}' has an empty password",
                user.username
            )));
        }
        if self.allow_unencrypted_vnc_auth
            && self.vnc_password.is_some()
            && self.des_password().is_none()
        {
            return Err(ServerError::Config(
                "VncAuth needs the password itself, not its hash".to_owned(),
            ));
        }
        if self.users.is_empty() && self.vnc_password.is_none() && !self.allow_none {
            return Err(ServerError::Config(
                "no password or user account is set and unauthenticated access is not allowed"
                    .to_owned(),
            ));
        }
        if self.offered_security_types().is_empty() {
            return Err(ServerError::Config(
                "no enabled security type can use the configured credentials".to_owned(),
            ));
        }
        Ok(())
    }

    /// The shared password for the methods that calculate with its text.
    fn des_password(&self) -> Option<&str> {
        self.vnc_password.as_ref().and_then(Password::text)
    }

    /// Whether viewers without a user name log in with a password known only as a hash.
    fn shares_hashed_password(&self) -> bool {
        self.users.is_empty() && matches!(self.vnc_password, Some(Password::Hash(_)))
    }

    /// Returns the ordered list of top-level RFB [`SecurityTypeId`]s offered to connecting clients.
    #[must_use]
    pub fn offered_security_types(&self) -> Vec<SecurityTypeId> {
        let mut out = Vec::new();
        if self.enable_vencrypt_tls && !self.offered_vencrypt_subtypes().is_empty() {
            out.push(SecurityTypeId::VeNCrypt);
        }
        if self.enable_ra256 && (!self.users.is_empty() || self.vnc_password.is_some()) {
            out.push(SecurityTypeId::Ra256);
        }
        if self.enable_ra2 && (!self.users.is_empty() || self.vnc_password.is_some()) {
            out.push(SecurityTypeId::Ra2);
        }
        if self.allow_unencrypted_vnc_auth && self.des_password().is_some() {
            out.push(SecurityTypeId::VncAuth);
        }
        if self.allow_none {
            out.push(SecurityTypeId::None);
        }
        out
    }

    /// Returns `true` when a DES-based method (`X509Vnc` or `VncAuth`) is enabled with a
    /// password longer than the 8-byte DES limit.
    #[must_use]
    pub fn has_des_truncated_password(&self) -> bool {
        let des_enabled =
            (self.enable_vencrypt_tls && self.allow_x509_vnc) || self.allow_unencrypted_vnc_auth;
        des_enabled && self.des_password().is_some_and(|pw| pw.len() > 8)
    }

    /// Returns the ordered list of `VeNCrypt 0.2` subtypes offered when `VeNCrypt` is selected.
    #[must_use]
    pub fn offered_vencrypt_subtypes(&self) -> Vec<VeNCryptSubtype> {
        let mut out = Vec::new();
        if !self.users.is_empty() || self.shares_hashed_password() {
            out.push(VeNCryptSubtype::X509Plain);
        }
        if self.allow_x509_vnc && self.des_password().is_some() {
            out.push(VeNCryptSubtype::X509Vnc);
        }
        if self.allow_none {
            out.push(VeNCryptSubtype::X509None);
        }
        out
    }

    /// Verifies a `(username, password)` pair against `self.users` without short-circuiting
    /// on username mismatches, comparing both username and password in constant time.
    #[must_use]
    pub fn verify_user_pass(
        &self,
        username: &str,
        password: &str,
    ) -> Option<AuthenticatedPrincipal> {
        let mut matched: Option<AuthenticatedPrincipal> = None;
        for user in &self.users {
            let user_ok = ct_eq_bytes(user.username.as_bytes(), username.as_bytes());
            let pass_ok = user.password.verify(password);
            if user_ok && pass_ok && matched.is_none() {
                matched = Some(AuthenticatedPrincipal {
                    username: user.username.clone(),
                    role: user.role,
                    permissions: user.permissions,
                });
            }
        }
        matched
    }

    /// Verifies a password-only login (`RA2Pass`, or `X509Plain` with a hashed password) against
    /// `self.vnc_password`.
    ///
    /// Disabled whenever username accounts (`self.users`) are configured so password-only
    /// RA2/RA256 logins can never bypass account authentication.
    #[must_use]
    pub fn verify_vnc_password_plain(&self, candidate: &str) -> Option<AuthenticatedPrincipal> {
        if !self.users.is_empty() {
            return None;
        }
        self.vnc_password
            .as_ref()?
            .verify(candidate)
            .then(|| AuthenticatedPrincipal {
                username: "vnc-password".to_owned(),
                role: self.default_role,
                permissions: self.default_role.default_permissions(),
            })
    }

    /// Verifies what a viewer entered. Without user accounts the name does not matter.
    fn verify_login(&self, username: &str, password: &str) -> Option<AuthenticatedPrincipal> {
        if self.users.is_empty() {
            self.verify_vnc_password_plain(password)
        } else {
            self.verify_user_pass(username, password)
        }
    }

    fn has_hashes(&self) -> bool {
        self.users
            .iter()
            .map(|user| &user.password)
            .chain(&self.vnc_password)
            .any(|password| matches!(password, Password::Hash(_)))
    }

    /// Verifies a DES `VncAuth` challenge/response pair.
    #[must_use]
    pub fn verify_vnc_des_response(
        &self,
        challenge: &[u8; 16],
        response: &[u8; 16],
    ) -> Option<AuthenticatedPrincipal> {
        let pw = self.des_password()?;
        let expected = SecTypeVncAuth::compute_response(pw.as_bytes(), challenge);
        if bool::from(expected.ct_eq(response)) {
            Some(AuthenticatedPrincipal {
                username: "vnc-password".to_owned(),
                role: self.default_role,
                permissions: self.default_role.default_permissions(),
            })
        } else {
            None
        }
    }
}

/// Server cryptographic identity (X.509 TLS certificate + RSA-2048 keypair for `RA256`/`RA2`).
pub struct ServerIdentity {
    /// `tokio-rustls` TLS acceptor ready for `VeNCrypt` `X509*` connections.
    pub tls_acceptor: TlsAcceptor,
    /// SHA-256 fingerprint of the server X.509 certificate (hex).
    pub tls_cert_sha256: String,
    /// RSA private key for `RA256`/`RA2` handshakes.
    pub rsa_private_key: PrivateKey,
    /// Pre-encoded RFB `RA2` public key wire bytes (`u32(bits) || modulus || exponent`).
    pub rsa_public_wire: Vec<u8>,
}

impl fmt::Debug for ServerIdentity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ServerIdentity")
            .field("tls_cert_sha256", &self.tls_cert_sha256)
            .field("rsa_public_wire_len", &self.rsa_public_wire.len())
            .finish_non_exhaustive()
    }
}

impl ServerIdentity {
    /// Builds the identity from a PEM file holding the certificate, its PKCS#8 key and the
    /// PKCS#1 RSA key.
    pub(crate) fn from_pem(pem: &[u8]) -> Result<Self, ServerError> {
        let invalid = |part: &str, err: &dyn fmt::Display| {
            ServerError::Tls(format!("invalid {part} in the server identity: {err}"))
        };
        let cert =
            CertificateDer::from_pem_slice(pem).map_err(|e| invalid("TLS certificate", &e))?;
        let tls_key =
            PrivatePkcs8KeyDer::from_pem_slice(pem).map_err(|e| invalid("TLS key", &e))?;
        let rsa_der =
            PrivatePkcs1KeyDer::from_pem_slice(pem).map_err(|e| invalid("RSA key", &e))?;
        let rsa_private_key = PrivateKey::from_pkcs1_der(rsa_der.secret_pkcs1_der())
            .map_err(|e| invalid("RSA key", &e))?;

        let tls_cert_sha256 = hex::encode(Sha256::digest(cert.as_ref()));

        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let rustls_cfg = RustlsServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|e| ServerError::Tls(format!("rustls version error: {e}")))?
            .with_no_client_auth()
            .with_single_cert(vec![cert], PrivateKeyDer::Pkcs8(tls_key))
            .map_err(|e| ServerError::Tls(format!("rustls single_cert error: {e}")))?;

        let rsa_public_wire = encode_rsa_public_key_wire(&PublicKey::from(&rsa_private_key))?;

        Ok(Self {
            tls_acceptor: TlsAcceptor::from(Arc::new(rustls_cfg)),
            tls_cert_sha256,
            rsa_private_key,
            rsa_public_wire,
        })
    }
}

/// Completed server-side security handshake outcome.
#[derive(Debug)]
pub struct ServerAuthOutcome {
    /// Post-auth stream (TLS-wrapped, AES-EAX-wrapped, or plaintext).
    pub stream: BufferedStream,
    /// Negotiated RFB protocol version (`3.3`, `3.7`, or `3.8`).
    pub version: RfbVersion,
    /// Negotiated top-level security type.
    pub security_type: SecurityTypeId,
    /// Human-readable security description.
    pub security_detail: String,
    /// Whether the stream is transport-encrypted.
    pub encrypted: bool,
    /// Authenticated viewer principal & permissions.
    pub principal: AuthenticatedPrincipal,
}

/// Executes the RFB server `ProtocolVersion` + `SecurityType` + Auth + `SecurityResult` handshake
/// with banner/overall timeouts and per-source authentication rate-limiting.
pub async fn perform_server_handshake(
    stream: BufferedStream,
    auth: &AuthConfig,
    identity: &ServerIdentity,
    timeouts: HandshakeTimeouts,
    auth_limiter: &AuthRateLimiter,
    client_key: ClientKey,
) -> Result<ServerAuthOutcome, ServerError> {
    tokio::time::timeout(
        timeouts.handshake,
        perform_server_handshake_inner(stream, auth, identity, timeouts, auth_limiter, client_key),
    )
    .await
    .map_err(|_| ServerError::Rfb(RfbError::Timeout))?
}

#[allow(clippy::too_many_lines)]
async fn perform_server_handshake_inner(
    mut stream: BufferedStream,
    auth: &AuthConfig,
    identity: &ServerIdentity,
    timeouts: HandshakeTimeouts,
    auth_limiter: &AuthRateLimiter,
    client_key: ClientKey,
) -> Result<ServerAuthOutcome, ServerError> {
    // 1. ProtocolVersion: send RFB 003.008\n and parse client's version banner under the short
    //    banner timeout so silent clients and port scanners are dropped quickly.
    let banner_limit = timeouts.banner.min(timeouts.handshake);
    let client_banner = tokio::time::timeout(banner_limit, async {
        stream
            .write_and_flush(&RfbVersion::V3_8.to_banner())
            .await?;
        let mut banner = [0u8; RfbVersion::WIRE_LEN];
        stream.read_exact(&mut banner).await?;
        Ok::<[u8; RfbVersion::WIRE_LEN], RfbError>(banner)
    })
    .await
    .map_err(|_| ServerError::Rfb(RfbError::Timeout))??;

    let client_ver = RfbVersion::parse_banner(&client_banner)?;
    let negotiated_ver = if client_ver < RfbVersion::V3_7 {
        RfbVersion::V3_3
    } else if client_ver < RfbVersion::V3_8 {
        RfbVersion::V3_7
    } else {
        RfbVersion::V3_8
    };

    // Reject already-blocked sources before TLS or RSA key exchange to avoid wasting server CPU.
    if auth_limiter.is_blocked(client_key) {
        send_security_failure(
            &mut stream,
            negotiated_ver,
            "Too many authentication failures",
        )
        .await;
        return Err(ServerError::Rejected(
            "too many authentication failures".to_owned(),
        ));
    }

    let offered = auth.offered_security_types();
    if offered.is_empty() {
        send_security_failure(
            &mut stream,
            negotiated_ver,
            "No security types enabled on server",
        )
        .await;
        return Err(ServerError::Rejected(
            "server has no enabled security types".to_owned(),
        ));
    }

    // 2. SecurityType negotiation.
    let chosen = if negotiated_ver == RfbVersion::V3_3 {
        // RFC 6143 §7.1.2: RFB 3.3 only supports VncAuth (2) and None (1); VeNCrypt/RA2 require >= 3.7.
        let Some(selected) = offered
            .iter()
            .copied()
            .find(|sec| matches!(sec, SecurityTypeId::VncAuth | SecurityTypeId::None))
        else {
            send_security_failure(
                &mut stream,
                negotiated_ver,
                "RFB 3.3 requires VncAuth or None; upgrade to RFB 3.8 for TLS/RA256",
            )
            .await;
            return Err(ServerError::Rejected(
                "RFB 3.3 client cannot negotiate VeNCrypt or RA2".to_owned(),
            ));
        };
        let wire_u32 = u32::from(u8::from(selected));
        stream.write_and_flush(&wire_u32.to_be_bytes()).await?;
        selected
    } else {
        let mut msg = Vec::with_capacity(1 + offered.len());
        #[allow(clippy::cast_possible_truncation)]
        msg.push(offered.len() as u8);
        for &sec in &offered {
            msg.push(u8::from(sec));
        }
        stream.write_and_flush(&msg).await?;
        let raw_choice = stream.read_u8().await?;
        let sec = SecurityTypeId::from(raw_choice);
        if !offered.contains(&sec) {
            send_security_result_status(
                &mut stream,
                negotiated_ver,
                1,
                "Client selected an unoffered security type",
            )
            .await;
            return Err(ServerError::Rejected(format!(
                "client selected unsupported security type {sec:?}"
            )));
        }
        sec
    };

    // 3. Execute chosen security handshake.
    let auth_res = match chosen {
        SecurityTypeId::None => Ok((
            stream,
            "None (Unencrypted)".to_owned(),
            false,
            AuthenticatedPrincipal {
                username: "anonymous".to_owned(),
                role: auth.default_role,
                permissions: auth.default_role.default_permissions(),
            },
        )),
        SecurityTypeId::VncAuth => {
            negotiate_server_vnc_auth(stream, auth, auth_limiter, client_key).await
        }
        SecurityTypeId::VeNCrypt => {
            negotiate_server_vencrypt(stream, auth, identity, auth_limiter, client_key).await
        }
        SecurityTypeId::Ra2 => {
            negotiate_server_ra2(
                stream,
                Ra2Variant::Ra2,
                auth,
                identity,
                auth_limiter,
                client_key,
            )
            .await
        }
        SecurityTypeId::Ra256 => {
            negotiate_server_ra2(
                stream,
                Ra2Variant::Ra256,
                auth,
                identity,
                auth_limiter,
                client_key,
            )
            .await
        }
        other => {
            send_security_result_status(
                &mut stream,
                negotiated_ver,
                1,
                "Unsupported security type on server",
            )
            .await;
            return Err(ServerError::Rejected(format!(
                "unsupported security type {other:?}"
            )));
        }
    };

    let (mut stream, security_detail, encrypted, principal) = match auth_res {
        Ok(tuple) => tuple,
        Err(boxed) => match *boxed {
            HandshakeStepError::Failed {
                mut stream,
                status,
                reason,
            } => {
                send_security_result_status(&mut stream, negotiated_ver, status, &reason).await;
                return Err(ServerError::Rejected(reason));
            }
            HandshakeStepError::Transport(reason) => {
                return Err(ServerError::Rejected(reason));
            }
        },
    };

    // 4. Send SecurityResult = 0 (OK).
    // Per RFC 6143 §7.1.3, RFB 3.3 + None skips SecurityResult; RFB 3.7 + None skips SecurityResult;
    // RFB 3.8 ALWAYS sends SecurityResult.
    let send_ok = negotiated_ver == RfbVersion::V3_8 || chosen != SecurityTypeId::None;
    if send_ok {
        stream.write_and_flush(&0u32.to_be_bytes()).await?;
    }

    Ok(ServerAuthOutcome {
        stream,
        version: negotiated_ver,
        security_type: chosen,
        security_detail,
        encrypted,
        principal,
    })
}

async fn send_security_failure(stream: &mut BufferedStream, ver: RfbVersion, reason: &str) {
    let bytes = reason.as_bytes();
    let len = bytes.len().min(MAX_SECURITY_REASON_LEN);
    let len_u32 = u32::try_from(len).unwrap_or(0);
    let mut buf = Vec::with_capacity(8 + len);
    if ver == RfbVersion::V3_3 {
        buf.extend_from_slice(&0u32.to_be_bytes());
    } else {
        buf.push(0u8);
    }
    buf.extend_from_slice(&len_u32.to_be_bytes());
    buf.extend_from_slice(&bytes[..len]);
    let _ = stream.write_and_flush(&buf).await;
}

async fn send_security_result_status(
    stream: &mut BufferedStream,
    ver: RfbVersion,
    status: u32,
    reason: &str,
) {
    let mut buf = Vec::with_capacity(8 + reason.len());
    buf.extend_from_slice(&status.to_be_bytes());
    if ver == RfbVersion::V3_8 {
        let bytes = reason.as_bytes();
        let len = bytes.len().min(MAX_SECURITY_REASON_LEN);
        let len_u32 = u32::try_from(len).unwrap_or(0);
        buf.extend_from_slice(&len_u32.to_be_bytes());
        buf.extend_from_slice(&bytes[..len]);
    }
    let _ = stream.write_and_flush(&buf).await;
}

enum HandshakeStepError {
    Failed {
        stream: BufferedStream,
        status: u32,
        reason: String,
    },
    Transport(String),
}

type HandshakeStepResult =
    Result<(BufferedStream, String, bool, AuthenticatedPrincipal), Box<HandshakeStepError>>;

fn step_failed(stream: BufferedStream, status: u32, reason: String) -> Box<HandshakeStepError> {
    Box::new(HandshakeStepError::Failed {
        stream,
        status,
        reason,
    })
}

fn step_transport(reason: String) -> Box<HandshakeStepError> {
    Box::new(HandshakeStepError::Transport(reason))
}

fn finish_credential_check(
    stream: BufferedStream,
    detail: String,
    encrypted: bool,
    invalid_reason: &str,
    outcome: AuthCheckOutcome<AuthenticatedPrincipal>,
) -> HandshakeStepResult {
    match outcome {
        AuthCheckOutcome::Allowed(principal) => Ok((stream, detail, encrypted, principal)),
        AuthCheckOutcome::Failed { .. } => Err(step_failed(stream, 1, invalid_reason.to_owned())),
        AuthCheckOutcome::Blocked => Err(step_failed(
            stream,
            2,
            "Too many authentication failures".to_owned(),
        )),
    }
}

/// Checks a login and counts it for the limit of failed ones.
async fn check_login(
    auth: &AuthConfig,
    auth_limiter: &AuthRateLimiter,
    client_key: ClientKey,
    (username, password): (&str, &Zeroizing<String>),
) -> AuthCheckOutcome<AuthenticatedPrincipal> {
    /// Hashing takes much memory and a while. One at a time keeps both within limits, and no
    /// viewer can try more passwords than allowed by connecting several times at once.
    static HASHING: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

    if !auth.has_hashes() {
        return auth_limiter.check_and_record(client_key, || auth.verify_login(username, password));
    }
    let _turn = HASHING.lock().await;
    if auth_limiter.is_blocked(client_key) {
        return AuthCheckOutcome::Blocked;
    }
    let (auth, username, password) = (auth.clone(), username.to_owned(), password.clone());
    let principal = tokio::task::spawn_blocking(move || auth.verify_login(&username, &password))
        .await
        .unwrap_or_default();
    auth_limiter.check_and_record(client_key, || principal)
}

async fn negotiate_server_vnc_auth(
    mut stream: BufferedStream,
    auth: &AuthConfig,
    auth_limiter: &AuthRateLimiter,
    client_key: ClientKey,
) -> HandshakeStepResult {
    let mut challenge = [0u8; 16];
    rand::rng().fill_bytes(&mut challenge);
    if let Err(e) = stream.write_and_flush(&challenge).await {
        return Err(step_transport(format!("VncAuth write failed: {e}")));
    }
    let mut response = [0u8; 16];
    if let Err(e) = stream.read_exact(&mut response).await {
        return Err(step_transport(format!("VncAuth read failed: {e}")));
    }
    let outcome = auth_limiter.check_and_record(client_key, || {
        auth.verify_vnc_des_response(&challenge, &response)
    });
    finish_credential_check(
        stream,
        "VncAuth (Unencrypted)".to_owned(),
        false,
        "Invalid VNC password",
        outcome,
    )
}

#[allow(clippy::too_many_lines)]
async fn negotiate_server_vencrypt(
    mut stream: BufferedStream,
    auth: &AuthConfig,
    identity: &ServerIdentity,
    auth_limiter: &AuthRateLimiter,
    client_key: ClientKey,
) -> HandshakeStepResult {
    // 1. VeNCrypt version 0.2
    if let Err(e) = stream.write_and_flush(&[0u8, 2u8]).await {
        return Err(step_transport(format!(
            "VeNCrypt version write failed: {e}"
        )));
    }
    let mut cli_ver = [0u8; 2];
    if let Err(e) = stream.read_exact(&mut cli_ver).await {
        return Err(step_transport(format!(
            "VeNCrypt client version read failed: {e}"
        )));
    }
    if cli_ver[0] != 0 || cli_ver[1] < 2 {
        let _ = stream.write_and_flush(&[1u8]).await;
        return Err(step_transport(
            "Unsupported VeNCrypt client version".to_owned(),
        ));
    }
    if let Err(e) = stream.write_and_flush(&[0u8]).await {
        return Err(step_transport(format!("VeNCrypt version ack failed: {e}")));
    }

    // 2. Offer supported VeNCrypt subtypes
    let subtypes = auth.offered_vencrypt_subtypes();
    let mut list_buf = Vec::with_capacity(1 + subtypes.len() * 4);
    #[allow(clippy::cast_possible_truncation)]
    list_buf.push(subtypes.len() as u8);
    for &st in &subtypes {
        list_buf.extend_from_slice(&st.to_u32().to_be_bytes());
    }
    if let Err(e) = stream.write_and_flush(&list_buf).await {
        return Err(step_transport(format!(
            "VeNCrypt subtype write failed: {e}"
        )));
    }

    let raw_sub = match stream.read_u32_be().await {
        Ok(v) => v,
        Err(e) => {
            return Err(step_transport(format!("VeNCrypt subtype read failed: {e}")));
        }
    };
    let chosen = VeNCryptSubtype::from_u32(raw_sub);
    if !subtypes.contains(&chosen) {
        let _ = stream.write_and_flush(&[0u8]).await;
        return Err(step_transport(format!(
            "Client selected unsupported VeNCrypt subtype {chosen:?}"
        )));
    }

    // 3. Upgrade stream to TLS 1.3 (ack = 1)
    if let Err(e) = stream.write_and_flush(&[1u8]).await {
        return Err(step_transport(format!("VeNCrypt TLS ack failed: {e}")));
    }
    let raw_io = match stream.into_inner_flushed().await {
        Ok(io) => io,
        Err(e) => {
            return Err(step_transport(format!(
                "VeNCrypt stream unwrap failed: {e}"
            )));
        }
    };
    let tls_stream = match identity.tls_acceptor.accept(raw_io).await {
        Ok(s) => s,
        Err(e) => {
            return Err(step_transport(format!("VeNCrypt TLS accept failed: {e}")));
        }
    };
    let mut stream = BufferedStream::new(BoxedStream::new(tls_stream, "vencrypt-server-tls"));

    // 4. Inner authentication over TLS
    match chosen {
        VeNCryptSubtype::X509None => Ok((
            stream,
            "VeNCrypt / X509None (TLS 1.3)".to_owned(),
            true,
            AuthenticatedPrincipal {
                username: "anonymous".to_owned(),
                role: auth.default_role,
                permissions: auth.default_role.default_permissions(),
            },
        )),
        VeNCryptSubtype::X509Vnc => {
            let mut challenge = [0u8; 16];
            rand::rng().fill_bytes(&mut challenge);
            if let Err(e) = stream.write_and_flush(&challenge).await {
                return Err(step_transport(format!("X509Vnc write failed: {e}")));
            }
            let mut response = [0u8; 16];
            if let Err(e) = stream.read_exact(&mut response).await {
                return Err(step_transport(format!("X509Vnc read failed: {e}")));
            }
            let outcome = auth_limiter.check_and_record(client_key, || {
                auth.verify_vnc_des_response(&challenge, &response)
            });
            finish_credential_check(
                stream,
                "VeNCrypt / X509Vnc (TLS 1.3)".to_owned(),
                true,
                "Invalid VNC password",
                outcome,
            )
        }
        VeNCryptSubtype::X509Plain => {
            let ulen = match stream.read_u32_be().await {
                Ok(n) => usize::try_from(n).unwrap_or(usize::MAX),
                Err(e) => {
                    return Err(step_transport(format!(
                        "X509Plain user len read failed: {e}"
                    )));
                }
            };
            let plen = match stream.read_u32_be().await {
                Ok(n) => usize::try_from(n).unwrap_or(usize::MAX),
                Err(e) => {
                    return Err(step_transport(format!(
                        "X509Plain pass len read failed: {e}"
                    )));
                }
            };
            let ubytes = match stream.read_vec_bounded(ulen, 1024, "X509Plain.user").await {
                Ok(b) => b,
                Err(e) => {
                    return Err(step_transport(format!("X509Plain user read failed: {e}")));
                }
            };
            let pbytes = match stream.read_vec_bounded(plen, 1024, "X509Plain.pass").await {
                Ok(b) => Zeroizing::new(b),
                Err(e) => {
                    return Err(step_transport(format!("X509Plain pass read failed: {e}")));
                }
            };
            let user = String::from_utf8_lossy(&ubytes);
            let pass = Zeroizing::new(String::from_utf8_lossy(&pbytes).into_owned());
            let outcome = check_login(auth, auth_limiter, client_key, (&user, &pass)).await;
            finish_credential_check(
                stream,
                "VeNCrypt / X509Plain (TLS 1.3)".to_owned(),
                true,
                "Invalid username or password",
                outcome,
            )
        }
        other => Err(step_failed(
            stream,
            1,
            format!("Unsupported VeNCrypt subtype {other:?}"),
        )),
    }
}

#[allow(clippy::too_many_lines)]
async fn negotiate_server_ra2(
    mut stream: BufferedStream,
    variant: Ra2Variant,
    auth: &AuthConfig,
    identity: &ServerIdentity,
    auth_limiter: &AuthRateLimiter,
    client_key: ClientKey,
) -> HandshakeStepResult {
    // 1. Send server RSA public key
    if let Err(e) = stream.write_and_flush(&identity.rsa_public_wire).await {
        return Err(step_transport(format!(
            "RA2 server pubkey write failed: {e}"
        )));
    }

    // 2. Read client RSA public key
    let (cli_pub, cli_pub_wire) = match read_rsa_public_key_wire(&mut stream).await {
        Ok(v) => v,
        Err(e) => {
            return Err(step_transport(format!(
                "RA2 client pubkey read failed: {e}"
            )));
        }
    };

    // 3. Generate & send ServerRandom encrypted with client RSA public key
    let mut server_random = Zeroizing::new(vec![0u8; variant.key_len()]);
    rand::rng().fill_bytes(&mut server_random);
    let enc_srv = {
        let mut rng = rand::rng();
        match cli_pub.encrypt(&mut rng, Pkcs1v15Encrypt, &server_random) {
            Ok(ct) => ct,
            Err(e) => {
                return Err(step_transport(format!(
                    "RA2 ServerRandom RSA encrypt failed: {e}"
                )));
            }
        }
    };
    let enc_len = u16::try_from(enc_srv.len()).unwrap_or(0);
    let mut rnd_msg = Vec::with_capacity(2 + enc_srv.len());
    rnd_msg.extend_from_slice(&enc_len.to_be_bytes());
    rnd_msg.extend_from_slice(&enc_srv);
    if let Err(e) = stream.write_and_flush(&rnd_msg).await {
        return Err(step_transport(format!(
            "RA2 ServerRandom write failed: {e}"
        )));
    }

    // 4. Read & RSA-decrypt ClientRandom.
    // Mitigate Bleichenbacher PKCS#1 v1.5 padding/length oracles: if decryption fails or
    // produces the wrong length, substitute a fresh random key of `variant.key_len()` and
    // continue into AES-EAX + ClientHash verification so the peer sees an identical failure.
    let cli_rnd_len = match stream.read_u16_be().await {
        Ok(n) => usize::from(n),
        Err(e) => {
            tracing::debug!(target: "RfbServer", %e, "RA2 ClientRandom len read failed");
            return Err(step_transport("RA2 authentication failed".to_owned()));
        }
    };
    let enc_cli = match stream
        .read_vec_bounded(cli_rnd_len, 1024, "RA2.client_random")
        .await
    {
        Ok(b) => b,
        Err(e) => {
            tracing::debug!(target: "RfbServer", %e, "RA2 ClientRandom read failed");
            return Err(step_transport("RA2 authentication failed".to_owned()));
        }
    };
    let mut fallback_random = Zeroizing::new(vec![0u8; variant.key_len()]);
    rand::rng().fill_bytes(&mut fallback_random);
    let client_random = match identity.rsa_private_key.decrypt(Pkcs1v15Encrypt, &enc_cli) {
        Ok(pt) if pt.len() == variant.key_len() => Zeroizing::new(pt),
        Ok(_) | Err(_) => {
            tracing::debug!(
                target: "RfbServer",
                "RA2 ClientRandom decrypt/length invalid; continuing with random fallback key"
            );
            fallback_random
        }
    };

    // 5. Upgrade to directional AES-EAX stream (server reads with client_key, writes with server_key!)
    let (client_key_bytes, server_key_bytes) =
        variant.derive_session_keys(&server_random, &client_random);
    let raw_io = match stream.into_inner_flushed().await {
        Ok(io) => io,
        Err(e) => {
            tracing::debug!(target: "RfbServer", %e, "RA2 stream unwrap failed");
            return Err(step_transport("RA2 authentication failed".to_owned()));
        }
    };
    let mut eax = match AesEaxStream::new(raw_io, &client_key_bytes, &server_key_bytes) {
        Ok(s) => s,
        Err(e) => {
            tracing::debug!(target: "RfbServer", %e, "RA2 AES-EAX init failed");
            return Err(step_transport("RA2 authentication failed".to_owned()));
        }
    };

    // 5a. Send ServerHash = Hash(ServerPubWire || ClientPubWire) & verify ClientHash
    let srv_hash = variant.hash_parts(&[&identity.rsa_public_wire, &cli_pub_wire]);
    if let Err(e) = eax.write_all(&srv_hash).await {
        tracing::debug!(target: "RfbServer", %e, "RA2 ServerHash write failed");
        return Err(step_transport("RA2 authentication failed".to_owned()));
    }
    if let Err(e) = eax.flush().await {
        tracing::debug!(target: "RfbServer", %e, "RA2 ServerHash flush failed");
        return Err(step_transport("RA2 authentication failed".to_owned()));
    }
    let expected_cli_hash = variant.hash_parts(&[&cli_pub_wire, &identity.rsa_public_wire]);
    let mut got_cli_hash = vec![0u8; variant.hash_len()];
    if let Err(e) = eax.read_exact(&mut got_cli_hash).await {
        tracing::debug!(target: "RfbServer", %e, "RA2 ClientHash read failed");
        return Err(step_transport("RA2 authentication failed".to_owned()));
    }
    if !bool::from(got_cli_hash.ct_eq(&expected_cli_hash)) {
        return Err(step_failed(
            BufferedStream::new(BoxedStream::new(eax, "ra2-server")),
            1,
            "RA2 authentication failed".to_owned(),
        ));
    }

    // 5b. Request credentials (subtype 1 = User+Pass if users exist, else subtype 2 = PassOnly)
    let subtype = if auth.users.is_empty() {
        RA2_SUBTYPE_PASS_ONLY
    } else {
        RA2_SUBTYPE_USER_PASS
    };
    if let Err(e) = eax.write_all(&[subtype]).await {
        return Err(step_transport(format!("RA2 subtype write failed: {e}")));
    }
    if let Err(e) = eax.flush().await {
        return Err(step_transport(format!("RA2 subtype flush failed: {e}")));
    }

    let ulen = match eax.read_u8().await {
        Ok(n) => usize::from(n),
        Err(e) => {
            return Err(step_transport(format!("RA2 user len read failed: {e}")));
        }
    };
    let mut ubytes = vec![0u8; ulen];
    if let Err(e) = eax.read_exact(&mut ubytes).await {
        return Err(step_transport(format!("RA2 user read failed: {e}")));
    }
    let plen = match eax.read_u8().await {
        Ok(n) => usize::from(n),
        Err(e) => {
            return Err(step_transport(format!("RA2 pass len read failed: {e}")));
        }
    };
    let mut pbytes = Zeroizing::new(vec![0u8; plen]);
    if let Err(e) = eax.read_exact(&mut pbytes).await {
        return Err(step_transport(format!("RA2 pass read failed: {e}")));
    }

    let user = String::from_utf8_lossy(&ubytes);
    let pass = Zeroizing::new(String::from_utf8_lossy(&pbytes).into_owned());
    let wrapped = BufferedStream::new(BoxedStream::new(eax, "ra2-server-aes-eax"));

    let outcome = check_login(auth, auth_limiter, client_key, (&user, &pass)).await;
    let detail = match variant {
        Ra2Variant::Ra256 => "RA256 (AES-256-EAX)".to_owned(),
        Ra2Variant::Ra2 => "RA2 (AES-128-EAX)".to_owned(),
        _ => "RA2".to_owned(),
    };

    finish_credential_check(wrapped, detail, true, "RA2 authentication failed", outcome)
}

/// Constant-time comparison of two byte slices (length equality checked without leaking content).
fn ct_eq_bytes(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && bool::from(a.ct_eq(b))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn missing_credentials_never_enable_unauthenticated_access() {
        let mut auth = AuthConfig::default();
        assert!(auth.validate().is_err());
        assert_eq!(auth.offered_security_types().len(), 0);
        assert_eq!(auth.offered_vencrypt_subtypes().len(), 0);

        auth.allow_none = true;
        assert!(auth.validate().is_ok());
        assert_eq!(
            auth.offered_vencrypt_subtypes(),
            [VeNCryptSubtype::X509None]
        );
    }

    #[test]
    fn credentials_must_be_usable() {
        let mut auth = AuthConfig {
            vnc_password: Some("".into()),
            ..AuthConfig::default()
        };
        assert!(auth.validate().is_err(), "empty shared password");

        auth.vnc_password = Some("pw".into());
        assert!(auth.validate().is_ok());
        assert_eq!(auth.offered_vencrypt_subtypes(), [VeNCryptSubtype::X509Vnc]);

        // A hash rules out the methods that calculate with the password.
        auth.vnc_password = Password::hash("pw").ok();
        assert!(auth.validate().is_ok());
        assert_eq!(
            auth.offered_vencrypt_subtypes(),
            [VeNCryptSubtype::X509Plain]
        );
        assert!(!auth.has_des_truncated_password());
        assert!(auth.verify_login("anyone", "pw").is_some());
        assert!(auth.verify_login("anyone", "PW").is_none());
        auth.allow_unencrypted_vnc_auth = true;
        assert!(auth.validate().is_err(), "VncAuth with a hash");
        auth.allow_unencrypted_vnc_auth = false;
        auth.vnc_password = Some("pw".into());

        auth.users.push(UserAccount::new("bob", "", Role::Standard));
        assert!(auth.validate().is_err(), "empty user password");

        auth.users.clear();
        auth.enable_vencrypt_tls = false;
        auth.enable_ra256 = false;
        assert!(auth.validate().is_err(), "no usable security type");
    }

    #[test]
    fn username_auth_excludes_x509_vnc_and_password_only_ra2_unless_explicitly_allowed() {
        let mut auth = AuthConfig {
            allow_x509_vnc: false,
            allow_unencrypted_vnc_auth: false,
            ..AuthConfig::default()
        };
        auth.users.push(UserAccount::new(
            "alice",
            "long-secret-password",
            Role::Admin,
        ));
        assert!(auth.validate().is_ok());
        assert_eq!(
            auth.offered_vencrypt_subtypes(),
            [VeNCryptSubtype::X509Plain]
        );
        assert_eq!(
            auth.offered_security_types(),
            [SecurityTypeId::VeNCrypt, SecurityTypeId::Ra256]
        );
        assert!(!auth.has_des_truncated_password());

        // Enabling VncAuth alone with vnc_password must NOT offer X509Vnc or password-only RA2.
        auth.allow_unencrypted_vnc_auth = true;
        auth.vnc_password = Some("long-secret-password".into());
        assert_eq!(
            auth.offered_vencrypt_subtypes(),
            [VeNCryptSubtype::X509Plain]
        );
        assert!(
            auth.offered_security_types()
                .contains(&SecurityTypeId::VncAuth)
        );
        assert!(
            auth.verify_vnc_password_plain("long-secret-password")
                .is_none()
        );
        assert!(auth.has_des_truncated_password());

        // Opting in to X509Vnc adds X509Vnc without enabling password-only RA2.
        auth.allow_x509_vnc = true;
        auth.allow_unencrypted_vnc_auth = false;
        assert_eq!(
            auth.offered_vencrypt_subtypes(),
            [VeNCryptSubtype::X509Plain, VeNCryptSubtype::X509Vnc]
        );
        assert!(
            !auth
                .offered_security_types()
                .contains(&SecurityTypeId::VncAuth)
        );
        assert!(
            auth.verify_vnc_password_plain("long-secret-password")
                .is_none()
        );
        assert!(auth.has_des_truncated_password());
    }
}
