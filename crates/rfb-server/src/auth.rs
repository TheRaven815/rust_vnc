//! Server-side RFB 3.3 / 3.7 / 3.8 security negotiation (`P6.1`):
//! - **`VeNCrypt (19)` v0.2 TLS 1.3** (`X509Plain`, `X509Vnc`, `X509None`) — default mandatory transport
//! - **`RA256 (129)` & `RA2 (5)`** (`RSA-2048` + `AES-256-EAX` / `AES-128-EAX`)
//! - Optional **`VncAuth (2)`** (DES challenge-response) and **`None (1)`** (explicit opt-in only)

use std::fmt;
use std::sync::Arc;

use rand::RngCore;
use rfb_core::protocol::MAX_SECURITY_REASON_LEN;
use rfb_core::{RfbError, RfbVersion, SecurityTypeId};
use rfb_crypto::ra2::{encode_rsa_public_key_wire, read_rsa_public_key_wire};
use rfb_crypto::{
    AesEaxStream, RA2_SUBTYPE_PASS_ONLY, RA2_SUBTYPE_USER_PASS, Ra2Variant, SecTypeVncAuth,
    VeNCryptSubtype,
};
use rfb_transport::{BoxedStream, BufferedStream};
use rsa::{Pkcs1v15Encrypt, RsaPrivateKey, RsaPublicKey};
use rustls::ServerConfig as RustlsServerConfig;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio_rustls::TlsAcceptor;
use zeroize::Zeroizing;

use crate::error::ServerError;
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
    /// Allow unencrypted `VncAuth (2)` (DES challenge-response). Default: `false` (TLS/RA256 first).
    pub allow_unencrypted_vnc_auth: bool,
    /// Allow completely unauthenticated/unencrypted `None (1)`. Default: `false` (dev/local tests only).
    pub allow_none: bool,
    /// Optional VNC-only shared password (used by `X509Vnc`, `RA2Pass`, and `VncAuth`).
    pub vnc_password: Option<Zeroizing<String>>,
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
    /// Returns the ordered list of top-level RFB [`SecurityTypeId`]s offered to connecting clients.
    #[must_use]
    pub fn offered_security_types(&self) -> Vec<SecurityTypeId> {
        let mut out = Vec::new();
        if self.enable_vencrypt_tls {
            out.push(SecurityTypeId::VeNCrypt);
        }
        if self.enable_ra256 && (!self.users.is_empty() || self.vnc_password.is_some()) {
            out.push(SecurityTypeId::Ra256);
        }
        if self.enable_ra2 && (!self.users.is_empty() || self.vnc_password.is_some()) {
            out.push(SecurityTypeId::Ra2);
        }
        if self.allow_unencrypted_vnc_auth && self.vnc_password.is_some() {
            out.push(SecurityTypeId::VncAuth);
        }
        if self.allow_none {
            out.push(SecurityTypeId::None);
        }
        out
    }

    /// Returns the ordered list of `VeNCrypt 0.2` subtypes offered when `VeNCrypt` is selected.
    #[must_use]
    pub fn offered_vencrypt_subtypes(&self) -> Vec<VeNCryptSubtype> {
        let mut out = Vec::new();
        if !self.users.is_empty() {
            out.push(VeNCryptSubtype::X509Plain);
        }
        if self.vnc_password.is_some() {
            out.push(VeNCryptSubtype::X509Vnc);
        }
        if self.allow_none || (self.users.is_empty() && self.vnc_password.is_none()) {
            out.push(VeNCryptSubtype::X509None);
        }
        out
    }

    /// Verifies a `(username, password)` pair against `self.users`.
    #[must_use]
    pub fn verify_user_pass(
        &self,
        username: &str,
        password: &str,
    ) -> Option<AuthenticatedPrincipal> {
        for user in &self.users {
            if user.username == username && user.verify_password(password) {
                return Some(AuthenticatedPrincipal {
                    username: user.username.clone(),
                    role: user.role,
                    permissions: user.permissions,
                });
            }
        }
        None
    }

    /// Verifies a password-only login (`RA2Pass`) against `self.vnc_password`.
    #[must_use]
    pub fn verify_vnc_password_plain(&self, candidate: &str) -> Option<AuthenticatedPrincipal> {
        let expected = self.vnc_password.as_ref()?.as_bytes();
        let given = candidate.as_bytes();
        if expected.len() == given.len() && bool::from(expected.ct_eq(given)) {
            return Some(AuthenticatedPrincipal {
                username: "vnc-password".to_owned(),
                role: self.default_role,
                permissions: self.default_role.default_permissions(),
            });
        }
        None
    }

    /// Verifies a DES `VncAuth` challenge/response pair.
    #[must_use]
    pub fn verify_vnc_des_response(
        &self,
        challenge: &[u8; 16],
        response: &[u8; 16],
    ) -> Option<AuthenticatedPrincipal> {
        let pw = self.vnc_password.as_ref()?;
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

/// Pre-generated server cryptographic identity (X.509 TLS certificate + RSA-2048 keypair for `RA256`/`RA2`).
pub struct ServerIdentity {
    /// `tokio-rustls` TLS acceptor ready for `VeNCrypt` `X509*` connections.
    pub tls_acceptor: TlsAcceptor,
    /// SHA-256 fingerprint of the server X.509 certificate (hex).
    pub tls_cert_sha256: String,
    /// RSA private key for `RA256`/`RA2` handshakes.
    pub rsa_private_key: RsaPrivateKey,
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
    /// Generates a fresh self-signed X.509 TLS certificate (`rcgen`) and RSA keypair (`rsa_bits`, default 2048).
    pub fn generate(san_names: &[String], rsa_bits: usize) -> Result<Self, ServerError> {
        let names = if san_names.is_empty() {
            vec!["localhost".to_owned(), "127.0.0.1".to_owned()]
        } else {
            san_names.to_vec()
        };
        let cert = rcgen::generate_simple_self_signed(names).map_err(|e| {
            ServerError::Tls(format!("failed to generate self-signed X.509 cert: {e}"))
        })?;
        let cert_der = CertificateDer::from(cert.cert.der().to_vec());
        let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(cert.key_pair.serialize_der()));

        let tls_cert_sha256 = hex::encode(Sha256::digest(cert_der.as_ref()));

        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let rustls_cfg = RustlsServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|e| ServerError::Tls(format!("rustls version error: {e}")))?
            .with_no_client_auth()
            .with_single_cert(vec![cert_der], key_der)
            .map_err(|e| ServerError::Tls(format!("rustls single_cert error: {e}")))?;

        let tls_acceptor = TlsAcceptor::from(Arc::new(rustls_cfg));

        let bits = rsa_bits.clamp(1024, 4096);
        let mut rng = rand::thread_rng();
        let rsa_private_key = RsaPrivateKey::new(&mut rng, bits)
            .map_err(|e| ServerError::Tls(format!("RSA keygen failed: {e}")))?;
        let rsa_public_wire = encode_rsa_public_key_wire(&RsaPublicKey::from(&rsa_private_key))?;

        Ok(Self {
            tls_acceptor,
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

/// Executes the RFB server `ProtocolVersion` + `SecurityType` + Auth + `SecurityResult` handshake.
#[allow(clippy::too_many_lines)]
pub async fn perform_server_handshake(
    mut stream: BufferedStream,
    auth: &AuthConfig,
    identity: &ServerIdentity,
) -> Result<ServerAuthOutcome, ServerError> {
    // 1. ProtocolVersion: send RFB 003.008\n and parse client's version banner.
    stream
        .write_and_flush(&RfbVersion::V3_8.to_banner())
        .await?;
    let mut client_banner = [0u8; RfbVersion::WIRE_LEN];
    stream.read_exact(&mut client_banner).await?;
    let client_ver = RfbVersion::parse_banner(&client_banner)?;
    let negotiated_ver = if client_ver < RfbVersion::V3_7 {
        RfbVersion::V3_3
    } else if client_ver < RfbVersion::V3_8 {
        RfbVersion::V3_7
    } else {
        RfbVersion::V3_8
    };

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
        let selected = offered[0];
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
            send_security_result_failed(
                &mut stream,
                negotiated_ver,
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
        SecurityTypeId::VncAuth => negotiate_server_vnc_auth(stream, auth).await,
        SecurityTypeId::VeNCrypt => negotiate_server_vencrypt(stream, auth, identity).await,
        SecurityTypeId::Ra2 => negotiate_server_ra2(stream, Ra2Variant::Ra2, auth, identity).await,
        SecurityTypeId::Ra256 => {
            negotiate_server_ra2(stream, Ra2Variant::Ra256, auth, identity).await
        }
        other => {
            send_security_result_failed(
                &mut stream,
                negotiated_ver,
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
        Err(boxed) => {
            let (mut fail_stream, reason) = *boxed;
            send_security_result_failed(&mut fail_stream, negotiated_ver, &reason).await;
            return Err(ServerError::Rejected(reason));
        }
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

async fn send_security_result_failed(stream: &mut BufferedStream, ver: RfbVersion, reason: &str) {
    let mut buf = Vec::with_capacity(8 + reason.len());
    buf.extend_from_slice(&1u32.to_be_bytes());
    if ver == RfbVersion::V3_8 {
        let bytes = reason.as_bytes();
        let len = bytes.len().min(MAX_SECURITY_REASON_LEN);
        let len_u32 = u32::try_from(len).unwrap_or(0);
        buf.extend_from_slice(&len_u32.to_be_bytes());
        buf.extend_from_slice(&bytes[..len]);
    }
    let _ = stream.write_and_flush(&buf).await;
}

type HandshakeStepResult =
    Result<(BufferedStream, String, bool, AuthenticatedPrincipal), Box<(BufferedStream, String)>>;

async fn negotiate_server_vnc_auth(
    mut stream: BufferedStream,
    auth: &AuthConfig,
) -> HandshakeStepResult {
    let mut challenge = [0u8; 16];
    rand::thread_rng().fill_bytes(&mut challenge);
    if let Err(e) = stream.write_and_flush(&challenge).await {
        return Err(Box::new((stream, format!("VncAuth write failed: {e}"))));
    }
    let mut response = [0u8; 16];
    if let Err(e) = stream.read_exact(&mut response).await {
        return Err(Box::new((stream, format!("VncAuth read failed: {e}"))));
    }
    match auth.verify_vnc_des_response(&challenge, &response) {
        Some(principal) => Ok((stream, "VncAuth (Unencrypted)".to_owned(), false, principal)),
        None => Err(Box::new((stream, "Invalid VNC password".to_owned()))),
    }
}

#[allow(clippy::too_many_lines)]
async fn negotiate_server_vencrypt(
    mut stream: BufferedStream,
    auth: &AuthConfig,
    identity: &ServerIdentity,
) -> HandshakeStepResult {
    // 1. VeNCrypt version 0.2
    if let Err(e) = stream.write_and_flush(&[0u8, 2u8]).await {
        return Err(Box::new((
            stream,
            format!("VeNCrypt version write failed: {e}"),
        )));
    }
    let mut cli_ver = [0u8; 2];
    if let Err(e) = stream.read_exact(&mut cli_ver).await {
        return Err(Box::new((
            stream,
            format!("VeNCrypt client version read failed: {e}"),
        )));
    }
    if cli_ver[0] != 0 || cli_ver[1] < 2 {
        let _ = stream.write_and_flush(&[1u8]).await;
        return Err(Box::new((
            stream,
            "Unsupported VeNCrypt client version".to_owned(),
        )));
    }
    if let Err(e) = stream.write_and_flush(&[0u8]).await {
        return Err(Box::new((
            stream,
            format!("VeNCrypt version ack failed: {e}"),
        )));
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
        return Err(Box::new((
            stream,
            format!("VeNCrypt subtype write failed: {e}"),
        )));
    }

    let raw_sub = match stream.read_u32_be().await {
        Ok(v) => v,
        Err(e) => {
            return Err(Box::new((
                stream,
                format!("VeNCrypt subtype read failed: {e}"),
            )));
        }
    };
    let chosen = VeNCryptSubtype::from_u32(raw_sub);
    if !subtypes.contains(&chosen) {
        let _ = stream.write_and_flush(&[0u8]).await;
        return Err(Box::new((
            stream,
            format!("Client selected unsupported VeNCrypt subtype {chosen:?}"),
        )));
    }

    // 3. Upgrade stream to TLS 1.3 (ack = 1)
    if let Err(e) = stream.write_and_flush(&[1u8]).await {
        return Err(Box::new((stream, format!("VeNCrypt TLS ack failed: {e}"))));
    }
    let raw_io = match stream.into_inner_flushed().await {
        Ok(io) => io,
        Err(e) => {
            return Err(Box::new((
                BufferedStream::new(BoxedStream::new(tokio::io::empty(), "closed")),
                format!("VeNCrypt stream unwrap failed: {e}"),
            )));
        }
    };
    let tls_stream = match identity.tls_acceptor.accept(raw_io).await {
        Ok(s) => s,
        Err(e) => {
            return Err(Box::new((
                BufferedStream::new(BoxedStream::new(tokio::io::empty(), "closed")),
                format!("VeNCrypt TLS accept failed: {e}"),
            )));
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
            rand::thread_rng().fill_bytes(&mut challenge);
            if let Err(e) = stream.write_and_flush(&challenge).await {
                return Err(Box::new((stream, format!("X509Vnc write failed: {e}"))));
            }
            let mut response = [0u8; 16];
            if let Err(e) = stream.read_exact(&mut response).await {
                return Err(Box::new((stream, format!("X509Vnc read failed: {e}"))));
            }
            match auth.verify_vnc_des_response(&challenge, &response) {
                Some(principal) => Ok((
                    stream,
                    "VeNCrypt / X509Vnc (TLS 1.3)".to_owned(),
                    true,
                    principal,
                )),
                None => Err(Box::new((stream, "Invalid VNC password".to_owned()))),
            }
        }
        VeNCryptSubtype::X509Plain => {
            let ulen = match stream.read_u32_be().await {
                Ok(n) => usize::try_from(n).unwrap_or(usize::MAX),
                Err(e) => {
                    return Err(Box::new((
                        stream,
                        format!("X509Plain user len read failed: {e}"),
                    )));
                }
            };
            let plen = match stream.read_u32_be().await {
                Ok(n) => usize::try_from(n).unwrap_or(usize::MAX),
                Err(e) => {
                    return Err(Box::new((
                        stream,
                        format!("X509Plain pass len read failed: {e}"),
                    )));
                }
            };
            let ubytes = match stream.read_vec_bounded(ulen, 1024, "X509Plain.user").await {
                Ok(b) => b,
                Err(e) => {
                    return Err(Box::new((
                        stream,
                        format!("X509Plain user read failed: {e}"),
                    )));
                }
            };
            let pbytes = match stream.read_vec_bounded(plen, 1024, "X509Plain.pass").await {
                Ok(b) => Zeroizing::new(b),
                Err(e) => {
                    return Err(Box::new((
                        stream,
                        format!("X509Plain pass read failed: {e}"),
                    )));
                }
            };
            let user = String::from_utf8_lossy(&ubytes);
            let pass = Zeroizing::new(String::from_utf8_lossy(&pbytes).into_owned());
            match auth.verify_user_pass(&user, &pass) {
                Some(principal) => Ok((
                    stream,
                    "VeNCrypt / X509Plain (TLS 1.3)".to_owned(),
                    true,
                    principal,
                )),
                None => Err(Box::new((
                    stream,
                    "Invalid username or password".to_owned(),
                ))),
            }
        }
        other => Err(Box::new((
            stream,
            format!("Unsupported VeNCrypt subtype {other:?}"),
        ))),
    }
}

#[allow(clippy::too_many_lines)]
async fn negotiate_server_ra2(
    mut stream: BufferedStream,
    variant: Ra2Variant,
    auth: &AuthConfig,
    identity: &ServerIdentity,
) -> HandshakeStepResult {
    // 1. Send server RSA public key
    if let Err(e) = stream.write_and_flush(&identity.rsa_public_wire).await {
        return Err(Box::new((
            stream,
            format!("RA2 server pubkey write failed: {e}"),
        )));
    }

    // 2. Read client RSA public key
    let (cli_pub, cli_pub_wire) = match read_rsa_public_key_wire(&mut stream).await {
        Ok(v) => v,
        Err(e) => {
            return Err(Box::new((
                stream,
                format!("RA2 client pubkey read failed: {e}"),
            )));
        }
    };

    // 3. Generate & send ServerRandom encrypted with client RSA public key
    let mut server_random = Zeroizing::new(vec![0u8; variant.key_len()]);
    rand::thread_rng().fill_bytes(&mut server_random);
    let enc_srv = {
        let mut rng = rand::thread_rng();
        match cli_pub.encrypt(&mut rng, Pkcs1v15Encrypt, &server_random) {
            Ok(ct) => ct,
            Err(e) => {
                return Err(Box::new((
                    stream,
                    format!("RA2 ServerRandom RSA encrypt failed: {e}"),
                )));
            }
        }
    };
    let enc_len = u16::try_from(enc_srv.len()).unwrap_or(0);
    let mut rnd_msg = Vec::with_capacity(2 + enc_srv.len());
    rnd_msg.extend_from_slice(&enc_len.to_be_bytes());
    rnd_msg.extend_from_slice(&enc_srv);
    if let Err(e) = stream.write_and_flush(&rnd_msg).await {
        return Err(Box::new((
            stream,
            format!("RA2 ServerRandom write failed: {e}"),
        )));
    }

    // 4. Read & RSA-decrypt ClientRandom
    let cli_rnd_len = match stream.read_u16_be().await {
        Ok(n) => usize::from(n),
        Err(e) => {
            return Err(Box::new((
                stream,
                format!("RA2 ClientRandom len read failed: {e}"),
            )));
        }
    };
    let enc_cli = match stream
        .read_vec_bounded(cli_rnd_len, 1024, "RA2.client_random")
        .await
    {
        Ok(b) => b,
        Err(e) => {
            return Err(Box::new((
                stream,
                format!("RA2 ClientRandom read failed: {e}"),
            )));
        }
    };
    let client_random = match identity.rsa_private_key.decrypt(Pkcs1v15Encrypt, &enc_cli) {
        Ok(pt) if pt.len() == variant.key_len() => Zeroizing::new(pt),
        Ok(_) => {
            return Err(Box::new((
                stream,
                "RA2 ClientRandom length mismatch".to_owned(),
            )));
        }
        Err(e) => {
            return Err(Box::new((
                stream,
                format!("RA2 ClientRandom decrypt failed: {e}"),
            )));
        }
    };

    // 5. Upgrade to directional AES-EAX stream (server reads with client_key, writes with server_key!)
    let (client_key, server_key) = variant.derive_session_keys(&server_random, &client_random);
    let raw_io = match stream.into_inner_flushed().await {
        Ok(io) => io,
        Err(e) => {
            return Err(Box::new((
                BufferedStream::new(BoxedStream::new(tokio::io::empty(), "closed")),
                format!("RA2 stream unwrap failed: {e}"),
            )));
        }
    };
    let mut eax = match AesEaxStream::new(raw_io, &client_key, &server_key) {
        Ok(s) => s,
        Err(e) => {
            return Err(Box::new((
                BufferedStream::new(BoxedStream::new(tokio::io::empty(), "closed")),
                format!("RA2 AES-EAX init failed: {e}"),
            )));
        }
    };

    // 5a. Send ServerHash = Hash(ServerPubWire || ClientPubWire) & verify ClientHash
    let srv_hash = variant.hash_parts(&[&identity.rsa_public_wire, &cli_pub_wire]);
    if let Err(e) = eax.write_all(&srv_hash).await {
        return Err(Box::new((
            BufferedStream::new(BoxedStream::new(eax, "ra2-server")),
            format!("RA2 ServerHash write failed: {e}"),
        )));
    }
    if let Err(e) = eax.flush().await {
        return Err(Box::new((
            BufferedStream::new(BoxedStream::new(eax, "ra2-server")),
            format!("RA2 ServerHash flush failed: {e}"),
        )));
    }
    let expected_cli_hash = variant.hash_parts(&[&cli_pub_wire, &identity.rsa_public_wire]);
    let mut got_cli_hash = vec![0u8; variant.hash_len()];
    if let Err(e) = eax.read_exact(&mut got_cli_hash).await {
        return Err(Box::new((
            BufferedStream::new(BoxedStream::new(eax, "ra2-server")),
            format!("RA2 ClientHash read failed: {e}"),
        )));
    }
    if !bool::from(got_cli_hash.ct_eq(&expected_cli_hash)) {
        return Err(Box::new((
            BufferedStream::new(BoxedStream::new(eax, "ra2-server")),
            "RA2 ClientHash verification failed".to_owned(),
        )));
    }

    // 5b. Request credentials (subtype 1 = User+Pass if users exist, else subtype 2 = PassOnly)
    let subtype = if auth.users.is_empty() {
        RA2_SUBTYPE_PASS_ONLY
    } else {
        RA2_SUBTYPE_USER_PASS
    };
    if let Err(e) = eax.write_all(&[subtype]).await {
        return Err(Box::new((
            BufferedStream::new(BoxedStream::new(eax, "ra2-server")),
            format!("RA2 subtype write failed: {e}"),
        )));
    }
    if let Err(e) = eax.flush().await {
        return Err(Box::new((
            BufferedStream::new(BoxedStream::new(eax, "ra2-server")),
            format!("RA2 subtype flush failed: {e}"),
        )));
    }

    let ulen = match eax.read_u8().await {
        Ok(n) => usize::from(n),
        Err(e) => {
            return Err(Box::new((
                BufferedStream::new(BoxedStream::new(eax, "ra2-server")),
                format!("RA2 user len read failed: {e}"),
            )));
        }
    };
    let mut ubytes = vec![0u8; ulen];
    if let Err(e) = eax.read_exact(&mut ubytes).await {
        return Err(Box::new((
            BufferedStream::new(BoxedStream::new(eax, "ra2-server")),
            format!("RA2 user read failed: {e}"),
        )));
    }
    let plen = match eax.read_u8().await {
        Ok(n) => usize::from(n),
        Err(e) => {
            return Err(Box::new((
                BufferedStream::new(BoxedStream::new(eax, "ra2-server")),
                format!("RA2 pass len read failed: {e}"),
            )));
        }
    };
    let mut pbytes = Zeroizing::new(vec![0u8; plen]);
    if let Err(e) = eax.read_exact(&mut pbytes).await {
        return Err(Box::new((
            BufferedStream::new(BoxedStream::new(eax, "ra2-server")),
            format!("RA2 pass read failed: {e}"),
        )));
    }

    let user = String::from_utf8_lossy(&ubytes);
    let pass = Zeroizing::new(String::from_utf8_lossy(&pbytes).into_owned());
    let wrapped = BufferedStream::new(BoxedStream::new(eax, "ra2-server-aes-eax"));

    let principal = if subtype == RA2_SUBTYPE_USER_PASS {
        auth.verify_user_pass(&user, &pass)
    } else {
        auth.verify_vnc_password_plain(&pass)
    };
    let detail = match variant {
        Ra2Variant::Ra256 => "RA256 (AES-256-EAX)".to_owned(),
        Ra2Variant::Ra2 => "RA2 (AES-128-EAX)".to_owned(),
        _ => "RA2".to_owned(),
    };

    match principal {
        Some(p) => Ok((wrapped, detail, true, p)),
        None => Err(Box::new((wrapped, "Invalid RA2 credentials".to_owned()))),
    }
}

/// Ensures `RfbError` is used in auth helper conversions.
pub(crate) fn _check_rfb_err(err: RfbError) -> ServerError {
    ServerError::Rfb(err)
}
