//! `VeNCrypt (19)` version `0.2` security negotiation and `tokio-rustls` TLS stream wrapper.
//!
//! Supports:
//! - `X509None (260)`, `X509Vnc (261)`, `X509Plain (262)` (certificate-based TLS + TOFU `SecVerifier`)
//! - `None (1)`, `VncAuth (2)` (unencrypted, only if the policy and `SecVerifier` permit it)
//! - `Plain (256)` (only when explicitly permitted by policy and approved via `SecVerifier`)
//!
//! `TLSNone (257)`, `TLSVnc (258)` and `TLSPlain (259)` use anonymous TLS, which `rustls` does not
//! implement. They end in [`RfbError::AnonymousTlsOnly`] if the server offers nothing else.

use std::sync::{Arc, Mutex};

use rfb_core::{RfbError, SecurityTypeId};
use rfb_transport::{BoxedStream, BufferedStream};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, Error as RustlsError, SignatureScheme};
use tokio_rustls::TlsConnector;
use zeroize::Zeroizing;

use crate::plain::{Credentials, write_vencrypt_plain_credentials};
use crate::policy::{SecurityPolicy, VeNCryptSubtype};
use crate::verifier::{HostFingerprint, HostIdentityKind, SecVerifier};
use crate::{SecTypeVncAuth, SecurityType};

/// Outcome of a completed `VeNCrypt (19)` handshake.
#[derive(Debug)]
pub struct VeNCryptOutcome {
    /// Selected `VeNCrypt` subtype.
    pub subtype: VeNCryptSubtype,
    /// Verified server certificate fingerprint, if TLS was negotiated.
    pub fingerprint: Option<HostFingerprint>,
    /// Post-handshake stream (TLS-wrapped for `X509*`, otherwise the original one).
    pub stream: BufferedStream,
}

/// Custom `rustls` certificate verifier that delegates server identity validation to
/// [`SecVerifier`] (TOFU SHA-256 fingerprint + MITM `DeviceIdentityChanged` check) while
/// still verifying TLS handshake signatures cryptographically via `ring`.
#[derive(Debug)]
struct TofuCertVerifier {
    host: String,
    verifier: SecVerifier,
    crypto_provider: Arc<rustls::crypto::CryptoProvider>,
    observed_fingerprint: Arc<Mutex<Option<HostFingerprint>>>,
    rejection_error: Arc<Mutex<Option<RfbError>>>,
}

impl TofuCertVerifier {
    fn new(
        host: String,
        verifier: SecVerifier,
        crypto_provider: Arc<rustls::crypto::CryptoProvider>,
    ) -> Self {
        Self {
            host,
            verifier,
            crypto_provider,
            observed_fingerprint: Arc::new(Mutex::new(None)),
            rejection_error: Arc::new(Mutex::new(None)),
        }
    }
}

impl ServerCertVerifier for TofuCertVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, RustlsError> {
        match self.verifier.verify_host_identity(
            &self.host,
            HostIdentityKind::X509Certificate,
            end_entity.as_ref(),
        ) {
            Ok(fp) => {
                if let Ok(mut guard) = self.observed_fingerprint.lock() {
                    *guard = Some(fp);
                }
                Ok(ServerCertVerified::assertion())
            }
            Err(rfb_err) => {
                let msg = rfb_err.to_string();
                if let Ok(mut guard) = self.rejection_error.lock() {
                    *guard = Some(rfb_err);
                }
                Err(RustlsError::General(msg))
            }
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.crypto_provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.crypto_provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.crypto_provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// Executes the complete `VeNCrypt (19)` version `0.2` negotiation, optional TLS upgrade,
/// and inner authentication (`None` / `VncAuth` / `Plain`).
///
/// Consumes `stream` and returns a [`VeNCryptOutcome`] containing the (now TLS-encrypted)
/// [`BufferedStream`] ready for reading `SecurityResult` and continuing the RFB session.
pub async fn negotiate_vencrypt(
    mut stream: BufferedStream,
    host_id: &str,
    sni_host: &str,
    credentials: &Credentials,
    policy: &SecurityPolicy,
    verifier: &SecVerifier,
) -> Result<VeNCryptOutcome, RfbError> {
    // 1. Version negotiation: Server sends (major, minor); client replies (0, 2); server acks 0 = OK.
    let srv_major = stream.read_u8().await?;
    let srv_minor = stream.read_u8().await?;
    if srv_major != 0 || srv_minor < 2 {
        // Send (0, 0) to abort cleanly if server doesn't speak VeNCrypt 0.2.
        let _ = stream.write_and_flush(&[0, 0]).await;
        return Err(RfbError::ProtocolViolation(format!(
            "unsupported VeNCrypt server version {srv_major}.{srv_minor} (expected 0.2)"
        )));
    }
    stream.write_and_flush(&[0, 2]).await?;
    let ver_ack = stream.read_u8().await?;
    if ver_ack != 0 {
        return Err(RfbError::NoSecurityTypes {
            reason: format!("server rejected VeNCrypt 0.2 version (status {ver_ack})"),
        });
    }

    // 2. Subtype list: u8 count + count * u32(BE)
    let count = usize::from(stream.read_u8().await?);
    if count == 0 {
        return Err(RfbError::NoSecurityTypes {
            reason: "server offered zero VeNCrypt subtypes".to_owned(),
        });
    }
    let mut offered = Vec::with_capacity(count);
    for _ in 0..count {
        offered.push(VeNCryptSubtype::from_u32(stream.read_u32_be().await?));
    }

    let has_user = !credentials.username_or_empty().is_empty();
    let has_pass = !credentials.password_or_empty().is_empty();
    let Some(chosen) = policy.select_vencrypt_subtype(&offered, has_user, has_pass) else {
        if offered.iter().any(|subtype| subtype.is_anonymous_tls()) {
            return Err(RfbError::AnonymousTlsOnly {
                offered: format!("{offered:?}"),
            });
        }
        return Err(RfbError::NoSecurityTypes {
            reason: format!("none of server's VeNCrypt subtypes ({offered:?}) match client policy"),
        });
    };

    tracing::info!(target: "VeNCrypt", subtype = ?chosen, "Selected VeNCrypt subtype");
    stream
        .write_and_flush(&chosen.to_u32().to_be_bytes())
        .await?;

    // 3. Optional TLS upgrade (for X509* subtypes)
    let mut fingerprint = None;
    if chosen.uses_tls() {
        // VeNCrypt 0.2: server replies with 1-byte ack where 1 = OK to start TLS, 0 = fail.
        let tls_ack = stream.read_u8().await?;
        if tls_ack != 1 {
            return Err(RfbError::ProtocolViolation(format!(
                "server refused VeNCrypt TLS upgrade for {chosen:?} (ack={tls_ack})"
            )));
        }

        let raw_io = stream.into_inner_flushed().await?;
        let (tls_stream, fp) = upgrade_to_tls(raw_io, host_id, sni_host, verifier).await?;
        fingerprint = fp;
        stream = BufferedStream::new(tls_stream);
    } else {
        // The remaining subtypes are unencrypted — verify explicit consent via SecVerifier.
        let security_type = match chosen {
            VeNCryptSubtype::None => SecurityTypeId::None,
            VeNCryptSubtype::VncAuth => SecurityTypeId::VncAuth,
            _ => SecurityTypeId::VeNCrypt,
        };
        verifier.verify_unencrypted(host_id, security_type)?;
    }

    // 4. Inner authentication over the (now TLS-wrapped) stream
    match chosen {
        VeNCryptSubtype::None | VeNCryptSubtype::X509None => {}
        VeNCryptSubtype::VncAuth | VeNCryptSubtype::X509Vnc => {
            let Some(pw) = credentials.password.clone() else {
                return Err(RfbError::AuthFailed {
                    reason: format!("server selected {chosen:?}, but no password was provided"),
                });
            };
            let mut vnc = SecTypeVncAuth::new(pw);
            vnc.handshake(&mut stream).await?;
        }
        VeNCryptSubtype::Plain | VeNCryptSubtype::X509Plain => {
            let username = credentials.username_or_empty();
            let password = credentials.password_or_empty();
            if username.is_empty() && password.is_empty() {
                return Err(RfbError::AuthFailed {
                    reason: format!(
                        "server selected {chosen:?}, which requires username and password"
                    ),
                });
            }
            write_vencrypt_plain_credentials(&mut stream, username, password).await?;
        }
        VeNCryptSubtype::TlsNone
        | VeNCryptSubtype::TlsVnc
        | VeNCryptSubtype::TlsPlain
        | VeNCryptSubtype::Unknown(_) => {
            return Err(RfbError::ProtocolViolation(format!(
                "unexpected VeNCrypt subtype {chosen:?}"
            )));
        }
    }

    Ok(VeNCryptOutcome {
        subtype: chosen,
        fingerprint,
        stream,
    })
}

async fn upgrade_to_tls(
    raw_io: BoxedStream,
    host_id: &str,
    sni_host: &str,
    verifier: &SecVerifier,
) -> Result<(BoxedStream, Option<HostFingerprint>), RfbError> {
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let cert_verifier = Arc::new(TofuCertVerifier::new(
        host_id.to_owned(),
        verifier.clone(),
        Arc::clone(&provider),
    ));

    let client_cfg = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|err| RfbError::ProtocolViolation(format!("rustls config error: {err}")))?
        .dangerous()
        .with_custom_certificate_verifier(Arc::clone(&cert_verifier) as Arc<dyn ServerCertVerifier>)
        .with_no_client_auth();

    let server_name = ServerName::try_from(sni_host.to_owned()).unwrap_or_else(|_| {
        // Fallback SNI for raw IPv4/IPv6 addresses if not parseable as DNS/IP.
        ServerName::IpAddress(std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST).into())
    });

    let connector = TlsConnector::from(Arc::new(client_cfg));
    match connector.connect(server_name, raw_io).await {
        Ok(tls_stream) => {
            let fp = cert_verifier
                .observed_fingerprint
                .lock()
                .ok()
                .and_then(|g| g.clone());
            Ok((BoxedStream::new(tls_stream, "vencrypt-tls"), fp))
        }
        Err(io_err) => {
            // If TofuCertVerifier recorded a strongly-typed DeviceIdentityChanged / SecurityRejected
            // error, surface that instead of a generic I/O error!
            if let Ok(mut guard) = cert_verifier.rejection_error.lock()
                && let Some(rfb_err) = guard.take()
            {
                return Err(rfb_err);
            }
            Err(RfbError::ProtocolViolation(format!(
                "VeNCrypt TLS handshake failed: {io_err}"
            )))
        }
    }
}

/// Helper to create a zeroized password from a string slice (convenience for callers/tests).
#[must_use]
pub fn zeroized_secret(s: &str) -> Zeroizing<String> {
    Zeroizing::new(s.to_owned())
}
