//! RFB authentication and transport encryption (`SecurityType`, `None`, `VncAuth`,
//! `VeNCrypt` TLS/X.509, `RA2`/`RA256` RSA-AES-EAX, Apple `ARD`, `SecVerifier` TOFU).

#![forbid(unsafe_code)]

pub mod plain;
pub mod policy;
pub mod ra2;
pub mod vencrypt;
pub mod verifier;

use std::future::Future;

use des::Des;
use des::cipher::{BlockCipherEncrypt, KeyInit};
use rfb_core::protocol::MAX_SECURITY_REASON_LEN;
use rfb_core::{HandshakeMachine, ProtoHandler, RfbError, SecurityTypeId};
use rfb_transport::{BoxedStream, BufferedStream};
use zeroize::Zeroizing;

pub use plain::{Credentials, SecTypeArd, write_vencrypt_plain_credentials};
pub use policy::{EncryptionLevel, SecurityPolicy, VeNCryptSubtype, is_transport_encrypted};
pub use ra2::{
    AesEaxStream, RA2_SUBTYPE_PASS_ONLY, RA2_SUBTYPE_USER_PASS, Ra2Outcome, Ra2Variant,
    negotiate_ra2, negotiate_ra2_with_client_key,
};
pub use vencrypt::{VeNCryptOutcome, negotiate_vencrypt};
pub use verifier::{
    AutoTofuCallback, HostFingerprint, HostIdentityKind, HostTrustStore, InMemoryTrustStore,
    SecVerifier, TrustDecision, VerificationCallback, VerificationPrompt,
};

/// Security type protocol handler capable of authenticating over a [`BufferedStream`]
/// and optionally wrapping the underlying [`BoxedStream`] with an encrypted transport layer.
pub trait SecurityType: Send {
    /// Numeric RFB security type identifier.
    fn id(&self) -> SecurityTypeId;

    /// Executes the type-specific challenge/response or key-exchange handshake.
    fn handshake<'a>(
        &'a mut self,
        stream: &'a mut BufferedStream,
    ) -> impl Future<Output = Result<(), RfbError>> + Send + 'a;

    /// Wraps the underlying stream for post-handshake transport encryption.
    fn wrap(self, stream: BoxedStream) -> Result<BoxedStream, RfbError>
    where
        Self: Sized,
    {
        Ok(stream)
    }
}

/// RFB `SecurityType::None (1)` — no authentication and no transport encryption.
#[derive(Debug, Default, Clone, Copy)]
pub struct SecTypeNone;

impl SecurityType for SecTypeNone {
    fn id(&self) -> SecurityTypeId {
        SecurityTypeId::None
    }

    fn handshake<'a>(
        &'a mut self,
        _stream: &'a mut BufferedStream,
    ) -> impl Future<Output = Result<(), RfbError>> + Send + 'a {
        std::future::ready(Ok(()))
    }
}

/// RFB `SecurityType::VncAuth (2)` — RFC 6143 §7.2.2 16-byte DES-ECB challenge/response.
#[derive(Clone)]
pub struct SecTypeVncAuth {
    password: Zeroizing<String>,
}

impl std::fmt::Debug for SecTypeVncAuth {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SecTypeVncAuth")
            .field("password", &"[REDACTED]")
            .finish()
    }
}

impl SecTypeVncAuth {
    /// Creates a new `VncAuth` handler taking ownership of a zeroized password string.
    #[must_use]
    pub fn new(password: Zeroizing<String>) -> Self {
        Self { password }
    }

    /// Computes the 16-byte RFC 6143 §7.2.2 `VncAuth` DES-ECB response for `challenge`.
    #[must_use]
    pub fn compute_response(password: &[u8], challenge: &[u8; 16]) -> [u8; 16] {
        let mut key = Zeroizing::new([0u8; 8]);
        for (dst, &src) in key.iter_mut().zip(password.iter().take(8)) {
            *dst = src.reverse_bits();
        }

        let cipher = Des::new_from_slice(&*key)
            .unwrap_or_else(|_| unreachable!("DES key is always 8 bytes"));

        let mut response = *challenge;
        for block in response.as_chunks_mut::<8>().0 {
            cipher.encrypt_block(block.into());
        }
        response
    }
}

impl SecurityType for SecTypeVncAuth {
    fn id(&self) -> SecurityTypeId {
        SecurityTypeId::VncAuth
    }

    async fn handshake(&mut self, stream: &mut BufferedStream) -> Result<(), RfbError> {
        let mut challenge = [0u8; 16];
        stream.read_exact(&mut challenge).await?;
        let response = Self::compute_response(self.password.as_bytes(), &challenge);
        stream.write_and_flush(&response).await?;
        Ok(())
    }
}

/// Processes RFC 6143 §7.1.3 `SecurityResult` according to the negotiated RFB version
/// (`3.3`, `3.7`, or `3.8`) and updates `machine` accordingly.
pub async fn complete_security_result(
    stream: &mut BufferedStream,
    machine: &mut HandshakeMachine,
) -> Result<(), RfbError> {
    let next_state = machine.on_auth_exchange_complete()?;
    if next_state != rfb_core::RfbState::ReadingSecurityResult {
        return Ok(());
    }

    let status = stream.read_u32_be().await?;
    if status == 0 {
        return machine.on_security_result(0, None);
    }

    let reason = if machine.has_security_failure_reason() {
        Some(
            stream
                .read_reason_string(MAX_SECURITY_REASON_LEN, "SecurityResult.reason")
                .await?,
        )
    } else {
        None
    };

    machine.on_security_result(status, reason)
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use aes::Aes128;
    use aes::cipher::{BlockCipherDecrypt, KeyInit as AesKeyInit};
    use md5::{Digest as _, Md5};
    use num_bigint_dig::BigUint;
    use rfb_core::{RfbState, RfbVersion};
    use rsa::{Pkcs1v15Encrypt, PrivateKey, PublicKey};
    use rustls::pki_types::PrivateKeyDer;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio_rustls::TlsAcceptor;

    use super::*;
    use crate::ra2::{encode_rsa_public_key_wire, read_rsa_public_key_wire};

    #[test]
    fn vnc_auth_des_bit_reversal_and_truncation_match_spec() {
        let challenge = [
            0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D,
            0x0E, 0x0F,
        ];
        let r8 = SecTypeVncAuth::compute_response(b"12345678", &challenge);
        let r12 = SecTypeVncAuth::compute_response(b"123456789999", &challenge);
        assert_eq!(r8, r12);

        let short = SecTypeVncAuth::compute_response(b"abc", &challenge);
        let padded = SecTypeVncAuth::compute_response(b"abc\0\0\0\0\0", &challenge);
        assert_eq!(short, padded);

        let zero_challenge = [0u8; 16];
        let zero_resp = SecTypeVncAuth::compute_response(b"", &zero_challenge);
        assert_eq!(
            &zero_resp[0..8],
            &[0x8C, 0xA6, 0x4D, 0xE9, 0xC1, 0xB1, 0x23, 0xA7]
        );
        let key_01 = SecTypeVncAuth::compute_response(&[0x01], &zero_challenge);
        assert_ne!(key_01, zero_resp);
    }

    #[test]
    fn sec_verifier_tofu_trusts_first_use_and_blocks_mitm_change() -> Result<(), RfbError> {
        let store = Arc::new(InMemoryTrustStore::new());
        let verifier = SecVerifier::new(store, Arc::new(AutoTofuCallback::default()));

        let fp1 = verifier.verify_host_identity(
            "192.0.2.10:5900",
            HostIdentityKind::RsaPublicKey,
            b"server-key-v1",
        )?;
        assert_eq!(fp1.words.split('-').count(), 6);

        // Same key succeeds silently
        let fp1_again = verifier.verify_host_identity(
            "192.0.2.10:5900",
            HostIdentityKind::RsaPublicKey,
            b"server-key-v1",
        )?;
        assert_eq!(fp1, fp1_again);

        // Different key triggers red DeviceIdentityChanged error
        let mitm = verifier.verify_host_identity(
            "192.0.2.10:5900",
            HostIdentityKind::RsaPublicKey,
            b"attacker-key-v2",
        );
        assert!(matches!(mitm, Err(RfbError::DeviceIdentityChanged { .. })));
        Ok(())
    }

    #[test]
    fn security_policy_respects_encryption_levels() {
        let strict = SecurityPolicy::new(EncryptionLevel::AlwaysMaximum);
        let allowed = strict.allowed_security_types(true);
        assert!(allowed.contains(&SecurityTypeId::Ra256));
        assert!(allowed.contains(&SecurityTypeId::VeNCrypt));
        assert!(!allowed.contains(&SecurityTypeId::VncAuth));
        assert!(!allowed.contains(&SecurityTypeId::None));

        let prefer_on = SecurityPolicy::new(EncryptionLevel::PreferOn);
        let allowed_on = prefer_on.allowed_security_types(true);
        assert_eq!(allowed_on[0], SecurityTypeId::VeNCrypt);
        assert_eq!(allowed_on[1], SecurityTypeId::Ra256);
        assert!(allowed_on.contains(&SecurityTypeId::VncAuth));

        let sub = prefer_on.select_vencrypt_subtype(
            &[VeNCryptSubtype::TlsPlain, VeNCryptSubtype::X509Plain],
            true,
            true,
        );
        assert_eq!(sub, Some(VeNCryptSubtype::X509Plain));

        // What TigerVNC offers with its default settings: anonymous TLS and plain VncAuth.
        let tigervnc = [258, 2].map(VeNCryptSubtype::from_u32);
        assert_eq!(
            prefer_on.select_vencrypt_subtype(&tigervnc, false, true),
            Some(VeNCryptSubtype::VncAuth)
        );
        assert_eq!(strict.select_vencrypt_subtype(&tigervnc, false, true), None);
        assert!(strict.without_vencrypt(true).is_none());
        let fallback = prefer_on
            .without_vencrypt(true)
            .map(|policy| policy.allowed_security_types(true))
            .unwrap_or_default();
        assert_eq!(fallback[..], allowed_on[1..]);
    }

    #[tokio::test]
    async fn vnc_auth_handshake_succeeds_and_fails_with_reason_over_duplex() -> Result<(), RfbError>
    {
        let (client_io, mut server_io) = tokio::io::duplex(1024);
        let challenge = [0x11u8; 16];
        let expected = SecTypeVncAuth::compute_response(b"s3cr3t", &challenge);

        let srv = tokio::spawn(async move {
            let _ = server_io.write_all(&challenge).await;
            let _ = server_io.flush().await;
            let mut got = [0u8; 16];
            let _ = server_io.read_exact(&mut got).await;
            let status = u32::from(got != expected);
            let _ = server_io.write_all(&status.to_be_bytes()).await;
            let _ = server_io.flush().await;
        });

        let mut stream = BufferedStream::new(BoxedStream::new(client_io, "duplex"));
        let mut hm = HandshakeMachine::new(RfbVersion::V3_8, vec![SecurityTypeId::VncAuth]);
        let _ = hm.on_server_version(b"RFB 003.008\n")?;
        let _ = hm.on_security_types_offered(&[2])?;

        let mut auth = SecTypeVncAuth::new(Zeroizing::new("s3cr3t".to_owned()));
        auth.handshake(&mut stream).await?;
        complete_security_result(&mut stream, &mut hm).await?;
        assert_eq!(hm.state(), RfbState::Initializing);
        let _ = srv.await;

        let (client_io2, mut server_io2) = tokio::io::duplex(1024);
        let srv2 = tokio::spawn(async move {
            let _ = server_io2.write_all(&[0x22u8; 16]).await;
            let _ = server_io2.flush().await;
            let mut got = [0u8; 16];
            let _ = server_io2.read_exact(&mut got).await;
            let _ = server_io2.write_all(&1u32.to_be_bytes()).await;
            let msg = b"Authentication failed";
            let len = u32::try_from(msg.len()).unwrap_or(0);
            let _ = server_io2.write_all(&len.to_be_bytes()).await;
            let _ = server_io2.write_all(msg).await;
            let _ = server_io2.flush().await;
        });

        let mut stream2 = BufferedStream::new(BoxedStream::new(client_io2, "duplex"));
        let mut hm2 = HandshakeMachine::new(RfbVersion::V3_8, vec![SecurityTypeId::VncAuth]);
        let _ = hm2.on_server_version(b"RFB 003.008\n")?;
        let _ = hm2.on_security_types_offered(&[2])?;

        let mut auth2 = SecTypeVncAuth::new(Zeroizing::new("wrong".to_owned()));
        auth2.handshake(&mut stream2).await?;
        let err = complete_security_result(&mut stream2, &mut hm2).await;
        assert!(matches!(
            err,
            Err(RfbError::AuthFailed { ref reason }) if reason == "Authentication failed"
        ));
        let _ = srv2.await;

        let (client_io3, _server_io3) = tokio::io::duplex(64);
        let mut stream3 = BufferedStream::new(BoxedStream::new(client_io3, "duplex"));
        let mut hm3 = HandshakeMachine::new(RfbVersion::V3_8, vec![SecurityTypeId::None]);
        let _ = hm3.on_server_version(b"RFB 003.003\n")?;
        let _ = hm3.on_security_type_v33(1)?;
        let mut none = SecTypeNone;
        none.handshake(&mut stream3).await?;
        complete_security_result(&mut stream3, &mut hm3).await?;
        assert_eq!(hm3.state(), RfbState::Initializing);
        Ok(())
    }

    #[tokio::test]
    async fn ard_dh_aes128_ecb_roundtrip_decrypts_credentials() -> Result<(), RfbError> {
        // 64-byte (512-bit) test prime for fast deterministic unit test
        let mut prime = [0xFFu8; 64];
        prime[63] = 0xFD;
        let p = BigUint::from_bytes_be(&prime);
        let g = BigUint::from(2u16);
        let srv_priv = BigUint::from(123_456_789u64);
        let srv_pub = g.modpow(&srv_priv, &p);
        let srv_pub_raw = srv_pub.to_bytes_be();
        let mut srv_pub_padded = vec![0u8; 64];
        srv_pub_padded[64 - srv_pub_raw.len()..].copy_from_slice(&srv_pub_raw);

        let (client_io, mut server_io) = tokio::io::duplex(2048);
        let srv_pub_copy = srv_pub_padded.clone();
        let srv_task = tokio::spawn(async move {
            let _ = server_io.write_all(&2u16.to_be_bytes()).await;
            let _ = server_io.write_all(&64u16.to_be_bytes()).await;
            let _ = server_io.write_all(&prime).await;
            let _ = server_io.write_all(&srv_pub_copy).await;
            let _ = server_io.flush().await;

            let mut enc = [0u8; 128];
            let mut cli_pub_bytes = vec![0u8; 64];
            let _ = server_io.read_exact(&mut enc).await;
            let _ = server_io.read_exact(&mut cli_pub_bytes).await;
            (enc, cli_pub_bytes)
        });

        let mut stream = BufferedStream::new(BoxedStream::new(client_io, "duplex"));
        let mut ard = SecTypeArd::new(Credentials {
            username: Some("testuser".to_owned()),
            password: Some(Zeroizing::new("mac-secret".to_owned())),
        });
        ard.handshake(&mut stream).await?;

        let (mut enc, cli_pub_bytes) = srv_task
            .await
            .map_err(|e| RfbError::ProtocolViolation(format!("ARD server task failed: {e}")))?;
        let cli_pub = BigUint::from_bytes_be(&cli_pub_bytes);
        let shared = cli_pub.modpow(&srv_priv, &p);
        let shared_raw = shared.to_bytes_be();
        let mut shared_padded = vec![0u8; 64];
        shared_padded[64 - shared_raw.len()..].copy_from_slice(&shared_raw);
        let key = Md5::digest(&shared_padded);
        let cipher = Aes128::new_from_slice(&key)
            .map_err(|_| RfbError::ProtocolViolation("bad aes key".to_owned()))?;
        for chunk in enc.as_chunks_mut::<16>().0 {
            cipher.decrypt_block(chunk.into());
        }

        let user_end = enc[..64].iter().position(|&b| b == 0).unwrap_or(64);
        let pass_end = enc[64..128].iter().position(|&b| b == 0).unwrap_or(64);
        assert_eq!(&enc[..user_end], b"testuser");
        assert_eq!(&enc[64..64 + pass_end], b"mac-secret");
        Ok(())
    }

    #[tokio::test]
    async fn vencrypt_x509_plain_tls_handshake_and_tofu_roundtrip() -> Result<(), RfbError> {
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()])
            .map_err(|e| RfbError::ProtocolViolation(format!("rcgen failed: {e}")))?;
        let cert_der = cert.cert.der().clone();
        let key_der = PrivateKeyDer::try_from(cert.signing_key.serialize_der())
            .map_err(|e| RfbError::ProtocolViolation(format!("key der failed: {e}")))?;

        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let server_cfg = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|e| RfbError::ProtocolViolation(e.to_string()))?
            .with_no_client_auth()
            .with_single_cert(vec![cert_der], key_der)
            .map_err(|e| RfbError::ProtocolViolation(e.to_string()))?;
        let acceptor = TlsAcceptor::from(Arc::new(server_cfg));

        let (client_io, mut server_io) = tokio::io::duplex(16 * 1024);
        let srv_task = tokio::spawn(async move {
            // VeNCrypt 0.2 negotiation
            let _ = server_io.write_all(&[0, 2]).await;
            let _ = server_io.flush().await;
            let mut cli_ver = [0u8; 2];
            let _ = server_io.read_exact(&mut cli_ver).await;
            assert_eq!(cli_ver, [0, 2]);
            // Version ack = 0 (OK)
            let _ = server_io.write_all(&[0]).await;
            // Subtype list: [X509Plain (262)]
            let _ = server_io.write_all(&[1]).await;
            let _ = server_io.write_all(&262u32.to_be_bytes()).await;
            let _ = server_io.flush().await;

            let mut chosen = [0u8; 4];
            let _ = server_io.read_exact(&mut chosen).await;
            assert_eq!(u32::from_be_bytes(chosen), 262);
            // Subtype TLS ack = 1 (OK)
            let _ = server_io.write_all(&[1]).await;
            let _ = server_io.flush().await;

            // TLS handshake
            let Ok(mut tls) = acceptor.accept(server_io).await else {
                return (String::new(), String::new());
            };

            // Read VeNCrypt Plain credentials: u32 ulen, u32 plen, user, pass
            let mut lens = [0u8; 8];
            let _ = tls.read_exact(&mut lens).await;
            let ulen = usize::try_from(u32::from_be_bytes([lens[0], lens[1], lens[2], lens[3]]))
                .unwrap_or(0);
            let plen = usize::try_from(u32::from_be_bytes([lens[4], lens[5], lens[6], lens[7]]))
                .unwrap_or(0);
            let mut ubuf = vec![0u8; ulen];
            let mut pbuf = vec![0u8; plen];
            let _ = tls.read_exact(&mut ubuf).await;
            let _ = tls.read_exact(&mut pbuf).await;

            // Send SecurityResult = 0 (OK) over TLS
            let _ = tls.write_all(&0u32.to_be_bytes()).await;
            let _ = tls.flush().await;
            (
                String::from_utf8_lossy(&ubuf).into_owned(),
                String::from_utf8_lossy(&pbuf).into_owned(),
            )
        });

        let stream = BufferedStream::new(BoxedStream::new(client_io, "duplex"));
        let creds = Credentials {
            username: Some("admin".to_owned()),
            password: Some(Zeroizing::new("hunter2".to_owned())),
        };
        let policy = SecurityPolicy::new(EncryptionLevel::AlwaysMaximum);
        let verifier = SecVerifier::default_tofu();

        let mut outcome = negotiate_vencrypt(
            stream,
            "localhost:5900",
            "localhost",
            &creds,
            &policy,
            &verifier,
        )
        .await?;
        assert_eq!(outcome.subtype, VeNCryptSubtype::X509Plain);
        assert!(outcome.fingerprint.is_some());

        let status = outcome.stream.read_u32_be().await?;
        assert_eq!(status, 0);

        let (got_user, got_pass) = srv_task
            .await
            .map_err(|e| RfbError::ProtocolViolation(e.to_string()))?;
        assert_eq!(got_user, "admin");
        assert_eq!(got_pass, "hunter2");
        Ok(())
    }

    #[tokio::test]
    async fn ra256_rsa_aes_eax_full_handshake_and_encrypted_session() -> Result<(), RfbError> {
        let mut rng = rand::rng();
        let srv_priv = PrivateKey::new(&mut rng, 1024)
            .map_err(|e| RfbError::ProtocolViolation(e.to_string()))?;
        let cli_priv = PrivateKey::new(&mut rng, 1024)
            .map_err(|e| RfbError::ProtocolViolation(e.to_string()))?;

        let srv_pub = PublicKey::from(&srv_priv);
        let srv_pub_wire = encode_rsa_public_key_wire(&srv_pub)?;
        let srv_pub_wire_clone = srv_pub_wire.clone();

        let (client_io, server_io) = tokio::io::duplex(32 * 1024);
        let srv_task = tokio::spawn(async move {
            let mut srv_stream = BufferedStream::new(BoxedStream::new(server_io, "srv-duplex"));
            // 1. Send ServerPublicKey
            srv_stream.write_and_flush(&srv_pub_wire_clone).await?;
            // 2. Read ClientPublicKey
            let (cli_pub, cli_pub_wire) = read_rsa_public_key_wire(&mut srv_stream).await?;
            // 3. Send RSA-encrypted ServerRandom (32 bytes for RA256)
            let server_random = [0x5Au8; 32];
            let enc_srv_rnd = {
                let mut r = rand::rng();
                cli_pub
                    .encrypt(&mut r, Pkcs1v15Encrypt, &server_random)
                    .map_err(|e| RfbError::ProtocolViolation(e.to_string()))?
            };
            let mut msg = Vec::with_capacity(2 + enc_srv_rnd.len());
            let len_u16 = u16::try_from(enc_srv_rnd.len()).unwrap_or(0);
            msg.extend_from_slice(&len_u16.to_be_bytes());
            msg.extend_from_slice(&enc_srv_rnd);
            srv_stream.write_and_flush(&msg).await?;

            // 4. Read RSA-encrypted ClientRandom
            let cli_rnd_len = usize::from(srv_stream.read_u16_be().await?);
            let enc_cli_rnd = srv_stream
                .read_vec_bounded(cli_rnd_len, 1024, "test")
                .await?;
            let client_random = srv_priv
                .decrypt(Pkcs1v15Encrypt, &enc_cli_rnd)
                .map_err(|e| RfbError::ProtocolViolation(e.to_string()))?;

            // 5. Derive keys & wrap server side (reads with client_key, writes with server_key!)
            let (client_key, server_key) =
                Ra2Variant::Ra256.derive_session_keys(&server_random, &client_random);
            let raw = srv_stream.into_inner_flushed().await?;
            let mut eax = AesEaxStream::new(raw, &client_key, &server_key)?;

            // Send ServerHash = SHA256(srv_pub_wire || cli_pub_wire)
            let srv_hash = Ra2Variant::Ra256.hash_parts(&[&srv_pub_wire_clone, &cli_pub_wire]);
            eax.write_all(&srv_hash).await?;
            eax.flush().await?;

            // Verify ClientHash = SHA256(cli_pub_wire || srv_pub_wire)
            let mut got_cli_hash = [0u8; 32];
            eax.read_exact(&mut got_cli_hash).await?;
            let expected_cli_hash =
                Ra2Variant::Ra256.hash_parts(&[&cli_pub_wire, &srv_pub_wire_clone]);
            assert_eq!(got_cli_hash.as_slice(), expected_cli_hash.as_slice());

            // Send Subtype = 1 (RA2UserPass)
            eax.write_all(&[RA2_SUBTYPE_USER_PASS]).await?;
            eax.flush().await?;

            // Read Credentials (u8 ulen + user + u8 plen + pass)
            let ulen = usize::from(eax.read_u8().await?);
            let mut user = vec![0u8; ulen];
            eax.read_exact(&mut user).await?;
            let plen = usize::from(eax.read_u8().await?);
            let mut pass = vec![0u8; plen];
            eax.read_exact(&mut pass).await?;

            // Send SecurityResult = 0 + test session payload over AES-EAX
            eax.write_all(&0u32.to_be_bytes()).await?;
            eax.write_all(b"RFB-ENCRYPTED-OK").await?;
            eax.flush().await?;

            Ok::<(String, String), RfbError>((
                String::from_utf8_lossy(&user).into_owned(),
                String::from_utf8_lossy(&pass).into_owned(),
            ))
        });

        let stream = BufferedStream::new(BoxedStream::new(client_io, "cli-duplex"));
        let creds = Credentials {
            username: Some("testuser".to_owned()),
            password: Some(Zeroizing::new("test-password".to_owned())),
        };
        let verifier = SecVerifier::default_tofu();
        let mut outcome = negotiate_ra2_with_client_key(
            stream,
            Ra2Variant::Ra256,
            "192.0.2.10:5900",
            &creds,
            &verifier,
            &cli_priv,
        )
        .await?;

        assert_eq!(outcome.variant, Ra2Variant::Ra256);
        assert_eq!(outcome.subtype, RA2_SUBTYPE_USER_PASS);
        assert_eq!(outcome.stream.read_u32_be().await?, 0);
        let mut payload = [0u8; 16];
        outcome.stream.read_exact(&mut payload).await?;
        assert_eq!(&payload, b"RFB-ENCRYPTED-OK");

        let (got_u, got_p) = srv_task
            .await
            .map_err(|e| RfbError::ProtocolViolation(e.to_string()))??;
        assert_eq!(got_u, "testuser");
        assert_eq!(got_p, "test-password");
        Ok(())
    }
}
