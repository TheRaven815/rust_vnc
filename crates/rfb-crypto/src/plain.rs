//! Username/password credentials, `VeNCrypt` `Plain`/`UserPasswd` wire encoding,
//! and Apple Remote Desktop (`ARD` / `DH = 30`) Diffie-Hellman + `AES-128-ECB` authentication.

use std::fmt;

use aes::Aes128;
use aes::cipher::{BlockEncrypt, KeyInit, generic_array::GenericArray};
use md5::{Digest as _, Md5};
use num_bigint_dig::BigUint;
use rand::RngCore;
use rfb_core::{RfbError, SecurityTypeId};
use rfb_transport::BufferedStream;
use zeroize::Zeroizing;

use crate::SecurityType;

/// Maximum DH modulus size in bytes for Apple ARD (4096-bit = 512 bytes).
const MAX_ARD_KEY_LEN: usize = 512;

/// Minimum DH modulus size in bytes for Apple ARD (512-bit = 64 bytes).
const MIN_ARD_KEY_LEN: usize = 64;

/// Maximum username or password length in bytes for `VeNCrypt` `Plain` authentication.
const MAX_PLAIN_CRED_LEN: usize = 4096;

/// Redacted-debug user credentials (optional username + optional password).
#[derive(Clone, Default)]
pub struct Credentials {
    /// Optional username (used by `RA2`/`RA256`, `VeNCrypt` `*Plain`, and Apple `ARD`).
    pub username: Option<String>,
    /// Optional secret password (zeroized on drop).
    pub password: Option<Zeroizing<String>>,
}

impl fmt::Debug for Credentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Credentials")
            .field("username", &self.username)
            .field("password", &self.password.as_ref().map(|_| "[REDACTED]"))
            .finish()
    }
}

impl Credentials {
    /// Returns the username slice (or empty string if omitted).
    #[must_use]
    pub fn username_or_empty(&self) -> &str {
        self.username.as_deref().unwrap_or("")
    }

    /// Returns the password slice (or empty string if omitted).
    #[must_use]
    pub fn password_or_empty(&self) -> &str {
        self.password.as_deref().map_or("", String::as_str)
    }
}

/// Encodes and transmits `VeNCrypt` `Plain` / `UserPasswd` credentials over `stream`.
///
/// Wire format (`rfbproto` `VeNCrypt` `Plain`):
/// - `u32` (BE): `username_len`
/// - `u32` (BE): `password_len`
/// - `username_len` bytes: UTF-8 username
/// - `password_len` bytes: UTF-8 password
pub async fn write_vencrypt_plain_credentials(
    stream: &mut BufferedStream,
    username: &str,
    password: &str,
) -> Result<(), RfbError> {
    let user_bytes = username.as_bytes();
    let pass_bytes = password.as_bytes();
    if user_bytes.len() > MAX_PLAIN_CRED_LEN {
        return Err(RfbError::LimitExceeded {
            context: "VeNCrypt.Plain.username",
            actual: user_bytes.len(),
            limit: MAX_PLAIN_CRED_LEN,
        });
    }
    if pass_bytes.len() > MAX_PLAIN_CRED_LEN {
        return Err(RfbError::LimitExceeded {
            context: "VeNCrypt.Plain.password",
            actual: pass_bytes.len(),
            limit: MAX_PLAIN_CRED_LEN,
        });
    }

    let user_len = u32::try_from(user_bytes.len()).map_err(|_| RfbError::LimitExceeded {
        context: "VeNCrypt.Plain.username",
        actual: user_bytes.len(),
        limit: MAX_PLAIN_CRED_LEN,
    })?;
    let pass_len = u32::try_from(pass_bytes.len()).map_err(|_| RfbError::LimitExceeded {
        context: "VeNCrypt.Plain.password",
        actual: pass_bytes.len(),
        limit: MAX_PLAIN_CRED_LEN,
    })?;

    let mut wire = Zeroizing::new(Vec::with_capacity(8 + user_bytes.len() + pass_bytes.len()));
    wire.extend_from_slice(&user_len.to_be_bytes());
    wire.extend_from_slice(&pass_len.to_be_bytes());
    wire.extend_from_slice(user_bytes);
    wire.extend_from_slice(pass_bytes);

    stream.write_and_flush(&wire).await
}

/// Apple Remote Desktop (`ARD`, security type `30`) Diffie-Hellman + `AES-128-ECB` handler.
#[derive(Clone)]
pub struct SecTypeArd {
    credentials: Credentials,
}

impl fmt::Debug for SecTypeArd {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SecTypeArd")
            .field("credentials", &self.credentials)
            .finish()
    }
}

impl SecTypeArd {
    /// Creates a new Apple ARD authenticator with `credentials`.
    #[must_use]
    pub const fn new(credentials: Credentials) -> Self {
        Self { credentials }
    }

    /// Computes the ARD response `(encrypted_128_bytes, client_public_key)` from server DH params.
    pub fn compute_exchange(
        generator: u16,
        prime_be: &[u8],
        server_pub_be: &[u8],
        username: &str,
        password: &str,
    ) -> Result<([u8; 128], Vec<u8>), RfbError> {
        let key_len = prime_be.len();
        if !(MIN_ARD_KEY_LEN..=MAX_ARD_KEY_LEN).contains(&key_len) || server_pub_be.len() != key_len
        {
            return Err(RfbError::ProtocolViolation(format!(
                "invalid ARD DH key length {key_len}"
            )));
        }

        let g = BigUint::from(generator);
        let p = BigUint::from_bytes_be(prime_be);
        let server_pub = BigUint::from_bytes_be(server_pub_be);
        if p <= BigUint::from(1u8) || server_pub <= BigUint::from(1u8) || server_pub >= p {
            return Err(RfbError::ProtocolViolation(
                "invalid ARD Diffie-Hellman parameters".to_owned(),
            ));
        }

        let mut priv_bytes = Zeroizing::new(vec![0u8; key_len]);
        rand::thread_rng().fill_bytes(&mut priv_bytes);
        // Ensure private exponent is strictly in [2, p - 2].
        let two = BigUint::from(2u8);
        let range = &p - &two;
        let priv_exp = (BigUint::from_bytes_be(&priv_bytes) % &range) + BigUint::from(1u8);

        let client_pub = g.modpow(&priv_exp, &p);
        let shared = server_pub.modpow(&priv_exp, &p);

        let client_pub_padded = to_fixed_be(&client_pub, key_len)?;
        let shared_padded = Zeroizing::new(to_fixed_be(&shared, key_len)?);

        // AES-128 key = MD5(shared_secret_be_padded)
        let aes_key_digest = Md5::digest(&*shared_padded);
        let mut aes_key = Zeroizing::new([0u8; 16]);
        aes_key.copy_from_slice(&aes_key_digest);

        let encrypted = encrypt_ard_credentials(&aes_key, username, password);
        Ok((encrypted, client_pub_padded))
    }
}

/// Builds and encrypts the 128-byte Apple ARD credential block using `AES-128-ECB`.
#[must_use]
pub fn encrypt_ard_credentials(aes_key: &[u8; 16], username: &str, password: &str) -> [u8; 128] {
    let mut block = Zeroizing::new([0u8; 128]);
    // Fill with random padding per ARD spec, then write null-terminated username (0..64) & password (64..128).
    rand::thread_rng().fill_bytes(&mut *block);

    let user_bytes = username.as_bytes();
    let user_copy = user_bytes.len().min(63);
    block[..user_copy].copy_from_slice(&user_bytes[..user_copy]);
    block[user_copy] = 0;

    let pass_bytes = password.as_bytes();
    let pass_copy = pass_bytes.len().min(63);
    block[64..64 + pass_copy].copy_from_slice(&pass_bytes[..pass_copy]);
    block[64 + pass_copy] = 0;

    let cipher = Aes128::new_from_slice(aes_key)
        .unwrap_or_else(|_| unreachable!("AES-128 key is statically 16 bytes"));

    let mut out = *block;
    for chunk in out.as_chunks_mut::<16>().0 {
        cipher.encrypt_block(GenericArray::from_mut_slice(chunk));
    }
    out
}

fn to_fixed_be(val: &BigUint, len: usize) -> Result<Vec<u8>, RfbError> {
    let raw = val.to_bytes_be();
    if raw.len() > len {
        return Err(RfbError::ProtocolViolation(
            "DH integer exceeded modulus byte length".to_owned(),
        ));
    }
    let mut out = vec![0u8; len];
    let offset = len - raw.len();
    out[offset..].copy_from_slice(&raw);
    Ok(out)
}

impl SecurityType for SecTypeArd {
    fn id(&self) -> SecurityTypeId {
        SecurityTypeId::Dh
    }

    async fn handshake(&mut self, stream: &mut BufferedStream) -> Result<(), RfbError> {
        let username = self.credentials.username_or_empty();
        let password = self.credentials.password_or_empty();
        if username.is_empty() && password.is_empty() {
            return Err(RfbError::AuthFailed {
                reason: "Apple ARD requires username and password".to_owned(),
            });
        }

        let generator = stream.read_u16_be().await?;
        let key_len = usize::from(stream.read_u16_be().await?);
        if !(MIN_ARD_KEY_LEN..=MAX_ARD_KEY_LEN).contains(&key_len) {
            return Err(RfbError::LimitExceeded {
                context: "ARD.dh_key_len",
                actual: key_len,
                limit: MAX_ARD_KEY_LEN,
            });
        }

        let prime = stream
            .read_vec_bounded(key_len, MAX_ARD_KEY_LEN, "ARD.prime")
            .await?;
        let server_pub = stream
            .read_vec_bounded(key_len, MAX_ARD_KEY_LEN, "ARD.server_pub")
            .await?;

        let (encrypted, client_pub) =
            Self::compute_exchange(generator, &prime, &server_pub, username, password)?;

        // ARD wire order: 128-byte AES-128-ECB ciphertext FIRST, then L-byte client DH public key.
        let mut payload = Vec::with_capacity(128 + client_pub.len());
        payload.extend_from_slice(&encrypted);
        payload.extend_from_slice(&client_pub);
        stream.write_and_flush(&payload).await
    }
}
