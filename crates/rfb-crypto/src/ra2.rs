//! `RealVNC` / `TigerVNC` / `WayVNC` RSA-AES (`RA2`, `RA2ne`, `RA256`, `RA2ne256`) security
//! types and `AES-EAX` authenticated record stream (`AesEaxStream`).
//!
//! Wire specification matches `rfbproto` §7.2.6 / `TigerVNC` `CSecurityRSAAES` & `AESInStream`/`AESOutStream`:
//! - `RA2 (5)` / `RA2ne (6)`: 128-bit `AES-128-EAX`, `SHA-1` KDF & key hashes
//! - `RA256 (129)` / `RA2ne256 (130)`: 256-bit `AES-256-EAX`, `SHA-256` KDF & key hashes
//! - 16-byte little-endian per-direction frame counter nonces starting at `0`
//! - 2-byte big-endian plaintext length header authenticated as EAX AAD, followed by ciphertext + 16-byte EAX tag

use std::fmt;
use std::io;
use std::pin::Pin;
use std::sync::OnceLock;
use std::task::{Context, Poll};

use aes::{Aes128, Aes256};
use eax::aead::{AeadInOut, KeyInit, consts::U16};
use eax::{Eax, Nonce, Tag};
use rand::Rng;
use rfb_core::{RfbError, SecurityTypeId};
use rfb_transport::{BoxedStream, BufferedStream};
use rsa::traits::PublicKeyParts;
use rsa::{BoxedUint, Pkcs1v15Encrypt, PrivateKey, PublicKey};
use sha1::Sha1;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use zeroize::Zeroizing;

use crate::plain::Credentials;
use crate::verifier::{HostFingerprint, HostIdentityKind, SecVerifier};

/// Minimum accepted RSA key size in bits for `RA2`/`RA256`.
const MIN_RSA_BITS: u32 = 1024;
/// Maximum accepted RSA key size in bits for `RA2`/`RA256` (defensive cap).
const MAX_RSA_BITS: u32 = 8192;
/// Client ephemeral RSA key size in bits.
const CLIENT_RSA_BITS: usize = 2048;
/// Maximum plaintext bytes per `AES-EAX` wire frame (safe across all `RealVNC`/`TigerVNC` peers).
const MAX_EAX_FRAME_PLAINTEXT: usize = 16_384;

/// `RA2` credential subtype codes sent by the server inside the encrypted channel.
pub const RA2_SUBTYPE_USER_PASS: u8 = 1;
/// `RA2` password-only subtype code.
pub const RA2_SUBTYPE_PASS_ONLY: u8 = 2;

/// Process-wide lazily generated client RSA-2048 keypair (avoids repeated ~1s keygen in debug builds
/// while keeping every connection's symmetric session keys completely fresh via per-session randoms).
static CLIENT_EPHEMERAL_RSA_KEY: OnceLock<PrivateKey> = OnceLock::new();

/// Variant parameters for the `RA2` / `RA256` family.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ra2Variant {
    /// `RA2 (5)` — `AES-128-EAX` + `SHA-1`, encrypted session.
    Ra2,
    /// `RA2ne (6)` — `AES-128-EAX` + `SHA-1` handshake only; unencrypted session afterward.
    Ra2ne,
    /// `RA256 (129)` — `AES-256-EAX` + `SHA-256`, encrypted session.
    Ra256,
    /// `RA2ne256 (130)` — `AES-256-EAX` + `SHA-256` handshake only; unencrypted session afterward.
    Ra2ne256,
}

impl Ra2Variant {
    /// Maps a [`SecurityTypeId`] to its corresponding [`Ra2Variant`], if applicable.
    #[must_use]
    pub const fn from_security_type(sec: SecurityTypeId) -> Option<Self> {
        match sec {
            SecurityTypeId::Ra2 => Some(Self::Ra2),
            SecurityTypeId::Ra2ne => Some(Self::Ra2ne),
            SecurityTypeId::Ra256 => Some(Self::Ra256),
            SecurityTypeId::Ra2ne256 => Some(Self::Ra2ne256),
            _ => None,
        }
    }

    /// Returns the wire [`SecurityTypeId`] for this variant.
    #[must_use]
    pub const fn security_type(self) -> SecurityTypeId {
        match self {
            Self::Ra2 => SecurityTypeId::Ra2,
            Self::Ra2ne => SecurityTypeId::Ra2ne,
            Self::Ra256 => SecurityTypeId::Ra256,
            Self::Ra2ne256 => SecurityTypeId::Ra2ne256,
        }
    }

    /// Returns `true` for 256-bit (`RA256`/`RA2ne256`) variants, `false` for 128-bit (`RA2`/`RA2ne`).
    #[must_use]
    pub const fn is_256(self) -> bool {
        matches!(self, Self::Ra256 | Self::Ra2ne256)
    }

    /// Returns `true` if the post-handshake RFB session remains encrypted (`RA2`, `RA256`).
    #[must_use]
    pub const fn keeps_encryption(self) -> bool {
        matches!(self, Self::Ra2 | Self::Ra256)
    }

    /// Random / symmetric key size in bytes (`16` for 128-bit, `32` for 256-bit).
    #[must_use]
    pub const fn key_len(self) -> usize {
        if self.is_256() { 32 } else { 16 }
    }

    /// Public-key verification hash size in bytes (`20` for SHA-1, `32` for SHA-256).
    #[must_use]
    pub const fn hash_len(self) -> usize {
        if self.is_256() { 32 } else { 20 }
    }

    /// Computes the variant's hash (`SHA-1` for 128-bit, `SHA-256` for 256-bit) over `parts`.
    #[must_use]
    pub fn hash_parts(self, parts: &[&[u8]]) -> Vec<u8> {
        if self.is_256() {
            let mut hasher = Sha256::new();
            for p in parts {
                hasher.update(p);
            }
            hasher.finalize().to_vec()
        } else {
            let mut hasher = Sha1::new();
            for p in parts {
                hasher.update(p);
            }
            hasher.finalize().to_vec()
        }
    }

    /// Derives `(client_session_key, server_session_key)` from `(server_random, client_random)`.
    ///
    /// Per `rfbproto` §7.2.6:
    /// - `ClientSessionKey = Hash(ServerRandom || ClientRandom)[0..key_len]` (encrypts client -> server)
    /// - `ServerSessionKey = Hash(ClientRandom || ServerRandom)[0..key_len]` (encrypts server -> client)
    #[must_use]
    pub fn derive_session_keys(
        self,
        server_random: &[u8],
        client_random: &[u8],
    ) -> (Zeroizing<Vec<u8>>, Zeroizing<Vec<u8>>) {
        let mut c_hash = self.hash_parts(&[server_random, client_random]);
        c_hash.truncate(self.key_len());
        let mut s_hash = self.hash_parts(&[client_random, server_random]);
        s_hash.truncate(self.key_len());
        (Zeroizing::new(c_hash), Zeroizing::new(s_hash))
    }
}

/// Outcome of a completed `RA2`/`RA2ne`/`RA256`/`RA2ne256` handshake.
#[derive(Debug)]
pub struct Ra2Outcome {
    /// Active `RA2` variant.
    pub variant: Ra2Variant,
    /// Server-requested credential subtype (`1 = RA2UserPass`, `2 = RA2Pass`).
    pub subtype: u8,
    /// Verified TOFU fingerprint of the server's RSA public key.
    pub fingerprint: HostFingerprint,
    /// Post-handshake stream (`AesEaxStream` for `RA2`/`RA256`, raw TCP for `RA2ne`/`RA2ne256`).
    pub stream: BufferedStream,
}

enum EaxCipher {
    Aes128(Box<Eax<Aes128>>),
    Aes256(Box<Eax<Aes256>>),
}

/// EAX authentication tag length in bytes.
const EAX_TAG_LEN: usize = 16;
/// Internal read-ahead buffer size for `AesEaxStream` to coalesce multiple EAX records per syscall.
const EAX_READ_AHEAD_CAP: usize = 64 * 1024;

impl EaxCipher {
    fn from_key(key: &[u8]) -> Result<Self, RfbError> {
        match key.len() {
            16 => Eax::<Aes128>::new_from_slice(key)
                .map(|c| Self::Aes128(Box::new(c)))
                .map_err(|_| RfbError::ProtocolViolation("invalid AES-128-EAX key".to_owned())),
            32 => Eax::<Aes256>::new_from_slice(key)
                .map(|c| Self::Aes256(Box::new(c)))
                .map_err(|_| RfbError::ProtocolViolation("invalid AES-256-EAX key".to_owned())),
            other => Err(RfbError::ProtocolViolation(format!(
                "unsupported AES-EAX key length {other}"
            ))),
        }
    }

    fn encrypt_in_place_into(
        &self,
        nonce: &[u8; 16],
        aad: [u8; 2],
        plaintext: &[u8],
        wire_out: &mut Vec<u8>,
    ) -> Result<(), io::Error> {
        let nonce_arr: &Nonce<U16> = nonce.into();
        wire_out.clear();
        wire_out.reserve(2 + plaintext.len() + EAX_TAG_LEN);
        wire_out.extend_from_slice(&aad);
        wire_out.extend_from_slice(plaintext);
        let tag = match self {
            Self::Aes128(c) => {
                c.encrypt_inout_detached(nonce_arr, &aad, (&mut wire_out[2..]).into())
            }
            Self::Aes256(c) => {
                c.encrypt_inout_detached(nonce_arr, &aad, (&mut wire_out[2..]).into())
            }
        }
        .map_err(|_| io::Error::other("RA2 AES-EAX encryption failed"))?;
        wire_out.extend_from_slice(&tag);
        Ok(())
    }

    fn decrypt_in_place(
        &self,
        nonce: &[u8; 16],
        aad: [u8; 2],
        ciphertext_and_tag: &mut Vec<u8>,
    ) -> Result<(), io::Error> {
        if ciphertext_and_tag.len() < EAX_TAG_LEN {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "RA2 AES-EAX frame shorter than authentication tag",
            ));
        }
        let ct_len = ciphertext_and_tag.len() - EAX_TAG_LEN;
        let tag = Tag::<U16>::try_from(&ciphertext_and_tag[ct_len..]).map_err(io::Error::other)?;
        let nonce_arr: &Nonce<U16> = nonce.into();
        let res = match self {
            Self::Aes128(c) => c.decrypt_inout_detached(
                nonce_arr,
                &aad,
                (&mut ciphertext_and_tag[..ct_len]).into(),
                &tag,
            ),
            Self::Aes256(c) => c.decrypt_inout_detached(
                nonce_arr,
                &aad,
                (&mut ciphertext_and_tag[..ct_len]).into(),
                &tag,
            ),
        };
        res.map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "RA2 AES-EAX authentication tag verification failed",
            )
        })?;
        ciphertext_and_tag.truncate(ct_len);
        Ok(())
    }
}

enum ReadFrameState {
    Header {
        buf: [u8; 2],
        pos: usize,
    },
    Body {
        len_be: [u8; 2],
        target_len: usize,
        pos: usize,
    },
}

/// Bidirectional `AES-EAX` authenticated record stream (`RA2` / `RA256`) implementing
/// [`AsyncRead`] and [`AsyncWrite`].
pub struct AesEaxStream<S> {
    inner: S,
    read_cipher: EaxCipher,
    write_cipher: EaxCipher,
    read_counter: u128,
    write_counter: u128,
    read_state: ReadFrameState,
    /// Optional 64 KiB read-ahead buffer (enabled for encrypted streams, disabled for `RA2ne`
    /// where `into_inner` unwraps the raw TCP stream right after handshake).
    rx_raw: Vec<u8>,
    rx_raw_pos: usize,
    rx_raw_len: usize,
    /// Reusable ciphertext/plaintext frame buffer (decrypted in-place via `AeadInPlace`).
    read_frame: Vec<u8>,
    read_plain_pos: usize,
    read_plain_len: usize,
    write_wire: Vec<u8>,
    write_wire_pos: usize,
}

impl<S> fmt::Debug for AesEaxStream<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AesEaxStream")
            .field("read_counter", &self.read_counter)
            .field("write_counter", &self.write_counter)
            .finish_non_exhaustive()
    }
}

impl<S> AesEaxStream<S> {
    /// Creates a new buffered [`AesEaxStream`] wrapping `inner` with separate directional session keys.
    pub fn new(inner: S, read_key: &[u8], write_key: &[u8]) -> Result<Self, RfbError> {
        Self::with_read_ahead(inner, read_key, write_key, true)
    }

    /// Creates an [`AesEaxStream`] with configurable read-ahead buffering (disabled for `RA2ne`
    /// handshakes that unwrap back to the raw TCP stream via [`Self::into_inner`]).
    fn with_read_ahead(
        inner: S,
        read_key: &[u8],
        write_key: &[u8],
        read_ahead: bool,
    ) -> Result<Self, RfbError> {
        Ok(Self {
            inner,
            read_cipher: EaxCipher::from_key(read_key)?,
            write_cipher: EaxCipher::from_key(write_key)?,
            read_counter: 0,
            write_counter: 0,
            read_state: ReadFrameState::Header {
                buf: [0u8; 2],
                pos: 0,
            },
            rx_raw: if read_ahead {
                vec![0u8; EAX_READ_AHEAD_CAP]
            } else {
                Vec::new()
            },
            rx_raw_pos: 0,
            rx_raw_len: 0,
            read_frame: Vec::with_capacity(MAX_EAX_FRAME_PLAINTEXT + EAX_TAG_LEN),
            read_plain_pos: 0,
            read_plain_len: 0,
            write_wire: Vec::with_capacity(2 + MAX_EAX_FRAME_PLAINTEXT + EAX_TAG_LEN),
            write_wire_pos: 0,
        })
    }

    /// Consumes this encrypted wrapper and returns the underlying raw stream (used by `RA2ne`/`RA2ne256`).
    pub fn into_inner(self) -> S {
        self.inner
    }

    fn poll_read_wire(&mut self, cx: &mut Context<'_>, dst: &mut [u8]) -> Poll<io::Result<usize>>
    where
        S: AsyncRead + Unpin,
    {
        if self.rx_raw.is_empty() {
            let mut rb = ReadBuf::new(dst);
            return match Pin::new(&mut self.inner).poll_read(cx, &mut rb) {
                Poll::Pending => Poll::Pending,
                Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
                Poll::Ready(Ok(())) => Poll::Ready(Ok(rb.filled().len())),
            };
        }

        if self.rx_raw_pos >= self.rx_raw_len {
            let mut rb = ReadBuf::new(&mut self.rx_raw);
            match Pin::new(&mut self.inner).poll_read(cx, &mut rb) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(())) => {
                    self.rx_raw_pos = 0;
                    self.rx_raw_len = rb.filled().len();
                    if self.rx_raw_len == 0 {
                        return Poll::Ready(Ok(0));
                    }
                }
            }
        }

        let avail = self.rx_raw_len - self.rx_raw_pos;
        let take = avail.min(dst.len());
        dst[..take].copy_from_slice(&self.rx_raw[self.rx_raw_pos..self.rx_raw_pos + take]);
        self.rx_raw_pos += take;
        Poll::Ready(Ok(take))
    }

    fn poll_drain_write(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>>
    where
        S: AsyncWrite + Unpin,
    {
        while self.write_wire_pos < self.write_wire.len() {
            let remaining = &self.write_wire[self.write_wire_pos..];
            match Pin::new(&mut self.inner).poll_write(cx, remaining) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "failed to write AES-EAX record to underlying stream",
                    )));
                }
                Poll::Ready(Ok(n)) => {
                    self.write_wire_pos += n;
                }
            }
        }
        self.write_wire.clear();
        self.write_wire_pos = 0;
        Poll::Ready(Ok(()))
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for AesEaxStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();

        loop {
            if this.read_plain_pos < this.read_plain_len {
                let avail = &this.read_frame[this.read_plain_pos..this.read_plain_len];
                let take = avail.len().min(out.remaining());
                out.put_slice(&avail[..take]);
                this.read_plain_pos += take;
                if this.read_plain_pos >= this.read_plain_len {
                    this.read_plain_pos = 0;
                    this.read_plain_len = 0;
                }
                return Poll::Ready(Ok(()));
            }

            match this.read_state {
                ReadFrameState::Header { mut buf, mut pos } => {
                    match this.poll_read_wire(cx, &mut buf[pos..]) {
                        Poll::Pending => return Poll::Pending,
                        Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                        Poll::Ready(Ok(0)) => {
                            if pos == 0 {
                                return Poll::Ready(Ok(()));
                            }
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::UnexpectedEof,
                                "EOF mid AES-EAX frame length header",
                            )));
                        }
                        Poll::Ready(Ok(n)) => {
                            pos += n;
                            if pos == 2 {
                                let payload_len = usize::from(u16::from_be_bytes(buf));
                                let target_len = payload_len + EAX_TAG_LEN;
                                this.read_frame.resize(target_len, 0);
                                this.read_state = ReadFrameState::Body {
                                    len_be: buf,
                                    target_len,
                                    pos: 0,
                                };
                            } else {
                                this.read_state = ReadFrameState::Header { buf, pos };
                            }
                        }
                    }
                }
                ReadFrameState::Body {
                    len_be,
                    target_len,
                    mut pos,
                } => {
                    // Temporarily swap `read_frame` out to satisfy borrow checker cleanly with zero allocs.
                    let mut frame = std::mem::take(&mut this.read_frame);
                    let res = this.poll_read_wire(cx, &mut frame[pos..target_len]);
                    this.read_frame = frame;
                    match res {
                        Poll::Pending => return Poll::Pending,
                        Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                        Poll::Ready(Ok(0)) => {
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::UnexpectedEof,
                                "EOF mid AES-EAX encrypted frame",
                            )));
                        }
                        Poll::Ready(Ok(n)) => {
                            pos += n;
                            if pos == target_len {
                                let nonce = this.read_counter.to_le_bytes();
                                this.read_counter = this.read_counter.wrapping_add(1);
                                this.read_cipher.decrypt_in_place(
                                    &nonce,
                                    len_be,
                                    &mut this.read_frame,
                                )?;
                                this.read_plain_pos = 0;
                                this.read_plain_len = this.read_frame.len();
                                this.read_state = ReadFrameState::Header {
                                    buf: [0u8; 2],
                                    pos: 0,
                                };
                            } else {
                                this.read_state = ReadFrameState::Body {
                                    len_be,
                                    target_len,
                                    pos,
                                };
                            }
                        }
                    }
                }
            }
        }
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for AesEaxStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }

        if this.poll_drain_write(cx)?.is_pending() {
            return Poll::Pending;
        }

        let chunk_len = buf.len().min(MAX_EAX_FRAME_PLAINTEXT);
        let len_u16 = u16::try_from(chunk_len)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "frame too large"))?;
        let len_be = len_u16.to_be_bytes();
        let nonce = this.write_counter.to_le_bytes();
        this.write_counter = this.write_counter.wrapping_add(1);

        this.write_cipher.encrypt_in_place_into(
            &nonce,
            len_be,
            &buf[..chunk_len],
            &mut this.write_wire,
        )?;
        this.write_wire_pos = 0;

        // Best-effort eager write; any remainder is flushed on subsequent writes or `poll_flush`.
        let _ = this.poll_drain_write(cx)?;
        Poll::Ready(Ok(chunk_len))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.poll_drain_write(cx)?.is_pending() {
            return Poll::Pending;
        }
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.poll_drain_write(cx)?.is_pending() {
            return Poll::Pending;
        }
        Pin::new(&mut this.inner).poll_shutdown(cx)
    }
}

/// Encodes a [`PublicKey`] into the `RA2` wire format: `u32(bits) || modulus[n] || exponent[n]`.
pub fn encode_rsa_public_key_wire(pub_key: &PublicKey) -> Result<Vec<u8>, RfbError> {
    let bits = pub_key.n().bit_width_vartime();
    let n_bytes = usize::try_from(bits.div_ceil(8))
        .map_err(|_| RfbError::ProtocolViolation("RSA byte length overflow".to_owned()))?;
    let mut out = Vec::with_capacity(4 + 2 * n_bytes);
    out.extend_from_slice(&bits.to_be_bytes());
    out.extend_from_slice(&biguint_to_fixed_be(pub_key.n(), n_bytes)?);
    out.extend_from_slice(&biguint_to_fixed_be(pub_key.e(), n_bytes)?);
    Ok(out)
}

/// Reads an `RA2` RSA public key (`u32(bits) || modulus[n] || exponent[n]`) from `stream` and
/// returns `(parsed_key, raw_wire_bytes)`.
pub async fn read_rsa_public_key_wire(
    stream: &mut BufferedStream,
) -> Result<(PublicKey, Vec<u8>), RfbError> {
    let bits = stream.read_u32_be().await?;
    if !(MIN_RSA_BITS..=MAX_RSA_BITS).contains(&bits) {
        return Err(RfbError::LimitExceeded {
            context: "RA2.server_rsa_bits",
            actual: usize::try_from(bits).unwrap_or(usize::MAX),
            limit: usize::try_from(MAX_RSA_BITS).unwrap_or(8192),
        });
    }
    let n_bytes = usize::try_from(bits.div_ceil(8)).unwrap_or(0);
    let modulus = stream
        .read_vec_bounded(n_bytes, 1024, "RA2.server_modulus")
        .await?;
    let exponent = stream
        .read_vec_bounded(n_bytes, 1024, "RA2.server_exponent")
        .await?;

    let mut raw_wire = Vec::with_capacity(4 + 2 * n_bytes);
    raw_wire.extend_from_slice(&bits.to_be_bytes());
    raw_wire.extend_from_slice(&modulus);
    raw_wire.extend_from_slice(&exponent);

    let n = BoxedUint::from_be_slice_vartime(&modulus);
    let e = BoxedUint::from_be_slice_vartime(&exponent);
    let key = PublicKey::new(n, e).map_err(|err| {
        RfbError::ProtocolViolation(format!("invalid server RSA public key in RA2: {err}"))
    })?;
    Ok((key, raw_wire))
}

fn biguint_to_fixed_be(val: &BoxedUint, len: usize) -> Result<Vec<u8>, RfbError> {
    let bytes = val.to_be_bytes_trimmed_vartime();
    if bytes.len() > len {
        return Err(RfbError::ProtocolViolation(
            "RSA integer exceeded advertised byte length".to_owned(),
        ));
    }
    let mut out = vec![0u8; len];
    let offset = len - bytes.len();
    out[offset..].copy_from_slice(&bytes);
    Ok(out)
}

async fn get_or_generate_client_rsa_key() -> Result<PrivateKey, RfbError> {
    if let Some(cached) = CLIENT_EPHEMERAL_RSA_KEY.get() {
        return Ok(cached.clone());
    }
    let generated = tokio::task::spawn_blocking(|| {
        let mut rng = rand::rng();
        PrivateKey::new(&mut rng, CLIENT_RSA_BITS)
    })
    .await
    .map_err(|err| RfbError::ProtocolViolation(format!("RSA keygen task panicked: {err}")))?
    .map_err(|err| RfbError::ProtocolViolation(format!("RSA keygen failed: {err}")))?;
    Ok(CLIENT_EPHEMERAL_RSA_KEY.get_or_init(|| generated).clone())
}

/// Executes the complete `RA2` / `RA2ne` / `RA256` / `RA2ne256` client handshake.
///
/// Uses a lazily cached 2048-bit ephemeral client RSA keypair (or pass an explicit key via
/// [`negotiate_ra2_with_client_key`] for deterministic tests).
pub async fn negotiate_ra2(
    stream: BufferedStream,
    variant: Ra2Variant,
    host_id: &str,
    credentials: &Credentials,
    verifier: &SecVerifier,
) -> Result<Ra2Outcome, RfbError> {
    let client_key = get_or_generate_client_rsa_key().await?;
    negotiate_ra2_with_client_key(stream, variant, host_id, credentials, verifier, &client_key)
        .await
}

/// Executes `RA2`/`RA256` negotiation using an explicit client [`PrivateKey`].
pub async fn negotiate_ra2_with_client_key(
    mut stream: BufferedStream,
    variant: Ra2Variant,
    host_id: &str,
    credentials: &Credentials,
    verifier: &SecVerifier,
    client_priv: &PrivateKey,
) -> Result<Ra2Outcome, RfbError> {
    // 1. Read & verify server RSA public key via SecVerifier (TOFU / MITM check)
    let (server_pub, server_pub_wire) = read_rsa_public_key_wire(&mut stream).await?;
    let fingerprint =
        verifier.verify_host_identity(host_id, HostIdentityKind::RsaPublicKey, &server_pub_wire)?;

    // For RA2ne / RA2ne256 (unencrypted post-auth session), also check unencrypted warning policy.
    if !variant.keeps_encryption() {
        verifier.verify_unencrypted(host_id, variant.security_type())?;
    }

    // 2. Send client RSA public key
    let client_pub = PublicKey::from(client_priv);
    let client_pub_wire = encode_rsa_public_key_wire(&client_pub)?;
    stream.write_and_flush(&client_pub_wire).await?;

    // 3. Read ServerRandom (encrypted with client_pub, PKCS#1 v1.5)
    let srv_enc_len = usize::from(stream.read_u16_be().await?);
    let srv_enc_random = stream
        .read_vec_bounded(srv_enc_len, 1024, "RA2.server_random")
        .await?;
    let server_random = Zeroizing::new(
        client_priv
            .decrypt(Pkcs1v15Encrypt, &srv_enc_random)
            .map_err(|_| {
                RfbError::ProtocolViolation("failed to RSA-decrypt RA2 ServerRandom".to_owned())
            })?,
    );
    if server_random.len() != variant.key_len() {
        return Err(RfbError::ProtocolViolation(format!(
            "RA2 ServerRandom length mismatch: expected {}, got {}",
            variant.key_len(),
            server_random.len()
        )));
    }

    // 4. Generate & send ClientRandom (encrypted with server_pub, PKCS#1 v1.5)
    let mut client_random = Zeroizing::new(vec![0u8; variant.key_len()]);
    rand::rng().fill_bytes(&mut client_random);
    let cli_enc_random = {
        let mut rng = rand::rng();
        server_pub
            .encrypt(&mut rng, Pkcs1v15Encrypt, &client_random)
            .map_err(|err| {
                RfbError::ProtocolViolation(format!(
                    "failed to RSA-encrypt RA2 ClientRandom: {err}"
                ))
            })?
    };
    let cli_enc_len = u16::try_from(cli_enc_random.len()).map_err(|_| {
        RfbError::ProtocolViolation("RA2 encrypted ClientRandom length overflow".to_owned())
    })?;
    let mut random_msg = Vec::with_capacity(2 + cli_enc_random.len());
    random_msg.extend_from_slice(&cli_enc_len.to_be_bytes());
    random_msg.extend_from_slice(&cli_enc_random);
    stream.write_and_flush(&random_msg).await?;

    // 5. Derive directional AES-EAX session keys and wrap the transport stream
    let (client_key, server_key) = variant.derive_session_keys(&server_random, &client_random);
    let raw_io = stream.into_inner_flushed().await?;
    let eax_stream = AesEaxStream::with_read_ahead(
        raw_io,
        &server_key,
        &client_key,
        variant.keeps_encryption(),
    )?;

    // Perform encrypted hash & credential exchange over AES-EAX.
    let (mut eax_stream, subtype) = exchange_ra2_hashes_and_credentials(
        eax_stream,
        variant,
        &server_pub_wire,
        &client_pub_wire,
        credentials,
    )
    .await?;

    // 6. Keep AES-EAX wrapper for RA2/RA256; unwrap back to raw TCP for RA2ne/RA2ne256.
    let final_stream = if variant.keeps_encryption() {
        BufferedStream::new(BoxedStream::new(eax_stream, "ra2-aes-eax"))
    } else {
        tokio::io::AsyncWriteExt::flush(&mut eax_stream)
            .await
            .map_err(RfbError::Io)?;
        BufferedStream::new(eax_stream.into_inner())
    };

    Ok(Ra2Outcome {
        variant,
        subtype,
        fingerprint,
        stream: final_stream,
    })
}

async fn exchange_ra2_hashes_and_credentials(
    mut eax_stream: AesEaxStream<BoxedStream>,
    variant: Ra2Variant,
    server_pub_wire: &[u8],
    client_pub_wire: &[u8],
    credentials: &Credentials,
) -> Result<(AesEaxStream<BoxedStream>, u8), RfbError> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    // 5a. Verify ServerHash = Hash(ServerPubWire || ClientPubWire)
    let expected_server_hash = variant.hash_parts(&[server_pub_wire, client_pub_wire]);
    let mut got_server_hash = vec![0u8; variant.hash_len()];
    eax_stream
        .read_exact(&mut got_server_hash)
        .await
        .map_err(RfbError::Io)?;
    if !bool::from(got_server_hash.ct_eq(&expected_server_hash)) {
        return Err(RfbError::ProtocolViolation(
            "RA2 ServerHash verification failed (possible MITM or key mismatch)".to_owned(),
        ));
    }

    // 5b. Send ClientHash = Hash(ClientPubWire || ServerPubWire)
    let client_hash = variant.hash_parts(&[client_pub_wire, server_pub_wire]);
    eax_stream
        .write_all(&client_hash)
        .await
        .map_err(RfbError::Io)?;
    eax_stream.flush().await.map_err(RfbError::Io)?;

    // 5c. Read server credential subtype (1 = RA2UserPass, 2 = RA2Pass)
    let subtype = eax_stream.read_u8().await.map_err(RfbError::Io)?;
    let (user_bytes, pass_bytes) = match subtype {
        RA2_SUBTYPE_USER_PASS => {
            let user = credentials.username_or_empty();
            let pass = credentials.password_or_empty();
            if user.is_empty() && pass.is_empty() {
                return Err(RfbError::AuthFailed {
                    reason: "server requires RA2 username and password (RA2UserPass)".to_owned(),
                });
            }
            (user.as_bytes(), pass.as_bytes())
        }
        RA2_SUBTYPE_PASS_ONLY => {
            let pass = credentials.password_or_empty();
            if pass.is_empty() {
                return Err(RfbError::AuthFailed {
                    reason: "server requires RA2 password (RA2Pass)".to_owned(),
                });
            }
            (&[][..], pass.as_bytes())
        }
        other => {
            return Err(RfbError::ProtocolViolation(format!(
                "unsupported RA2 authentication subtype {other}"
            )));
        }
    };

    let user_len = u8::try_from(user_bytes.len()).map_err(|_| RfbError::LimitExceeded {
        context: "RA2.username",
        actual: user_bytes.len(),
        limit: usize::from(u8::MAX),
    })?;
    let pass_len = u8::try_from(pass_bytes.len()).map_err(|_| RfbError::LimitExceeded {
        context: "RA2.password",
        actual: pass_bytes.len(),
        limit: usize::from(u8::MAX),
    })?;

    let mut cred_buf = Zeroizing::new(Vec::with_capacity(2 + user_bytes.len() + pass_bytes.len()));
    cred_buf.push(user_len);
    cred_buf.extend_from_slice(user_bytes);
    cred_buf.push(pass_len);
    cred_buf.extend_from_slice(pass_bytes);

    eax_stream
        .write_all(&cred_buf)
        .await
        .map_err(RfbError::Io)?;
    eax_stream.flush().await.map_err(RfbError::Io)?;

    Ok((eax_stream, subtype))
}
