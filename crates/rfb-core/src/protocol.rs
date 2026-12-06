//! RFB protocol constants, versions, security type IDs, message IDs, and encodings.

use std::fmt;

use crate::error::RfbError;

/// Defensive upper bound on framebuffer width or height (pixels).
pub const MAX_FRAMEBUFFER_DIM: u16 = 16_384;

/// Defensive upper bound on desktop name length in `ServerInit` (bytes).
pub const MAX_DESKTOP_NAME_LEN: usize = 4_096;

/// Defensive upper bound on security failure reason strings (bytes).
pub const MAX_SECURITY_REASON_LEN: usize = 4_096;

/// Defensive upper bound on `ServerCutText` / `ClientCutText` payload (16 MiB).
pub const MAX_CUT_TEXT_LEN: usize = 16 * 1024 * 1024;

/// Defensive upper bound on colour map entries in a single `SetColourMapEntries` message.
pub const MAX_COLOUR_MAP_ENTRIES: usize = 65_536;

/// Defensive upper bound on encoding count in `SetEncodings`.
pub const MAX_ENCODING_COUNT: usize = 512;

/// RFC/TigerVNC upper bound on `ClientFence` / `ServerFence` payload bytes.
pub const MAX_FENCE_PAYLOAD_LEN: usize = 64;

/// Defensive upper bound on screen count in `ExtendedDesktopSize` / `SetDesktopSize`.
pub const MAX_EXTENDED_DESKTOP_SCREENS: usize = 64;

/// Defensive upper bound on a single `QEMU Audio` PCM packet payload (1 MiB).
pub const MAX_AUDIO_PACKET_LEN: usize = 1024 * 1024;

/// Defensive upper bound on a single `TextChat (11)` message payload (64 KiB).
pub const MAX_CHAT_TEXT_LEN: usize = 64 * 1024;

/// Defensive upper bound on a single `FileTransfer (7)` packet payload (4 MiB).
pub const MAX_FILE_TRANSFER_LEN: usize = 4 * 1024 * 1024;

/// `Fence (248)` flag bits (`rfbproto` `Fence` extension `-312`).
pub mod fence_flags {
    /// Server/client must finish processing all preceding messages before handling this fence.
    pub const BLOCK_BEFORE: u32 = 1 << 0;
    /// Server/client must not process subsequent messages until this fence completes.
    pub const BLOCK_AFTER: u32 = 1 << 1;
    /// Synchronize the next message after this fence.
    pub const SYNC_NEXT: u32 = 1 << 2;
    /// Marks a fence request expecting a reply (cleared in the response).
    pub const REQUEST: u32 = 1 << 31;
}

/// `QEMU LED State (-261)` bit flags.
pub mod led_state {
    /// Scroll Lock LED active (`0x01`).
    pub const SCROLL_LOCK: u8 = 1 << 0;
    /// Num Lock LED active (`0x02`).
    pub const NUM_LOCK: u8 = 1 << 1;
    /// Caps Lock LED active (`0x04`).
    pub const CAPS_LOCK: u8 = 1 << 2;
}

/// `Extended Clipboard (0xC0A1E5CE)` flag bits (`ServerCutText`/`ClientCutText` negative length).
pub mod extended_clipboard_flags {
    /// UTF-8 plain text format (`1 << 0`).
    pub const FORMAT_TEXT: u32 = 1 << 0;
    /// Rich Text Format (`1 << 1`).
    pub const FORMAT_RTF: u32 = 1 << 1;
    /// HTML format (`1 << 2`).
    pub const FORMAT_HTML: u32 = 1 << 2;
    /// Device-Independent Bitmap (`1 << 3`).
    pub const FORMAT_DIB: u32 = 1 << 3;
    /// File list (`1 << 4`).
    pub const FORMAT_FILES: u32 = 1 << 4;
    /// Bitmask of all format bits (`0..16`).
    pub const FORMAT_MASK: u32 = 0x0000_FFFF;

    /// Capabilities advertisement (`1 << 24`).
    pub const ACTION_CAPS: u32 = 1 << 24;
    /// Request clipboard data on demand (`1 << 25`).
    pub const ACTION_REQUEST: u32 = 1 << 25;
    /// Query available formats (`1 << 26`).
    pub const ACTION_PEEK: u32 = 1 << 26;
    /// Notify peer that clipboard contents changed (`1 << 27`).
    pub const ACTION_NOTIFY: u32 = 1 << 27;
    /// Provide compressed clipboard payload (`1 << 28`).
    pub const ACTION_PROVIDE: u32 = 1 << 28;
    /// Bitmask of all action bits (`24..32`).
    pub const ACTION_MASK: u32 = 0xFF00_0000;
}

/// RFB protocol version (`major.minor`), serialized as 12 ASCII bytes `RFB xxx.yyy\n`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RfbVersion {
    /// Major protocol version (typically `3`, or `4`/`5`/`6` for `RealVNC` extensions).
    pub major: u16,
    /// Minor protocol version (`3`, `7`, or `8` in RFC 6143).
    pub minor: u16,
}

impl RfbVersion {
    /// RFC 6143 legacy RFB 3.3.
    pub const V3_3: Self = Self { major: 3, minor: 3 };
    /// RFC 6143 RFB 3.7 (client chooses security type, no `SecurityResult` on `None`).
    pub const V3_7: Self = Self { major: 3, minor: 7 };
    /// RFC 6143 RFB 3.8 (standard modern RFB).
    pub const V3_8: Self = Self { major: 3, minor: 8 };
    /// Forward-looking placeholder for `RealVNC` RFB 4.x.
    pub const V4_0: Self = Self { major: 4, minor: 0 };
    /// Forward-looking placeholder for `RealVNC` RFB 5.x.
    pub const V5_0: Self = Self { major: 5, minor: 0 };
    /// Forward-looking placeholder for `RealVNC` RFB 6.x.
    pub const V6_0: Self = Self { major: 6, minor: 0 };

    /// Wire length of the `ProtocolVersion` banner (`RFB xxx.yyy\n`).
    pub const WIRE_LEN: usize = 12;

    /// Parses a 12-byte `RFB xxx.yyy\n` protocol banner.
    pub fn parse_banner(banner: &[u8; Self::WIRE_LEN]) -> Result<Self, RfbError> {
        if &banner[0..4] != b"RFB " || banner[7] != b'.' || banner[11] != b'\n' {
            return Err(RfbError::InvalidVersionBanner);
        }
        let major = parse_3_ascii_digits(&banner[4..7])?;
        let minor = parse_3_ascii_digits(&banner[8..11])?;
        Ok(Self { major, minor })
    }

    /// Formats this version into the 12-byte `RFB xxx.yyy\n` wire banner.
    #[must_use]
    pub fn to_banner(self) -> [u8; Self::WIRE_LEN] {
        let mut out = *b"RFB 000.000\n";
        write_3_ascii_digits(self.major, &mut out[4..7]);
        write_3_ascii_digits(self.minor, &mut out[8..11]);
        out
    }

    /// Negotiates the effective RFB 3.x version given the server's advertised version
    /// and a client-configured maximum version cap.
    ///
    /// Follows RFC 6143 §7.1.1:
    /// - Versions `< 3.3` are rejected.
    /// - `3.3 <= v < 3.7` negotiates `3.3` (also handles `3.5` servers cleanly).
    /// - `3.7 <= v < 3.8` negotiates `3.7`.
    /// - `v >= 3.8` negotiates `min(max_client_version, 3.8)` for RFB 3.x mode.
    pub fn negotiate(server_version: Self, max_client_version: Self) -> Result<Self, RfbError> {
        if server_version < Self::V3_3 {
            return Err(RfbError::UnsupportedVersion {
                major: server_version.major,
                minor: server_version.minor,
            });
        }
        let capped = server_version.min(max_client_version);
        if capped < Self::V3_3 {
            return Err(RfbError::UnsupportedVersion {
                major: capped.major,
                minor: capped.minor,
            });
        }
        if capped >= Self::V3_8 {
            Ok(Self::V3_8)
        } else if capped >= Self::V3_7 {
            Ok(Self::V3_7)
        } else {
            Ok(Self::V3_3)
        }
    }
}

impl fmt::Display for RfbVersion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}", self.major, self.minor)
    }
}

fn parse_3_ascii_digits(bytes: &[u8]) -> Result<u16, RfbError> {
    if bytes.len() != 3 || !bytes.iter().all(u8::is_ascii_digit) {
        return Err(RfbError::InvalidVersionBanner);
    }
    let hundreds = u16::from(bytes[0] - b'0') * 100;
    let tens = u16::from(bytes[1] - b'0') * 10;
    let ones = u16::from(bytes[2] - b'0');
    Ok(hundreds + tens + ones)
}

fn write_3_ascii_digits(val: u16, out: &mut [u8]) {
    let clamped = val.min(999);
    out[0] = b'0' + u8::try_from(clamped / 100).unwrap_or(9);
    out[1] = b'0' + u8::try_from((clamped / 10) % 10).unwrap_or(9);
    out[2] = b'0' + u8::try_from(clamped % 10).unwrap_or(9);
}

/// RFB Security Type numeric identifiers (RFC 6143 + `VeNCrypt` + `RealVNC`/`TigerVNC`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SecurityTypeId {
    /// Invalid / connection failed (`0`).
    Invalid,
    /// No authentication (`1`).
    None,
    /// Classic DES-ECB challenge-response VNC Authentication (`2`).
    VncAuth,
    /// `RealVNC` RSA-AES 128-bit (`5`).
    Ra2,
    /// `RealVNC` RSA-AES 128-bit without encryption (`6`).
    Ra2ne,
    /// `TightVNC` security extension (`16`).
    Tight,
    /// `UltraVNC` security extension (`17`).
    Ultra,
    /// Anonymous TLS (`18`).
    Tls,
    /// `VeNCrypt` extensible TLS/X.509 security wrapper (`19`).
    VeNCrypt,
    /// SASL authentication (`20`).
    Sasl,
    /// Apple ARD Diffie-Hellman + AES-128 (`30`).
    Dh,
    /// `UltraVNC` `MSLogonII` (`113`).
    MsLogon2,
    /// `RealVNC`/`TigerVNC` RSA-AES 256-bit (`129`).
    Ra256,
    /// `RealVNC`/`TigerVNC` RSA-AES 256-bit without encryption (`130`).
    Ra2ne256,
    /// Any other / vendor-specific security type byte.
    Unknown(u8),
}

impl From<u8> for SecurityTypeId {
    fn from(value: u8) -> Self {
        match value {
            0 => Self::Invalid,
            1 => Self::None,
            2 => Self::VncAuth,
            5 => Self::Ra2,
            6 => Self::Ra2ne,
            16 => Self::Tight,
            17 => Self::Ultra,
            18 => Self::Tls,
            19 => Self::VeNCrypt,
            20 => Self::Sasl,
            30 => Self::Dh,
            113 => Self::MsLogon2,
            129 => Self::Ra256,
            130 => Self::Ra2ne256,
            other => Self::Unknown(other),
        }
    }
}

impl From<SecurityTypeId> for u8 {
    fn from(value: SecurityTypeId) -> Self {
        match value {
            SecurityTypeId::Invalid => 0,
            SecurityTypeId::None => 1,
            SecurityTypeId::VncAuth => 2,
            SecurityTypeId::Ra2 => 5,
            SecurityTypeId::Ra2ne => 6,
            SecurityTypeId::Tight => 16,
            SecurityTypeId::Ultra => 17,
            SecurityTypeId::Tls => 18,
            SecurityTypeId::VeNCrypt => 19,
            SecurityTypeId::Sasl => 20,
            SecurityTypeId::Dh => 30,
            SecurityTypeId::MsLogon2 => 113,
            SecurityTypeId::Ra256 => 129,
            SecurityTypeId::Ra2ne256 => 130,
            SecurityTypeId::Unknown(v) => v,
        }
    }
}

/// Client-to-Server message type IDs (RFC 6143 §7.5 + standard extensions).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum ClientMessageType {
    /// `SetPixelFormat` (`0`).
    SetPixelFormat = 0,
    /// `SetEncodings` (`2`).
    SetEncodings = 2,
    /// `FramebufferUpdateRequest` (`3`).
    FramebufferUpdateRequest = 3,
    /// `KeyEvent` (`4`).
    KeyEvent = 4,
    /// `PointerEvent` (`5`).
    PointerEvent = 5,
    /// `ClientCutText` (`6`).
    ClientCutText = 6,
    /// `FileTransfer` structured data channel (`7`).
    FileTransfer = 7,
    /// `TextChat` in-session text chat (`11`).
    TextChat = 11,
    /// `EnableContinuousUpdates` (`150`).
    EnableContinuousUpdates = 150,
    /// `ClientFence` (`248`).
    ClientFence = 248,
    /// `xvp` client power message (`250`).
    Xvp = 250,
    /// `SetDesktopSize` (`251`).
    SetDesktopSize = 251,
    /// `QEMU` client message (`255`).
    QemuClientMessage = 255,
}

/// Server-to-Client message type IDs (RFC 6143 §7.6 + standard extensions).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ServerMessageType {
    /// `FramebufferUpdate` (`0`).
    FramebufferUpdate,
    /// `SetColourMapEntries` (`1`).
    SetColourMapEntries,
    /// `Bell` (`2`).
    Bell,
    /// `ServerCutText` (`3`).
    ServerCutText,
    /// `FileTransfer` structured data channel (`7`).
    FileTransfer,
    /// `TextChat` in-session text chat (`11`).
    TextChat,
    /// `EndOfContinuousUpdates` (`150`).
    EndOfContinuousUpdates,
    /// `ServerFence` (`248`).
    ServerFence,
    /// `xvp` server message (`250`).
    Xvp,
    /// `QEMU` server message (`255`).
    QemuServerMessage,
    /// Unknown message type byte.
    Unknown(u8),
}

impl From<u8> for ServerMessageType {
    fn from(value: u8) -> Self {
        match value {
            0 => Self::FramebufferUpdate,
            1 => Self::SetColourMapEntries,
            2 => Self::Bell,
            3 => Self::ServerCutText,
            7 => Self::FileTransfer,
            11 => Self::TextChat,
            150 => Self::EndOfContinuousUpdates,
            248 => Self::ServerFence,
            250 => Self::Xvp,
            255 => Self::QemuServerMessage,
            other => Self::Unknown(other),
        }
    }
}

/// Standard pixel/rectangle data encodings (positive `i32` IDs).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(i32)]
pub enum Encoding {
    /// Raw uncompressed pixels (`0`).
    Raw = 0,
    /// Copy rectangle from existing framebuffer (`1`).
    CopyRect = 1,
    /// Rise-and-Run-length Encoding (`2`).
    Rre = 2,
    /// Compact RRE (`4`).
    CoRre = 4,
    /// 16x16 tile Hextile encoding (`5`).
    Hextile = 5,
    /// Zlib-compressed raw pixels (`6`).
    Zlib = 6,
    /// `Tight` encoding (`7`).
    Tight = 7,
    /// Zlib-compressed Hextile (`8`).
    ZlibHex = 8,
    /// Tiled Run-Length Encoding (`15`).
    Trle = 15,
    /// Zlib-compressed TRLE (`16`).
    Zrle = 16,
    /// Standard H.264 video stream (`20`).
    H264 = 20,
    /// Standalone JPEG (`21`).
    Jpeg = 21,
    /// `OpenH264` video stream (`50`).
    OpenH264 = 50,
}

impl Encoding {
    /// Converts a raw wire encoding `i32` into a known [`Encoding`], if recognized.
    #[must_use]
    pub const fn from_i32(value: i32) -> Option<Self> {
        match value {
            0 => Some(Self::Raw),
            1 => Some(Self::CopyRect),
            2 => Some(Self::Rre),
            4 => Some(Self::CoRre),
            5 => Some(Self::Hextile),
            6 => Some(Self::Zlib),
            7 => Some(Self::Tight),
            8 => Some(Self::ZlibHex),
            15 => Some(Self::Trle),
            16 => Some(Self::Zrle),
            20 => Some(Self::H264),
            21 => Some(Self::Jpeg),
            50 => Some(Self::OpenH264),
            _ => None,
        }
    }

    /// Returns the wire `i32` identifier.
    #[must_use]
    pub const fn to_i32(self) -> i32 {
        self as i32
    }
}

/// Standard RFB pseudo-encodings (negative `i32` IDs).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(i32)]
pub enum PseudoEncoding {
    /// JPEG quality level 0 (`-32`, lowest quality / smallest bandwidth).
    JpegQualityLevel0 = -32,
    /// JPEG quality level 1 (`-31`).
    JpegQualityLevel1 = -31,
    /// JPEG quality level 2 (`-30`).
    JpegQualityLevel2 = -30,
    /// JPEG quality level 3 (`-29`).
    JpegQualityLevel3 = -29,
    /// JPEG quality level 4 (`-28`).
    JpegQualityLevel4 = -28,
    /// JPEG quality level 5 (`-27`).
    JpegQualityLevel5 = -27,
    /// JPEG quality level 6 (`-26`).
    JpegQualityLevel6 = -26,
    /// JPEG quality level 7 (`-25`).
    JpegQualityLevel7 = -25,
    /// JPEG quality level 8 (`-24`).
    JpegQualityLevel8 = -24,
    /// JPEG quality level 9 (`-23`, highest quality).
    JpegQualityLevel9 = -23,
    /// `DesktopSize` resize notification (`-223`).
    DesktopSize = -223,
    /// `LastRect` variable rectangle count terminator (`-224`).
    LastRect = -224,
    /// `PointerPos` / `CursorPos` remote pointer position update (`-232`).
    PointerPos = -232,
    /// Rich cursor (`-239`).
    Cursor = -239,
    /// X11 two-colour cursor (`-240`).
    XCursor = -240,
    /// Compression level 0 (`-256`, fastest / least compression).
    CompressLevel0 = -256,
    /// Compression level 1 (`-255`).
    CompressLevel1 = -255,
    /// Compression level 2 (`-254`).
    CompressLevel2 = -254,
    /// Compression level 3 (`-253`).
    CompressLevel3 = -253,
    /// Compression level 4 (`-252`).
    CompressLevel4 = -252,
    /// Compression level 5 (`-251`).
    CompressLevel5 = -251,
    /// Compression level 6 (`-250`).
    CompressLevel6 = -250,
    /// Compression level 7 (`-249`).
    CompressLevel7 = -249,
    /// Compression level 8 (`-248`).
    CompressLevel8 = -248,
    /// Compression level 9 (`-247`, highest compression).
    CompressLevel9 = -247,
    /// `QEMU` Extended Key Event (`-258`).
    QemuExtendedKeyEvent = -258,
    /// `QEMU` Audio (`-259`).
    QemuAudio = -259,
    /// `QEMU` LED State (`-261`).
    QemuLedState = -261,
    /// `DesktopName` dynamic title update (`-307`).
    DesktopName = -307,
    /// `ExtendedDesktopSize` multi-monitor resize (`-308`).
    ExtendedDesktopSize = -308,
    /// `xvp` remote power control extension (`-309`).
    Xvp = -309,
    /// `ClientRedirect` server-initiated redirect (`-311`).
    ClientRedirect = -311,
    /// `Fence` synchronization & RTT measurement (`-312`).
    Fence = -312,
    /// `ContinuousUpdates` streaming mode (`-313`).
    ContinuousUpdates = -313,
    /// `CursorWithAlpha` 32-bit RGBA cursor (`-314`).
    CursorWithAlpha = -314,
    /// `ExtendedMouseButtons` (`-316`).
    ExtendedMouseButtons = -316,
    /// `Tight + No Zlib` hint (`-317`).
    TightNoZlib = -317,
    /// `ClipboardAvailability` hint (`-318`).
    ClipboardAvailability = -318,
    /// `FileTransfer` dual-pane file channel (`-320`).
    FileTransfer = -320,
    /// `TextChat` real-time in-session chat (`-321`).
    TextChat = -321,
    /// `RemotePrinting` document spool channel (`-322`).
    RemotePrinting = -322,
    /// `ExtendedClipboard` (`0xC0A1E5CE` = `-1_063_131_698`).
    ExtendedClipboard = -1_063_131_698,
}

impl PseudoEncoding {
    /// Converts a raw wire `i32` into a known [`PseudoEncoding`], if recognized.
    #[must_use]
    pub const fn from_i32(value: i32) -> Option<Self> {
        match value {
            -32 => Some(Self::JpegQualityLevel0),
            -31 => Some(Self::JpegQualityLevel1),
            -30 => Some(Self::JpegQualityLevel2),
            -29 => Some(Self::JpegQualityLevel3),
            -28 => Some(Self::JpegQualityLevel4),
            -27 => Some(Self::JpegQualityLevel5),
            -26 => Some(Self::JpegQualityLevel6),
            -25 => Some(Self::JpegQualityLevel7),
            -24 => Some(Self::JpegQualityLevel8),
            -23 => Some(Self::JpegQualityLevel9),
            -223 => Some(Self::DesktopSize),
            -224 => Some(Self::LastRect),
            -232 => Some(Self::PointerPos),
            -239 => Some(Self::Cursor),
            -240 => Some(Self::XCursor),
            -256 => Some(Self::CompressLevel0),
            -255 => Some(Self::CompressLevel1),
            -254 => Some(Self::CompressLevel2),
            -253 => Some(Self::CompressLevel3),
            -252 => Some(Self::CompressLevel4),
            -251 => Some(Self::CompressLevel5),
            -250 => Some(Self::CompressLevel6),
            -249 => Some(Self::CompressLevel7),
            -248 => Some(Self::CompressLevel8),
            -247 => Some(Self::CompressLevel9),
            -258 => Some(Self::QemuExtendedKeyEvent),
            -259 => Some(Self::QemuAudio),
            -261 => Some(Self::QemuLedState),
            -307 => Some(Self::DesktopName),
            -308 => Some(Self::ExtendedDesktopSize),
            -309 => Some(Self::Xvp),
            -311 => Some(Self::ClientRedirect),
            -312 => Some(Self::Fence),
            -313 => Some(Self::ContinuousUpdates),
            -314 => Some(Self::CursorWithAlpha),
            -316 => Some(Self::ExtendedMouseButtons),
            -317 => Some(Self::TightNoZlib),
            -318 => Some(Self::ClipboardAvailability),
            -320 => Some(Self::FileTransfer),
            -321 => Some(Self::TextChat),
            -322 => Some(Self::RemotePrinting),
            -1_063_131_698 => Some(Self::ExtendedClipboard),
            _ => None,
        }
    }

    /// Returns the `JpegQualityLevel` pseudo-encoding for `level` clamped to `0..=9`.
    #[must_use]
    pub const fn jpeg_quality(level: u8) -> Self {
        match level {
            0 => Self::JpegQualityLevel0,
            1 => Self::JpegQualityLevel1,
            2 => Self::JpegQualityLevel2,
            3 => Self::JpegQualityLevel3,
            4 => Self::JpegQualityLevel4,
            5 => Self::JpegQualityLevel5,
            6 => Self::JpegQualityLevel6,
            7 => Self::JpegQualityLevel7,
            8 => Self::JpegQualityLevel8,
            _ => Self::JpegQualityLevel9,
        }
    }

    /// Returns the `CompressLevel` pseudo-encoding for `level` clamped to `0..=9`.
    #[must_use]
    pub const fn compress_level(level: u8) -> Self {
        match level {
            0 => Self::CompressLevel0,
            1 => Self::CompressLevel1,
            2 => Self::CompressLevel2,
            3 => Self::CompressLevel3,
            4 => Self::CompressLevel4,
            5 => Self::CompressLevel5,
            6 => Self::CompressLevel6,
            7 => Self::CompressLevel7,
            8 => Self::CompressLevel8,
            _ => Self::CompressLevel9,
        }
    }

    /// Returns the wire `i32` identifier.
    #[must_use]
    pub const fn to_i32(self) -> i32 {
        self as i32
    }
}

/// Unified wire encoding ID (`SetEncodings` entries and `RectHeader.encoding`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum EncodingId {
    /// Standard pixel encoding.
    Encoding(Encoding),
    /// Standard pseudo-encoding.
    Pseudo(PseudoEncoding),
    /// Unknown or custom numeric encoding ID.
    Unknown(i32),
}

impl From<i32> for EncodingId {
    fn from(value: i32) -> Self {
        if let Some(enc) = Encoding::from_i32(value) {
            Self::Encoding(enc)
        } else if let Some(pseudo) = PseudoEncoding::from_i32(value) {
            Self::Pseudo(pseudo)
        } else {
            Self::Unknown(value)
        }
    }
}

impl From<EncodingId> for i32 {
    fn from(value: EncodingId) -> Self {
        match value {
            EncodingId::Encoding(enc) => enc.to_i32(),
            EncodingId::Pseudo(pseudo) => pseudo.to_i32(),
            EncodingId::Unknown(raw) => raw,
        }
    }
}

impl From<Encoding> for EncodingId {
    fn from(value: Encoding) -> Self {
        Self::Encoding(value)
    }
}

impl From<PseudoEncoding> for EncodingId {
    fn from(value: PseudoEncoding) -> Self {
        Self::Pseudo(value)
    }
}
