//! RFC 6143 Client-to-Server and Server-to-Client wire message codecs.

use bytes::{Buf, BufMut};

use crate::error::RfbError;
use crate::pixel_format::PixelFormat;
use crate::protocol::{
    ClientMessageType, EncodingId, MAX_AUDIO_PACKET_LEN, MAX_CHAT_TEXT_LEN, MAX_COLOUR_MAP_ENTRIES,
    MAX_CUT_TEXT_LEN, MAX_ENCODING_COUNT, MAX_EXTENDED_DESKTOP_SCREENS, MAX_FENCE_PAYLOAD_LEN,
    MAX_FILE_TRANSFER_LEN, ServerMessageType,
};

/// 2D rectangle coordinates in framebuffer space.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Rect {
    /// Horizontal origin (pixels from left).
    pub x: u16,
    /// Vertical origin (pixels from top).
    pub y: u16,
    /// Width in pixels.
    pub width: u16,
    /// Height in pixels.
    pub height: u16,
}

impl Rect {
    /// Constructs a new rectangle.
    #[must_use]
    pub const fn new(x: u16, y: u16, width: u16, height: u16) -> Self {
        Self {
            x,
            y,
            width,
            height,
        }
    }

    /// Returns `true` if either dimension is zero.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.width == 0 || self.height == 0
    }

    /// Exclusive right edge (`x + width`), computed without `u16` overflow.
    #[must_use]
    pub const fn right(&self) -> u32 {
        self.x as u32 + self.width as u32
    }

    /// Exclusive bottom edge (`y + height`), computed without `u16` overflow.
    #[must_use]
    pub const fn bottom(&self) -> u32 {
        self.y as u32 + self.height as u32
    }

    /// Total pixel count (`width * height`) computed in `usize` without overflow.
    #[must_use]
    pub const fn pixel_count(&self) -> usize {
        (self.width as usize) * (self.height as usize)
    }

    /// Validates that this rectangle fits entirely within a framebuffer of `(fb_width, fb_height)`.
    pub fn validate_bounds(&self, fb_width: u16, fb_height: u16) -> Result<(), RfbError> {
        if self.right() > u32::from(fb_width) || self.bottom() > u32::from(fb_height) {
            return Err(RfbError::RectOutOfBounds {
                x: self.x,
                y: self.y,
                width: self.width,
                height: self.height,
                fb_width,
                fb_height,
            });
        }
        Ok(())
    }
}

/// 12-byte rectangle header preceding each encoded rectangle in a `FramebufferUpdate`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct RectHeader {
    /// Target rectangle in framebuffer coordinates.
    pub rect: Rect,
    /// Wire encoding (or pseudo-encoding) identifier.
    pub encoding: EncodingId,
}

impl RectHeader {
    /// Fixed wire size (`2 + 2 + 2 + 2 + 4 = 12` bytes).
    pub const WIRE_LEN: usize = 12;

    /// Encodes `RectHeader` (12 bytes big-endian).
    pub fn encode(&self, dst: &mut impl BufMut) {
        dst.put_u16(self.rect.x);
        dst.put_u16(self.rect.y);
        dst.put_u16(self.rect.width);
        dst.put_u16(self.rect.height);
        dst.put_i32(i32::from(self.encoding));
    }

    /// Decodes `RectHeader` (12 bytes big-endian).
    pub fn decode(src: &mut impl Buf) -> Result<Self, RfbError> {
        if src.remaining() < Self::WIRE_LEN {
            return Err(RfbError::IncompletePacket {
                needed: Self::WIRE_LEN,
                available: src.remaining(),
            });
        }
        let x = src.get_u16();
        let y = src.get_u16();
        let width = src.get_u16();
        let height = src.get_u16();
        let encoding = EncodingId::from(src.get_i32());
        Ok(Self {
            rect: Rect {
                x,
                y,
                width,
                height,
            },
            encoding,
        })
    }
}

/// Helper bitmask constants for RFB `PointerEvent` button masks (RFC 6143 §7.5.5).
pub mod pointer_buttons {
    /// Left mouse button (button 1).
    pub const LEFT: u8 = 1 << 0;
    /// Middle mouse button (button 2).
    pub const MIDDLE: u8 = 1 << 1;
    /// Right mouse button (button 3).
    pub const RIGHT: u8 = 1 << 2;
    /// Vertical wheel scroll up (button 4).
    pub const WHEEL_UP: u8 = 1 << 3;
    /// Vertical wheel scroll down (button 5).
    pub const WHEEL_DOWN: u8 = 1 << 4;
    /// Horizontal wheel scroll left (button 6).
    pub const WHEEL_LEFT: u8 = 1 << 5;
    /// Horizontal wheel scroll right (button 7).
    pub const WHEEL_RIGHT: u8 = 1 << 6;
    /// Signals an extra extended button mask byte follows `(x, y)` (`ExtendedMouseButtons -316`).
    pub const EXTENDED_FLAG: u8 = 1 << 7;
    /// Extended byte bit 0: Mouse Back button (button 8).
    pub const EXT_BACK: u8 = 1 << 0;
    /// Extended byte bit 1: Mouse Forward button (button 9).
    pub const EXT_FORWARD: u8 = 1 << 1;
}

/// Screen descriptor used by `ExtendedDesktopSize (-308)` and `SetDesktopSize (251)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Screen {
    /// Server-assigned screen identifier.
    pub id: u32,
    /// Horizontal offset in the virtual framebuffer.
    pub x: u16,
    /// Vertical offset in the virtual framebuffer.
    pub y: u16,
    /// Screen width in pixels.
    pub width: u16,
    /// Screen height in pixels.
    pub height: u16,
    /// Screen flags (reserved, typically `0`).
    pub flags: u32,
}

impl Screen {
    /// Fixed wire size (`4 + 2 + 2 + 2 + 2 + 4 = 16` bytes).
    pub const WIRE_LEN: usize = 16;

    /// Encodes `Screen` into big-endian RFB wire bytes.
    pub fn encode(&self, dst: &mut impl BufMut) {
        dst.put_u32(self.id);
        dst.put_u16(self.x);
        dst.put_u16(self.y);
        dst.put_u16(self.width);
        dst.put_u16(self.height);
        dst.put_u32(self.flags);
    }

    /// Decodes `Screen` from big-endian RFB wire bytes.
    pub fn decode(src: &mut impl Buf) -> Result<Self, RfbError> {
        ensure_remaining(src, Self::WIRE_LEN)?;
        Ok(Self {
            id: src.get_u32(),
            x: src.get_u16(),
            y: src.get_u16(),
            width: src.get_u16(),
            height: src.get_u16(),
            flags: src.get_u32(),
        })
    }
}

/// Client-to-Server RFB messages (RFC 6143 §7.5 + standard P3 extensions).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClientMessage {
    /// `SetPixelFormat (0)`: sets pixel format used by server in subsequent updates.
    SetPixelFormat(PixelFormat),
    /// `SetEncodings (2)`: ordered list of client-supported encoding & pseudo-encoding IDs.
    SetEncodings(Vec<EncodingId>),
    /// `FramebufferUpdateRequest (3)`: requests a full or incremental update of `rect`.
    FramebufferUpdateRequest {
        /// `false` requests full redraw; `true` requests changes since last update.
        incremental: bool,
        /// Region of interest.
        rect: Rect,
    },
    /// `KeyEvent (4)`: key press (`down = true`) or release (`down = false`) with X11 `KeySym`.
    KeyEvent {
        /// `true` on key press, `false` on key release.
        down: bool,
        /// X11 `KeySym` code.
        key: u32,
    },
    /// `PointerEvent (5)`: pointer position and standard button state bitmask.
    PointerEvent {
        /// Bitmask of currently pressed pointer buttons (bits 0..=6; see [`pointer_buttons`]).
        button_mask: u8,
        /// Pointer X position in framebuffer pixels.
        x: u16,
        /// Pointer Y position in framebuffer pixels.
        y: u16,
    },
    /// Extended `PointerEvent (5)` with `ExtendedMouseButtons (-316)` extra button mask byte.
    ExtendedPointerEvent {
        /// Standard button bitmask (bit 7 is forced on when serialized).
        button_mask: u8,
        /// Extra button bitmask for buttons 8..=15 (`EXT_BACK`, `EXT_FORWARD`).
        extended_buttons: u8,
        /// Pointer X position in framebuffer pixels.
        x: u16,
        /// Pointer Y position in framebuffer pixels.
        y: u16,
    },
    /// `ClientCutText (6)`: legacy clipboard text bytes (ISO-8859-1 per RFC 6143).
    ClientCutText(Vec<u8>),
    /// Extended `ClientCutText (6)` (`0xC0A1E5CE`): serialized with negative signed length.
    ExtendedCutText(Vec<u8>),
    /// `EnableContinuousUpdates (150)`: enables or disables continuous streaming updates.
    EnableContinuousUpdates {
        /// `true` to enable continuous updates, `false` to disable.
        enable: bool,
        /// Region of interest.
        rect: Rect,
    },
    /// `ClientFence (248)`: synchronization barrier and RTT ping probe.
    ClientFence {
        /// Bitmask of [`crate::protocol::fence_flags`].
        flags: u32,
        /// Up to 64 opaque payload bytes echoed back by the server.
        payload: Vec<u8>,
    },
    /// `SetDesktopSize (251)`: requests a remote framebuffer resolution/layout resize.
    SetDesktopSize {
        /// Desired total desktop width.
        width: u16,
        /// Desired total desktop height.
        height: u16,
        /// Desired screen layout (at least one screen).
        screens: Vec<Screen>,
    },
    /// `QEMU` Extended Key Event (`255`, submessage `0`): scancode + keysym.
    QemuExtendedKeyEvent {
        /// `true` on key press, `false` on key release.
        down: bool,
        /// X11 `KeySym` (or `0` if unknown).
        keysym: u32,
        /// RFB/XT Set 1 scancode.
        keycode: u32,
    },
    /// `QEMU` Audio Enable/Disable (`255`, submessage `1`, op `0`/`1`).
    QemuAudioEnable {
        /// `true` to enable server-to-client audio streaming, `false` to disable.
        enabled: bool,
    },
    /// `QEMU` Audio Set Format (`255`, submessage `1`, op `2`).
    QemuAudioSetFormat {
        /// PCM sample encoding.
        sample_format: QemuAudioSampleFormat,
        /// Number of audio channels (`1` = mono, `2` = stereo).
        channels: u8,
        /// Sample rate in Hz (e.g., `44_100` or `48_000`).
        frequency: u32,
    },
    /// `xvp (250)` remote power control message.
    Xvp {
        /// Protocol version (`1`).
        version: u8,
        /// Power control action (`Shutdown`, `Reboot`, `Reset`).
        code: XvpCode,
    },
    /// `TextChat (11)` real-time in-session chat message or control code.
    TextChat(TextChatPayload),
    /// `UltraVNC` `rfbFileTransfer (7)` file manager message.
    FileTransfer {
        /// `UltraVNC` `contentType` operation code.
        op: FileTransferOp,
        /// `UltraVNC` `contentParam` sub-parameter.
        param: u8,
        /// `UltraVNC` 32-bit `size` field (file size, compression flag, or error sentinel).
        size: u32,
        /// Payload bytes following the 12-byte header (bounded by [`MAX_FILE_TRANSFER_LEN`]).
        payload: Vec<u8>,
    },
}

/// `xvp (250)` power control codes (RFB XVP extension `-309`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum XvpCode {
    /// Operation failed (`0`, server -> client).
    Fail = 0,
    /// Server advertises XVP support (`1`, server -> client).
    Init = 1,
    /// Graceful OS shutdown (`2`, client -> server).
    Shutdown = 2,
    /// Graceful OS reboot (`3`, client -> server).
    Reboot = 3,
    /// Hard power reset (`4`, client -> server).
    Reset = 4,
}

impl XvpCode {
    /// Converts a wire `u8` into an [`XvpCode`].
    #[must_use]
    pub const fn from_u8(value: u8) -> Option<Self> {
        match value {
            0 => Some(Self::Fail),
            1 => Some(Self::Init),
            2 => Some(Self::Shutdown),
            3 => Some(Self::Reboot),
            4 => Some(Self::Reset),
            _ => None,
        }
    }
}

/// `QEMU Audio (-259)` wire PCM sample formats.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum QemuAudioSampleFormat {
    /// Unsigned 8-bit PCM (`0`).
    U8 = 0,
    /// Signed 8-bit PCM (`1`).
    S8 = 1,
    /// Unsigned 16-bit little-endian PCM (`2`).
    U16 = 2,
    /// Signed 16-bit little-endian PCM (`3`).
    S16 = 3,
    /// Unsigned 32-bit little-endian PCM (`4`).
    U32 = 4,
    /// Signed 32-bit little-endian PCM (`5`).
    S32 = 5,
}

impl QemuAudioSampleFormat {
    /// Converts a wire `u8` into a [`QemuAudioSampleFormat`].
    #[must_use]
    pub const fn from_u8(value: u8) -> Option<Self> {
        match value {
            0 => Some(Self::U8),
            1 => Some(Self::S8),
            2 => Some(Self::U16),
            3 => Some(Self::S16),
            4 => Some(Self::U32),
            5 => Some(Self::S32),
            _ => None,
        }
    }
}

/// Special `TextChat (11)` length control sentinels (`UltraVNC` standard).
pub const TEXT_CHAT_OPEN: u32 = 0xFFFF_FFFF;
/// Close chat session sentinel.
pub const TEXT_CHAT_CLOSE: u32 = 0xFFFF_FFFE;
/// Chat finished sentinel.
pub const TEXT_CHAT_FINISHED: u32 = 0xFFFF_FFFD;

/// Payload of a `TextChat (11)` RFB message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TextChatPayload {
    /// Request opening chat channel (`0xFFFF_FFFF`).
    Open,
    /// Close chat channel (`0xFFFF_FFFE`).
    Close,
    /// Peer finished chat (`0xFFFF_FFFD`).
    Finished,
    /// UTF-8 chat message text.
    Text(String),
}

impl TextChatPayload {
    fn encode(&self, msg_type: u8, dst: &mut impl BufMut) -> Result<(), RfbError> {
        dst.put_u8(msg_type);
        dst.put_slice(&[0u8; 3]);
        match self {
            Self::Open => dst.put_u32(TEXT_CHAT_OPEN),
            Self::Close => dst.put_u32(TEXT_CHAT_CLOSE),
            Self::Finished => dst.put_u32(TEXT_CHAT_FINISHED),
            Self::Text(text) => {
                if text.len() > MAX_CHAT_TEXT_LEN {
                    return Err(RfbError::LimitExceeded {
                        context: "TextChat.length",
                        actual: text.len(),
                        limit: MAX_CHAT_TEXT_LEN,
                    });
                }
                let len = u32::try_from(text.len()).map_err(|_| RfbError::LimitExceeded {
                    context: "TextChat.length",
                    actual: text.len(),
                    limit: MAX_CHAT_TEXT_LEN,
                })?;
                dst.put_u32(len);
                dst.put_slice(text.as_bytes());
            }
        }
        Ok(())
    }

    fn decode(src: &mut impl Buf) -> Result<Self, RfbError> {
        ensure_remaining(src, 7)?;
        src.advance(3);
        let len = src.get_u32();
        match len {
            TEXT_CHAT_OPEN => Ok(Self::Open),
            TEXT_CHAT_CLOSE => Ok(Self::Close),
            TEXT_CHAT_FINISHED => Ok(Self::Finished),
            other => {
                let n = usize::try_from(other).map_err(|_| RfbError::LimitExceeded {
                    context: "TextChat.length",
                    actual: usize::MAX,
                    limit: MAX_CHAT_TEXT_LEN,
                })?;
                if n > MAX_CHAT_TEXT_LEN {
                    return Err(RfbError::LimitExceeded {
                        context: "TextChat.length",
                        actual: n,
                        limit: MAX_CHAT_TEXT_LEN,
                    });
                }
                ensure_remaining(src, n)?;
                let mut buf = vec![0u8; n];
                src.copy_to_slice(&mut buf);
                Ok(Self::Text(String::from_utf8_lossy(&buf).into_owned()))
            }
        }
    }
}

/// Operation code (`contentType`) for `UltraVNC` `rfbFileTransfer (7)` messages.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum FileTransferOp {
    /// Client requests directory listing or drives list (`rfbDirContentRequest = 1`).
    DirContentRequest = 1,
    /// Server sends a directory entry, drives list, or end-of-listing marker (`rfbDirPacket = 2`).
    DirPacket = 2,
    /// Client requests downloading a remote file (`rfbFileTransferRequest = 3`).
    FileTransferRequest = 3,
    /// Server responds with file metadata/size or error (`rfbFileHeader = 4`).
    FileHeader = 4,
    /// Bidirectional file data chunk (`rfbFilePacket = 5`).
    FilePacket = 5,
    /// End of file stream / transfer completion acknowledgement (`rfbEndOfFile = 6`).
    EndOfFile = 6,
    /// Abort active file transfer (`rfbAbortFileTransfer = 7`).
    AbortFileTransfer = 7,
    /// Client offers to upload a file (`rfbFileTransferOffer = 8`).
    FileTransferOffer = 8,
    /// Server accepts or rejects an upload offer (`rfbFileAcceptHeader = 9`).
    FileAcceptHeader = 9,
    /// Client filesystem command: mkdir, delete, rename (`rfbCommand = 10`).
    Command = 10,
    /// Server result for a filesystem command (`rfbCommandReturn = 11`).
    CommandReturn = 11,
    /// Delta-transfer checksums (`rfbFileChecksums = 12`).
    FileChecksums = 12,
    /// File transfer keepalive (`rfbKeepAlive = 13`).
    KeepAlive = 13,
    /// Server capability / access announcement (`rfbFileTransferAccess = 14`).
    FileTransferAccess = 14,
    /// Client opened File Transfer session (`rfbFileTransferSessionStart = 15`).
    SessionStart = 15,
    /// Client closed File Transfer session (`rfbFileTransferSessionEnd = 16`).
    SessionEnd = 16,
    /// File transfer protocol version negotiation (`rfbFileTransferProtocolVersion = 17`).
    ProtocolVersion = 17,
}

impl FileTransferOp {
    /// Converts a wire `u8` into a [`FileTransferOp`].
    #[must_use]
    pub const fn from_u8(value: u8) -> Option<Self> {
        match value {
            1 => Some(Self::DirContentRequest),
            2 => Some(Self::DirPacket),
            3 => Some(Self::FileTransferRequest),
            4 => Some(Self::FileHeader),
            5 => Some(Self::FilePacket),
            6 => Some(Self::EndOfFile),
            7 => Some(Self::AbortFileTransfer),
            8 => Some(Self::FileTransferOffer),
            9 => Some(Self::FileAcceptHeader),
            10 => Some(Self::Command),
            11 => Some(Self::CommandReturn),
            12 => Some(Self::FileChecksums),
            13 => Some(Self::KeepAlive),
            14 => Some(Self::FileTransferAccess),
            15 => Some(Self::SessionStart),
            16 => Some(Self::SessionEnd),
            17 => Some(Self::ProtocolVersion),
            _ => None,
        }
    }
}

/// Remote filesystem entry returned by [`FileTransferOp::ListDirResponse`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemoteFileEntry {
    /// Entry filename (relative to listed directory).
    pub name: String,
    /// `true` if directory, `false` if regular file.
    pub is_dir: bool,
    /// File size in bytes (`0` for directories).
    pub size: u64,
    /// Last modification timestamp (Unix seconds).
    pub modified_unix: i64,
}

impl RemoteFileEntry {
    /// Encodes a slice of [`RemoteFileEntry`] values into compact big-endian binary format.
    pub fn encode_list(entries: &[Self], dst: &mut impl BufMut) {
        let count = u32::try_from(entries.len()).unwrap_or(u32::MAX);
        dst.put_u32(count);
        for entry in entries {
            let name_bytes = entry.name.as_bytes();
            let name_len = u16::try_from(name_bytes.len()).unwrap_or(u16::MAX);
            dst.put_u16(name_len);
            dst.put_slice(&name_bytes[..usize::from(name_len)]);
            dst.put_u8(u8::from(entry.is_dir));
            dst.put_u64(entry.size);
            dst.put_i64(entry.modified_unix);
        }
    }

    /// Decodes a binary list encoded by [`Self::encode_list`].
    pub fn decode_list(mut src: &[u8]) -> Result<Vec<Self>, RfbError> {
        ensure_remaining(&src, 4)?;
        let count = usize::try_from(src.get_u32()).unwrap_or(0).min(65_536);
        let mut out = Vec::with_capacity(count.min(1024));
        for _ in 0..count {
            ensure_remaining(&src, 2)?;
            let name_len = usize::from(src.get_u16());
            ensure_remaining(&src, name_len + 17)?;
            let mut name_buf = vec![0u8; name_len];
            src.copy_to_slice(&mut name_buf);
            let is_dir = src.get_u8() != 0;
            let size = src.get_u64();
            let modified_unix = src.get_i64();
            out.push(Self {
                name: String::from_utf8_lossy(&name_buf).into_owned(),
                is_dir,
                size,
                modified_unix,
            });
        }
        Ok(out)
    }
}

impl ClientMessage {
    /// Serializes this message into RFC 6143 big-endian wire bytes.
    #[allow(clippy::too_many_lines)]
    pub fn encode(&self, dst: &mut impl BufMut) -> Result<(), RfbError> {
        match self {
            Self::SetPixelFormat(pf) => {
                pf.validate()?;
                dst.put_u8(ClientMessageType::SetPixelFormat as u8);
                dst.put_slice(&[0u8; 3]); // 3 bytes padding
                pf.encode(dst);
                Ok(())
            }
            Self::SetEncodings(encodings) => {
                if encodings.len() > MAX_ENCODING_COUNT {
                    return Err(RfbError::LimitExceeded {
                        context: "SetEncodings.count",
                        actual: encodings.len(),
                        limit: MAX_ENCODING_COUNT,
                    });
                }
                let count =
                    u16::try_from(encodings.len()).map_err(|_| RfbError::LimitExceeded {
                        context: "SetEncodings.count",
                        actual: encodings.len(),
                        limit: MAX_ENCODING_COUNT,
                    })?;
                // RFC 6143 §7.5.2: 1 byte msg_type + 1 byte padding + u16 count + count * i32.
                dst.put_u8(ClientMessageType::SetEncodings as u8);
                dst.put_u8(0u8); // CRITICAL: exactly 1 byte padding!
                dst.put_u16(count);
                for enc in encodings {
                    dst.put_i32(i32::from(*enc));
                }
                Ok(())
            }
            Self::FramebufferUpdateRequest { incremental, rect } => {
                dst.put_u8(ClientMessageType::FramebufferUpdateRequest as u8);
                dst.put_u8(u8::from(*incremental));
                dst.put_u16(rect.x);
                dst.put_u16(rect.y);
                dst.put_u16(rect.width);
                dst.put_u16(rect.height);
                Ok(())
            }
            Self::KeyEvent { down, key } => {
                dst.put_u8(ClientMessageType::KeyEvent as u8);
                dst.put_u8(u8::from(*down));
                dst.put_slice(&[0u8; 2]); // 2 bytes padding
                dst.put_u32(*key);
                Ok(())
            }
            Self::PointerEvent { button_mask, x, y } => {
                dst.put_u8(ClientMessageType::PointerEvent as u8);
                dst.put_u8(*button_mask & !pointer_buttons::EXTENDED_FLAG);
                dst.put_u16(*x);
                dst.put_u16(*y);
                Ok(())
            }
            Self::ExtendedPointerEvent {
                button_mask,
                extended_buttons,
                x,
                y,
            } => {
                dst.put_u8(ClientMessageType::PointerEvent as u8);
                dst.put_u8(*button_mask | pointer_buttons::EXTENDED_FLAG);
                dst.put_u16(*x);
                dst.put_u16(*y);
                dst.put_u8(*extended_buttons);
                Ok(())
            }
            Self::ClientCutText(text) => {
                if text.len() > MAX_CUT_TEXT_LEN {
                    return Err(RfbError::LimitExceeded {
                        context: "ClientCutText.length",
                        actual: text.len(),
                        limit: MAX_CUT_TEXT_LEN,
                    });
                }
                let len = u32::try_from(text.len()).map_err(|_| RfbError::LimitExceeded {
                    context: "ClientCutText.length",
                    actual: text.len(),
                    limit: MAX_CUT_TEXT_LEN,
                })?;
                dst.put_u8(ClientMessageType::ClientCutText as u8);
                dst.put_slice(&[0u8; 3]); // 3 bytes padding
                dst.put_u32(len);
                dst.put_slice(text);
                Ok(())
            }
            Self::ExtendedCutText(payload) => {
                if payload.len() < 4 || payload.len() > MAX_CUT_TEXT_LEN {
                    return Err(RfbError::LimitExceeded {
                        context: "ExtendedClientCutText.length",
                        actual: payload.len(),
                        limit: MAX_CUT_TEXT_LEN,
                    });
                }
                let signed_len =
                    i32::try_from(payload.len()).map_err(|_| RfbError::LimitExceeded {
                        context: "ExtendedClientCutText.length",
                        actual: payload.len(),
                        limit: MAX_CUT_TEXT_LEN,
                    })?;
                dst.put_u8(ClientMessageType::ClientCutText as u8);
                dst.put_slice(&[0u8; 3]);
                dst.put_i32(-signed_len);
                dst.put_slice(payload);
                Ok(())
            }
            Self::EnableContinuousUpdates { enable, rect } => {
                dst.put_u8(ClientMessageType::EnableContinuousUpdates as u8);
                dst.put_u8(u8::from(*enable));
                dst.put_u16(rect.x);
                dst.put_u16(rect.y);
                dst.put_u16(rect.width);
                dst.put_u16(rect.height);
                Ok(())
            }
            Self::ClientFence { flags, payload } => {
                if payload.len() > MAX_FENCE_PAYLOAD_LEN {
                    return Err(RfbError::LimitExceeded {
                        context: "ClientFence.payload",
                        actual: payload.len(),
                        limit: MAX_FENCE_PAYLOAD_LEN,
                    });
                }
                let len = u8::try_from(payload.len()).map_err(|_| RfbError::LimitExceeded {
                    context: "ClientFence.payload",
                    actual: payload.len(),
                    limit: MAX_FENCE_PAYLOAD_LEN,
                })?;
                dst.put_u8(ClientMessageType::ClientFence as u8);
                dst.put_slice(&[0u8; 3]);
                dst.put_u32(*flags);
                dst.put_u8(len);
                dst.put_slice(payload);
                Ok(())
            }
            Self::SetDesktopSize {
                width,
                height,
                screens,
            } => {
                if screens.len() > MAX_EXTENDED_DESKTOP_SCREENS {
                    return Err(RfbError::LimitExceeded {
                        context: "SetDesktopSize.screens",
                        actual: screens.len(),
                        limit: MAX_EXTENDED_DESKTOP_SCREENS,
                    });
                }
                let count = u8::try_from(screens.len()).map_err(|_| RfbError::LimitExceeded {
                    context: "SetDesktopSize.screens",
                    actual: screens.len(),
                    limit: MAX_EXTENDED_DESKTOP_SCREENS,
                })?;
                dst.put_u8(ClientMessageType::SetDesktopSize as u8);
                dst.put_u8(0u8); // 1 byte padding
                dst.put_u16(*width);
                dst.put_u16(*height);
                dst.put_u8(count);
                dst.put_u8(0u8); // 1 byte padding
                for screen in screens {
                    screen.encode(dst);
                }
                Ok(())
            }
            Self::QemuExtendedKeyEvent {
                down,
                keysym,
                keycode,
            } => {
                dst.put_u8(ClientMessageType::QemuClientMessage as u8);
                dst.put_u8(0u8); // submessage 0 = Extended Key Event
                dst.put_u16(u16::from(*down));
                dst.put_u32(*keysym);
                dst.put_u32(*keycode);
                Ok(())
            }
            Self::QemuAudioEnable { enabled } => {
                dst.put_u8(ClientMessageType::QemuClientMessage as u8);
                dst.put_u8(1u8); // submessage 1 = Audio
                dst.put_u16(u16::from(!*enabled)); // 0 = Enable, 1 = Disable
                Ok(())
            }
            Self::QemuAudioSetFormat {
                sample_format,
                channels,
                frequency,
            } => {
                dst.put_u8(ClientMessageType::QemuClientMessage as u8);
                dst.put_u8(1u8); // submessage 1 = Audio
                dst.put_u16(2u16); // op 2 = SetFormat
                dst.put_u8(*sample_format as u8);
                dst.put_u8(*channels);
                dst.put_u32(*frequency);
                Ok(())
            }
            Self::Xvp { version, code } => {
                dst.put_u8(ClientMessageType::Xvp as u8);
                dst.put_u8(0u8);
                dst.put_u8(*version);
                dst.put_u8(*code as u8);
                Ok(())
            }
            Self::TextChat(payload) => payload.encode(ClientMessageType::TextChat as u8, dst),
            Self::FileTransfer {
                op,
                param,
                size,
                payload,
            } => encode_file_transfer(
                ClientMessageType::FileTransfer as u8,
                *op,
                *param,
                *size,
                payload,
                dst,
            ),
        }
    }

    /// Decodes a Client-to-Server message from `src` (useful for tests & `rfb-server`).
    ///
    /// Uses standard RFC 6143 6-byte `PointerEvent` framing (bit 7 of `button_mask` is NOT treated
    /// as `ExtendedMouseButtons` unless negotiated via [`Self::decode_with_extended_pointer`]).
    pub fn decode(src: &mut impl Buf) -> Result<Self, RfbError> {
        Self::decode_with_extended_pointer(src, false)
    }

    /// Decodes a Client-to-Server message from `src`, parsing 7-byte `ExtendedPointerEvent`
    /// frames only when `extended_mouse_buttons` has been negotiated with the client.
    pub fn decode_with_extended_pointer(
        src: &mut impl Buf,
        extended_mouse_buttons: bool,
    ) -> Result<Self, RfbError> {
        ensure_remaining(src, 1)?;
        match src.get_u8() {
            0 => Self::decode_set_pixel_format(src),
            2 => Self::decode_set_encodings(src),
            3 => Self::decode_framebuffer_update_request(src),
            4 => Self::decode_key_event(src),
            5 => Self::decode_pointer_event(src, extended_mouse_buttons),
            6 => Self::decode_client_cut_text(src),
            7 => {
                let (op, param, size, payload) = decode_file_transfer(src)?;
                Ok(Self::FileTransfer {
                    op,
                    param,
                    size,
                    payload,
                })
            }
            11 => Ok(Self::TextChat(TextChatPayload::decode(src)?)),
            150 => Self::decode_enable_continuous_updates(src),
            248 => Self::decode_client_fence(src),
            250 => Self::decode_xvp(src),
            251 => Self::decode_set_desktop_size(src),
            255 => Self::decode_qemu_client_message(src),
            other => Err(RfbError::ProtocolViolation(format!(
                "unknown ClientMessage type {other}"
            ))),
        }
    }

    fn decode_set_pixel_format(src: &mut impl Buf) -> Result<Self, RfbError> {
        ensure_remaining(src, 3 + PixelFormat::WIRE_LEN)?;
        src.advance(3);
        Ok(Self::SetPixelFormat(PixelFormat::decode(src)?))
    }

    fn decode_set_encodings(src: &mut impl Buf) -> Result<Self, RfbError> {
        ensure_remaining(src, 3)?;
        src.advance(1); // 1 byte padding
        let count = usize::from(src.get_u16());
        if count > MAX_ENCODING_COUNT {
            return Err(RfbError::LimitExceeded {
                context: "SetEncodings.count",
                actual: count,
                limit: MAX_ENCODING_COUNT,
            });
        }
        ensure_remaining(src, count * 4)?;
        let mut encodings = Vec::with_capacity(count);
        for _ in 0..count {
            encodings.push(EncodingId::from(src.get_i32()));
        }
        Ok(Self::SetEncodings(encodings))
    }

    fn decode_framebuffer_update_request(src: &mut impl Buf) -> Result<Self, RfbError> {
        ensure_remaining(src, 9)?;
        let incremental = src.get_u8() != 0;
        let x = src.get_u16();
        let y = src.get_u16();
        let width = src.get_u16();
        let height = src.get_u16();
        Ok(Self::FramebufferUpdateRequest {
            incremental,
            rect: Rect {
                x,
                y,
                width,
                height,
            },
        })
    }

    fn decode_key_event(src: &mut impl Buf) -> Result<Self, RfbError> {
        ensure_remaining(src, 7)?;
        let down = src.get_u8() != 0;
        src.advance(2);
        let key = src.get_u32();
        Ok(Self::KeyEvent { down, key })
    }

    fn decode_pointer_event(
        src: &mut impl Buf,
        extended_mouse_buttons: bool,
    ) -> Result<Self, RfbError> {
        ensure_remaining(src, 5)?;
        let button_mask = src.get_u8();
        let x = src.get_u16();
        let y = src.get_u16();
        if extended_mouse_buttons && (button_mask & pointer_buttons::EXTENDED_FLAG) != 0 {
            ensure_remaining(src, 1)?;
            let extended_buttons = src.get_u8();
            Ok(Self::ExtendedPointerEvent {
                button_mask: button_mask & !pointer_buttons::EXTENDED_FLAG,
                extended_buttons,
                x,
                y,
            })
        } else {
            Ok(Self::PointerEvent { button_mask, x, y })
        }
    }

    fn decode_client_cut_text(src: &mut impl Buf) -> Result<Self, RfbError> {
        ensure_remaining(src, 7)?;
        src.advance(3);
        let raw_len = src.get_i32();
        if raw_len < 0 {
            let len =
                usize::try_from(raw_len.unsigned_abs()).map_err(|_| RfbError::LimitExceeded {
                    context: "ExtendedClientCutText.length",
                    actual: usize::MAX,
                    limit: MAX_CUT_TEXT_LEN,
                })?;
            if len > MAX_CUT_TEXT_LEN {
                return Err(RfbError::LimitExceeded {
                    context: "ExtendedClientCutText.length",
                    actual: len,
                    limit: MAX_CUT_TEXT_LEN,
                });
            }
            ensure_remaining(src, len)?;
            let mut data = vec![0u8; len];
            src.copy_to_slice(&mut data);
            return Ok(Self::ExtendedCutText(data));
        }
        let len = usize::try_from(raw_len).map_err(|_| RfbError::LimitExceeded {
            context: "ClientCutText.length",
            actual: usize::MAX,
            limit: MAX_CUT_TEXT_LEN,
        })?;
        if len > MAX_CUT_TEXT_LEN {
            return Err(RfbError::LimitExceeded {
                context: "ClientCutText.length",
                actual: len,
                limit: MAX_CUT_TEXT_LEN,
            });
        }
        ensure_remaining(src, len)?;
        let mut data = vec![0u8; len];
        src.copy_to_slice(&mut data);
        Ok(Self::ClientCutText(data))
    }

    fn decode_enable_continuous_updates(src: &mut impl Buf) -> Result<Self, RfbError> {
        ensure_remaining(src, 9)?;
        let enable = src.get_u8() != 0;
        let x = src.get_u16();
        let y = src.get_u16();
        let width = src.get_u16();
        let height = src.get_u16();
        Ok(Self::EnableContinuousUpdates {
            enable,
            rect: Rect::new(x, y, width, height),
        })
    }

    fn decode_client_fence(src: &mut impl Buf) -> Result<Self, RfbError> {
        ensure_remaining(src, 8)?;
        src.advance(3);
        let flags = src.get_u32();
        let len = usize::from(src.get_u8());
        if len > MAX_FENCE_PAYLOAD_LEN {
            return Err(RfbError::LimitExceeded {
                context: "ClientFence.payload",
                actual: len,
                limit: MAX_FENCE_PAYLOAD_LEN,
            });
        }
        ensure_remaining(src, len)?;
        let mut payload = vec![0u8; len];
        src.copy_to_slice(&mut payload);
        Ok(Self::ClientFence { flags, payload })
    }

    fn decode_set_desktop_size(src: &mut impl Buf) -> Result<Self, RfbError> {
        ensure_remaining(src, 7)?;
        src.advance(1);
        let width = src.get_u16();
        let height = src.get_u16();
        let count = usize::from(src.get_u8());
        src.advance(1);
        if count > MAX_EXTENDED_DESKTOP_SCREENS {
            return Err(RfbError::LimitExceeded {
                context: "SetDesktopSize.screens",
                actual: count,
                limit: MAX_EXTENDED_DESKTOP_SCREENS,
            });
        }
        ensure_remaining(src, count * Screen::WIRE_LEN)?;
        let mut screens = Vec::with_capacity(count);
        for _ in 0..count {
            screens.push(Screen::decode(src)?);
        }
        Ok(Self::SetDesktopSize {
            width,
            height,
            screens,
        })
    }

    fn decode_xvp(src: &mut impl Buf) -> Result<Self, RfbError> {
        ensure_remaining(src, 3)?;
        src.advance(1);
        let version = src.get_u8();
        let raw_code = src.get_u8();
        let code = XvpCode::from_u8(raw_code).ok_or_else(|| {
            RfbError::ProtocolViolation(format!("invalid XVP client code {raw_code}"))
        })?;
        Ok(Self::Xvp { version, code })
    }

    fn decode_qemu_client_message(src: &mut impl Buf) -> Result<Self, RfbError> {
        ensure_remaining(src, 1)?;
        let submsg = src.get_u8();
        match submsg {
            0 => {
                ensure_remaining(src, 10)?;
                let down = src.get_u16() != 0;
                let keysym = src.get_u32();
                let keycode = src.get_u32();
                Ok(Self::QemuExtendedKeyEvent {
                    down,
                    keysym,
                    keycode,
                })
            }
            1 => {
                ensure_remaining(src, 2)?;
                let op = src.get_u16();
                match op {
                    0 => Ok(Self::QemuAudioEnable { enabled: true }),
                    1 => Ok(Self::QemuAudioEnable { enabled: false }),
                    2 => {
                        ensure_remaining(src, 6)?;
                        let fmt_byte = src.get_u8();
                        let sample_format =
                            QemuAudioSampleFormat::from_u8(fmt_byte).ok_or_else(|| {
                                RfbError::ProtocolViolation(format!(
                                    "unknown QEMU audio sample format {fmt_byte}"
                                ))
                            })?;
                        let channels = src.get_u8();
                        let frequency = src.get_u32();
                        Ok(Self::QemuAudioSetFormat {
                            sample_format,
                            channels,
                            frequency,
                        })
                    }
                    other => Err(RfbError::ProtocolViolation(format!(
                        "unsupported QEMU audio client op {other}"
                    ))),
                }
            }
            _ => Err(RfbError::ProtocolViolation(format!(
                "unsupported QEMU client submessage {submsg}"
            ))),
        }
    }
}

fn encode_file_transfer(
    msg_type: u8,
    op: FileTransferOp,
    param: u8,
    size: u32,
    payload: &[u8],
    dst: &mut impl BufMut,
) -> Result<(), RfbError> {
    if payload.len() > MAX_FILE_TRANSFER_LEN {
        return Err(RfbError::LimitExceeded {
            context: "FileTransfer.payload",
            actual: payload.len(),
            limit: MAX_FILE_TRANSFER_LEN,
        });
    }
    let len = u32::try_from(payload.len()).map_err(|_| RfbError::LimitExceeded {
        context: "FileTransfer.payload",
        actual: payload.len(),
        limit: MAX_FILE_TRANSFER_LEN,
    })?;
    // Standard 12-byte UltraVNC rfbFileTransferMsg header.
    dst.put_u8(msg_type);
    dst.put_u8(op as u8);
    dst.put_u8(param);
    dst.put_u8(0); // pad
    dst.put_u32(size);
    dst.put_u32(len);
    dst.put_slice(payload);
    Ok(())
}

fn decode_file_transfer(
    src: &mut impl Buf,
) -> Result<(FileTransferOp, u8, u32, Vec<u8>), RfbError> {
    ensure_remaining(src, 11)?;
    let raw_op = src.get_u8();
    let op = FileTransferOp::from_u8(raw_op)
        .ok_or_else(|| RfbError::ProtocolViolation(format!("invalid FileTransfer op {raw_op}")))?;
    let param = src.get_u8();
    let _pad = src.get_u8();
    let size = src.get_u32();
    let len = usize::try_from(src.get_u32()).map_err(|_| RfbError::LimitExceeded {
        context: "FileTransfer.payload",
        actual: usize::MAX,
        limit: MAX_FILE_TRANSFER_LEN,
    })?;
    if len > MAX_FILE_TRANSFER_LEN {
        return Err(RfbError::LimitExceeded {
            context: "FileTransfer.payload",
            actual: len,
            limit: MAX_FILE_TRANSFER_LEN,
        });
    }
    ensure_remaining(src, len)?;
    let mut payload = vec![0u8; len];
    src.copy_to_slice(&mut payload);
    Ok((op, param, size, payload))
}

fn ensure_remaining(src: &impl Buf, needed: usize) -> Result<(), RfbError> {
    if src.remaining() < needed {
        return Err(RfbError::IncompletePacket {
            needed,
            available: src.remaining(),
        });
    }
    Ok(())
}

/// 16-bit RGB colour entry used by `SetColourMapEntries (1)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ColourMapEntry {
    /// 16-bit red component (`0..=65535`).
    pub red: u16,
    /// 16-bit green component (`0..=65535`).
    pub green: u16,
    /// 16-bit blue component (`0..=65535`).
    pub blue: u16,
}

/// Server-to-Client RFB messages (RFC 6143 §7.6).
///
/// Note: `FramebufferUpdate` carries only its header (`number_of_rectangles`), because rectangle
/// bodies are streamed incrementally directly into encoding decoders.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ServerMessage {
    /// `FramebufferUpdate (0)` header announcing `number_of_rectangles` rectangles to follow.
    FramebufferUpdate {
        /// Number of rectangles following this header (may be `0xFFFF` with `LastRect`).
        number_of_rectangles: u16,
    },
    /// `SetColourMapEntries (1)`: updates indexed colour map entries starting at `first_colour`.
    SetColourMapEntries {
        /// Starting palette index.
        first_colour: u16,
        /// Replacement RGB entries.
        colours: Vec<ColourMapEntry>,
    },
    /// `Bell (2)`: requests an audible or visual bell notification.
    Bell,
    /// `ServerCutText (3)`: legacy clipboard text bytes from server (ISO-8859-1 per RFC 6143).
    ServerCutText(Vec<u8>),
    /// Extended `ServerCutText (3)` (`0xC0A1E5CE`): negative signed length payload starting with `u32 flags`.
    ExtendedCutText(Vec<u8>),
    /// `EndOfContinuousUpdates (150)`: server disabled continuous update streaming.
    EndOfContinuousUpdates,
    /// `ServerFence (248)`: server synchronization barrier / RTT echo reply.
    ServerFence {
        /// Bitmask of [`crate::protocol::fence_flags`].
        flags: u32,
        /// Up to 64 opaque payload bytes.
        payload: Vec<u8>,
    },
    /// `xvp (250)`: server XVP initialization or failure reply.
    Xvp {
        /// Protocol version (`1`).
        version: u8,
        /// Response code (`Init` or `Fail`).
        code: XvpCode,
    },
    /// `QEMU` Audio End (`255`, submessage `1`, op `0`).
    QemuAudioEnd,
    /// `QEMU` Audio Begin (`255`, submessage `1`, op `1`).
    QemuAudioBegin,
    /// `QEMU` Audio PCM Data (`255`, submessage `1`, op `2`).
    QemuAudioData(Vec<u8>),
    /// `TextChat (11)`: server-to-client in-session chat message or control sentinel.
    TextChat(TextChatPayload),
    /// `UltraVNC` `rfbFileTransfer (7)`: server-to-client file manager response.
    FileTransfer {
        /// `UltraVNC` `contentType` operation code.
        op: FileTransferOp,
        /// `UltraVNC` `contentParam` sub-parameter.
        param: u8,
        /// `UltraVNC` 32-bit `size` field.
        size: u32,
        /// Payload bytes following the 12-byte header.
        payload: Vec<u8>,
    },
}

impl ServerMessage {
    /// Encodes this Server-to-Client message into `dst`.
    #[allow(clippy::too_many_lines)]
    pub fn encode(&self, dst: &mut impl BufMut) -> Result<(), RfbError> {
        match self {
            Self::FramebufferUpdate {
                number_of_rectangles,
            } => {
                dst.put_u8(0u8);
                dst.put_u8(0u8); // 1 byte padding
                dst.put_u16(*number_of_rectangles);
                Ok(())
            }
            Self::SetColourMapEntries {
                first_colour,
                colours,
            } => {
                if colours.len() > MAX_COLOUR_MAP_ENTRIES {
                    return Err(RfbError::LimitExceeded {
                        context: "SetColourMapEntries.count",
                        actual: colours.len(),
                        limit: MAX_COLOUR_MAP_ENTRIES,
                    });
                }
                let count = u16::try_from(colours.len()).map_err(|_| RfbError::LimitExceeded {
                    context: "SetColourMapEntries.count",
                    actual: colours.len(),
                    limit: MAX_COLOUR_MAP_ENTRIES,
                })?;
                dst.put_u8(1u8);
                dst.put_u8(0u8); // 1 byte padding
                dst.put_u16(*first_colour);
                dst.put_u16(count);
                for c in colours {
                    dst.put_u16(c.red);
                    dst.put_u16(c.green);
                    dst.put_u16(c.blue);
                }
                Ok(())
            }
            Self::Bell => {
                dst.put_u8(2u8);
                Ok(())
            }
            Self::ServerCutText(text) => {
                if text.len() > MAX_CUT_TEXT_LEN {
                    return Err(RfbError::LimitExceeded {
                        context: "ServerCutText.length",
                        actual: text.len(),
                        limit: MAX_CUT_TEXT_LEN,
                    });
                }
                let len = u32::try_from(text.len()).map_err(|_| RfbError::LimitExceeded {
                    context: "ServerCutText.length",
                    actual: text.len(),
                    limit: MAX_CUT_TEXT_LEN,
                })?;
                dst.put_u8(3u8);
                dst.put_slice(&[0u8; 3]); // 3 bytes padding
                dst.put_u32(len);
                dst.put_slice(text);
                Ok(())
            }
            Self::ExtendedCutText(payload) => {
                if payload.len() < 4 || payload.len() > MAX_CUT_TEXT_LEN {
                    return Err(RfbError::LimitExceeded {
                        context: "ExtendedServerCutText.length",
                        actual: payload.len(),
                        limit: MAX_CUT_TEXT_LEN,
                    });
                }
                let signed_len =
                    i32::try_from(payload.len()).map_err(|_| RfbError::LimitExceeded {
                        context: "ExtendedServerCutText.length",
                        actual: payload.len(),
                        limit: MAX_CUT_TEXT_LEN,
                    })?;
                dst.put_u8(3u8);
                dst.put_slice(&[0u8; 3]);
                dst.put_i32(-signed_len);
                dst.put_slice(payload);
                Ok(())
            }
            Self::EndOfContinuousUpdates => {
                dst.put_u8(150u8);
                Ok(())
            }
            Self::ServerFence { flags, payload } => {
                if payload.len() > MAX_FENCE_PAYLOAD_LEN {
                    return Err(RfbError::LimitExceeded {
                        context: "ServerFence.payload",
                        actual: payload.len(),
                        limit: MAX_FENCE_PAYLOAD_LEN,
                    });
                }
                let len = u8::try_from(payload.len()).map_err(|_| RfbError::LimitExceeded {
                    context: "ServerFence.payload",
                    actual: payload.len(),
                    limit: MAX_FENCE_PAYLOAD_LEN,
                })?;
                dst.put_u8(248u8);
                dst.put_slice(&[0u8; 3]);
                dst.put_u32(*flags);
                dst.put_u8(len);
                dst.put_slice(payload);
                Ok(())
            }
            Self::Xvp { version, code } => {
                dst.put_u8(250u8);
                dst.put_u8(0u8);
                dst.put_u8(*version);
                dst.put_u8(*code as u8);
                Ok(())
            }
            Self::QemuAudioEnd => {
                dst.put_u8(255u8);
                dst.put_u8(1u8);
                dst.put_u16(0u16);
                Ok(())
            }
            Self::QemuAudioBegin => {
                dst.put_u8(255u8);
                dst.put_u8(1u8);
                dst.put_u16(1u16);
                Ok(())
            }
            Self::QemuAudioData(pcm) => {
                if pcm.len() > MAX_AUDIO_PACKET_LEN {
                    return Err(RfbError::LimitExceeded {
                        context: "QemuAudioData.length",
                        actual: pcm.len(),
                        limit: MAX_AUDIO_PACKET_LEN,
                    });
                }
                let len = u32::try_from(pcm.len()).map_err(|_| RfbError::LimitExceeded {
                    context: "QemuAudioData.length",
                    actual: pcm.len(),
                    limit: MAX_AUDIO_PACKET_LEN,
                })?;
                dst.put_u8(255u8);
                dst.put_u8(1u8);
                dst.put_u16(2u16);
                dst.put_u32(len);
                dst.put_slice(pcm);
                Ok(())
            }
            Self::TextChat(payload) => payload.encode(11u8, dst),
            Self::FileTransfer {
                op,
                param,
                size,
                payload,
            } => encode_file_transfer(7u8, *op, *param, *size, payload, dst),
        }
    }

    /// Decodes a Server-to-Client message from `src`.
    #[allow(clippy::too_many_lines)]
    pub fn decode(src: &mut impl Buf) -> Result<Self, RfbError> {
        if src.remaining() < 1 {
            return Err(RfbError::IncompletePacket {
                needed: 1,
                available: 0,
            });
        }
        let msg_byte = src.get_u8();
        match ServerMessageType::from(msg_byte) {
            ServerMessageType::FramebufferUpdate => {
                if src.remaining() < 3 {
                    return Err(RfbError::IncompletePacket {
                        needed: 3,
                        available: src.remaining(),
                    });
                }
                src.advance(1); // 1 byte padding
                let number_of_rectangles = src.get_u16();
                Ok(Self::FramebufferUpdate {
                    number_of_rectangles,
                })
            }
            ServerMessageType::SetColourMapEntries => {
                if src.remaining() < 5 {
                    return Err(RfbError::IncompletePacket {
                        needed: 5,
                        available: src.remaining(),
                    });
                }
                src.advance(1); // 1 byte padding
                let first_colour = src.get_u16();
                let count = usize::from(src.get_u16());
                let needed = count * 6;
                if src.remaining() < needed {
                    return Err(RfbError::IncompletePacket {
                        needed,
                        available: src.remaining(),
                    });
                }
                let mut colours = Vec::with_capacity(count);
                for _ in 0..count {
                    colours.push(ColourMapEntry {
                        red: src.get_u16(),
                        green: src.get_u16(),
                        blue: src.get_u16(),
                    });
                }
                Ok(Self::SetColourMapEntries {
                    first_colour,
                    colours,
                })
            }
            ServerMessageType::Bell => Ok(Self::Bell),
            ServerMessageType::ServerCutText => {
                if src.remaining() < 7 {
                    return Err(RfbError::IncompletePacket {
                        needed: 7,
                        available: src.remaining(),
                    });
                }
                src.advance(3); // 3 bytes padding
                let raw_len = src.get_i32();
                if raw_len < 0 {
                    let len = usize::try_from(raw_len.unsigned_abs()).map_err(|_| {
                        RfbError::LimitExceeded {
                            context: "ExtendedServerCutText.length",
                            actual: usize::MAX,
                            limit: MAX_CUT_TEXT_LEN,
                        }
                    })?;
                    if len > MAX_CUT_TEXT_LEN {
                        return Err(RfbError::LimitExceeded {
                            context: "ExtendedServerCutText.length",
                            actual: len,
                            limit: MAX_CUT_TEXT_LEN,
                        });
                    }
                    if src.remaining() < len {
                        return Err(RfbError::IncompletePacket {
                            needed: len,
                            available: src.remaining(),
                        });
                    }
                    let mut data = vec![0u8; len];
                    src.copy_to_slice(&mut data);
                    return Ok(Self::ExtendedCutText(data));
                }
                let len = usize::try_from(raw_len).map_err(|_| RfbError::LimitExceeded {
                    context: "ServerCutText.length",
                    actual: usize::MAX,
                    limit: MAX_CUT_TEXT_LEN,
                })?;
                if len > MAX_CUT_TEXT_LEN {
                    return Err(RfbError::LimitExceeded {
                        context: "ServerCutText.length",
                        actual: len,
                        limit: MAX_CUT_TEXT_LEN,
                    });
                }
                if src.remaining() < len {
                    return Err(RfbError::IncompletePacket {
                        needed: len,
                        available: src.remaining(),
                    });
                }
                let mut data = vec![0u8; len];
                src.copy_to_slice(&mut data);
                Ok(Self::ServerCutText(data))
            }
            ServerMessageType::EndOfContinuousUpdates => Ok(Self::EndOfContinuousUpdates),
            ServerMessageType::ServerFence => {
                ensure_remaining(src, 8)?;
                src.advance(3);
                let flags = src.get_u32();
                let len = usize::from(src.get_u8());
                if len > MAX_FENCE_PAYLOAD_LEN {
                    return Err(RfbError::LimitExceeded {
                        context: "ServerFence.payload",
                        actual: len,
                        limit: MAX_FENCE_PAYLOAD_LEN,
                    });
                }
                ensure_remaining(src, len)?;
                let mut payload = vec![0u8; len];
                src.copy_to_slice(&mut payload);
                Ok(Self::ServerFence { flags, payload })
            }
            ServerMessageType::Xvp => {
                ensure_remaining(src, 3)?;
                src.advance(1);
                let version = src.get_u8();
                let raw_code = src.get_u8();
                let code = XvpCode::from_u8(raw_code).ok_or_else(|| {
                    RfbError::ProtocolViolation(format!("invalid XVP server code {raw_code}"))
                })?;
                Ok(Self::Xvp { version, code })
            }
            ServerMessageType::QemuServerMessage => {
                ensure_remaining(src, 3)?;
                let submsg = src.get_u8();
                if submsg != 1 {
                    return Err(RfbError::ProtocolViolation(format!(
                        "unsupported QEMU server submessage {submsg}"
                    )));
                }
                let op = src.get_u16();
                match op {
                    0 => Ok(Self::QemuAudioEnd),
                    1 => Ok(Self::QemuAudioBegin),
                    2 => {
                        ensure_remaining(src, 4)?;
                        let len = usize::try_from(src.get_u32()).map_err(|_| {
                            RfbError::LimitExceeded {
                                context: "QemuAudioData.length",
                                actual: usize::MAX,
                                limit: MAX_AUDIO_PACKET_LEN,
                            }
                        })?;
                        if len > MAX_AUDIO_PACKET_LEN {
                            return Err(RfbError::LimitExceeded {
                                context: "QemuAudioData.length",
                                actual: len,
                                limit: MAX_AUDIO_PACKET_LEN,
                            });
                        }
                        ensure_remaining(src, len)?;
                        let mut data = vec![0u8; len];
                        src.copy_to_slice(&mut data);
                        Ok(Self::QemuAudioData(data))
                    }
                    other => Err(RfbError::ProtocolViolation(format!(
                        "unsupported QEMU audio server op {other}"
                    ))),
                }
            }
            ServerMessageType::TextChat => Ok(Self::TextChat(TextChatPayload::decode(src)?)),
            ServerMessageType::FileTransfer => {
                let (op, param, size, payload) = decode_file_transfer(src)?;
                Ok(Self::FileTransfer {
                    op,
                    param,
                    size,
                    payload,
                })
            }
            ServerMessageType::Unknown(_) => Err(RfbError::ProtocolViolation(format!(
                "unsupported or unknown ServerMessage type {msg_byte}"
            ))),
        }
    }
}
