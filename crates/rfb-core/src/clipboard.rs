//! Clipboard wire formats shared by viewer and server: legacy Latin-1 cut text and
//! `Extended Clipboard (0xC0A1E5CE)` UTF-8 payloads.

use std::io::{Read, Write};

use flate2::Compression;
use flate2::read::ZlibDecoder;
use flate2::write::ZlibEncoder;

use crate::error::RfbError;
use crate::protocol::{MAX_CUT_TEXT_LEN, extended_clipboard_flags as ext};

/// Rewrites every line ending in `text` as CRLF, which `Extended Clipboard` text and the
/// Windows clipboard use.
#[must_use]
pub fn to_crlf(text: &str) -> String {
    to_lf(text).replace('\n', "\r\n")
}

/// Rewrites every CRLF in `text` as LF.
#[must_use]
pub fn to_lf(text: &str) -> String {
    text.replace("\r\n", "\n")
}

/// Converts received text to the line endings of this operating system's clipboard.
#[must_use]
pub fn to_native_newlines(text: &str) -> String {
    if cfg!(windows) {
        to_crlf(text)
    } else {
        to_lf(text)
    }
}

/// Encodes `text` for legacy RFC 6143 `ClientCutText (6)`.
///
/// Uses ISO-8859-1 (Latin-1) by default, or raw UTF-8 when `force_utf8` is enabled.
#[must_use]
pub fn encode_legacy_cut_text(text: &str, force_utf8: bool) -> Vec<u8> {
    if force_utf8 {
        return text.as_bytes().to_vec();
    }
    let mut out = Vec::with_capacity(text.len());
    let mut chars = text.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\r' && chars.peek() == Some(&'\n') {
            let _ = chars.next();
            out.push(b'\n');
            continue;
        }
        let cp = ch as u32;
        if cp <= 0xFF {
            out.push(u8::try_from(cp).unwrap_or(b'?'));
        } else {
            out.push(b'?');
        }
    }
    out
}

/// Decodes legacy RFC 6143 `ServerCutText (3)` bytes into a Rust `String`.
#[must_use]
pub fn decode_legacy_cut_text(bytes: &[u8], force_utf8: bool) -> String {
    if force_utf8 {
        return String::from_utf8_lossy(bytes).into_owned();
    }
    bytes.iter().map(|&b| char::from(b)).collect()
}

/// Parsed Extended Clipboard (`0xC0A1E5CE`) wire message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExtendedClipboardAction {
    /// Peer advertised its supported formats and unsolicited size limits.
    Caps {
        /// Raw flags field.
        flags: u32,
        /// Unsolicited byte limit advertised for `FORMAT_TEXT`, if present.
        max_unsolicited_text: Option<u32>,
    },
    /// Peer notified that its clipboard contents changed.
    Notify {
        /// Raw flags field containing available format bits.
        flags: u32,
    },
    /// Peer requested clipboard data for the specified format bits.
    Request {
        /// Raw flags field containing requested format bits.
        flags: u32,
    },
    /// Peer queried currently available formats.
    Peek {
        /// Raw flags field.
        flags: u32,
    },
    /// Peer provided UTF-8 clipboard text.
    ProvideText(String),
    /// Other/unsupported action or non-text provide payload.
    Other {
        /// Raw flags field.
        flags: u32,
    },
}

/// Serializes an Extended Clipboard `CAPS` payload advertising UTF-8 text support.
#[must_use]
pub fn encode_ext_caps(max_unsolicited_text: u32) -> Vec<u8> {
    let flags = ext::ACTION_CAPS
        | ext::ACTION_REQUEST
        | ext::ACTION_PEEK
        | ext::ACTION_NOTIFY
        | ext::ACTION_PROVIDE
        | ext::FORMAT_TEXT;
    let mut out = Vec::with_capacity(8);
    out.extend_from_slice(&flags.to_be_bytes());
    out.extend_from_slice(&max_unsolicited_text.to_be_bytes());
    out
}

/// Serializes an Extended Clipboard `NOTIFY` payload announcing UTF-8 text availability.
#[must_use]
pub fn encode_ext_notify_text() -> Vec<u8> {
    (ext::ACTION_NOTIFY | ext::FORMAT_TEXT)
        .to_be_bytes()
        .to_vec()
}

/// Serializes an Extended Clipboard `REQUEST` payload asking for UTF-8 text on demand.
#[must_use]
pub fn encode_ext_request_text() -> Vec<u8> {
    (ext::ACTION_REQUEST | ext::FORMAT_TEXT)
        .to_be_bytes()
        .to_vec()
}

/// Serializes an Extended Clipboard `PROVIDE` payload containing zlib-compressed UTF-8 text.
pub fn encode_ext_provide_text(text: &str) -> Result<Vec<u8>, RfbError> {
    let text_bytes = text.as_bytes();
    let len_with_nul =
        u32::try_from(text_bytes.len().saturating_add(1)).map_err(|_| RfbError::LimitExceeded {
            context: "ExtendedClipboard.text_len",
            actual: text_bytes.len(),
            limit: MAX_CUT_TEXT_LEN,
        })?;
    if usize::try_from(len_with_nul).unwrap_or(usize::MAX) > MAX_CUT_TEXT_LEN {
        return Err(RfbError::LimitExceeded {
            context: "ExtendedClipboard.text_len",
            actual: text_bytes.len(),
            limit: MAX_CUT_TEXT_LEN,
        });
    }

    let mut encoder = ZlibEncoder::new(Vec::new(), Compression::default());
    encoder
        .write_all(&len_with_nul.to_be_bytes())
        .and_then(|()| encoder.write_all(text_bytes))
        .and_then(|()| encoder.write_all(&[0u8]))
        .map_err(|err| {
            RfbError::ProtocolViolation(format!("ExtendedClipboard zlib compress failed: {err}"))
        })?;
    let compressed = encoder.finish().map_err(|err| {
        RfbError::ProtocolViolation(format!("ExtendedClipboard zlib finish failed: {err}"))
    })?;

    let flags = ext::ACTION_PROVIDE | ext::FORMAT_TEXT;
    let mut out = Vec::with_capacity(4 + compressed.len());
    out.extend_from_slice(&flags.to_be_bytes());
    out.extend_from_slice(&compressed);
    Ok(out)
}

/// Parses an Extended Clipboard payload (bytes following the negative signed length).
pub fn decode_ext_clipboard(payload: &[u8]) -> Result<ExtendedClipboardAction, RfbError> {
    if payload.len() < 4 {
        return Err(RfbError::ProtocolViolation(
            "ExtendedClipboard payload shorter than 4-byte flags header".to_owned(),
        ));
    }
    let flags = u32::from_be_bytes([payload[0], payload[1], payload[2], payload[3]]);
    let action = flags & ext::ACTION_MASK;

    if (action & ext::ACTION_CAPS) != 0 {
        let max_unsolicited_text = if (flags & ext::FORMAT_TEXT) != 0 && payload.len() >= 8 {
            Some(u32::from_be_bytes([
                payload[4], payload[5], payload[6], payload[7],
            ]))
        } else {
            None
        };
        return Ok(ExtendedClipboardAction::Caps {
            flags,
            max_unsolicited_text,
        });
    }

    if (action & ext::ACTION_NOTIFY) != 0 {
        return Ok(ExtendedClipboardAction::Notify { flags });
    }
    if (action & ext::ACTION_REQUEST) != 0 {
        return Ok(ExtendedClipboardAction::Request { flags });
    }
    if (action & ext::ACTION_PEEK) != 0 {
        return Ok(ExtendedClipboardAction::Peek { flags });
    }
    if (action & ext::ACTION_PROVIDE) != 0 {
        if (flags & ext::FORMAT_TEXT) == 0 {
            return Ok(ExtendedClipboardAction::Other { flags });
        }
        let bytes = inflate_text(&payload[4..])?;
        let raw = bytes.strip_suffix(&[0]).unwrap_or(&bytes);
        let text = String::from_utf8_lossy(raw).into_owned();
        return Ok(ExtendedClipboardAction::ProvideText(text));
    }

    Ok(ExtendedClipboardAction::Other { flags })
}

/// Reads the length and the text of a `PROVIDE` message.
///
/// Nothing after the text is read, because `TigerVNC` does not end its zlib stream.
fn inflate_text(compressed: &[u8]) -> Result<Vec<u8>, RfbError> {
    let failed = |err: std::io::Error| {
        RfbError::ProtocolViolation(format!("ExtendedClipboard zlib inflate failed: {err}"))
    };
    let mut decoder = ZlibDecoder::new(compressed);
    let mut length = [0; 4];
    decoder.read_exact(&mut length).map_err(failed)?;
    let length = u32::from_be_bytes(length);
    let actual = usize::try_from(length).unwrap_or(usize::MAX);
    if actual > MAX_CUT_TEXT_LEN {
        return Err(RfbError::LimitExceeded {
            context: "ExtendedClipboard.provide_text",
            actual,
            limit: MAX_CUT_TEXT_LEN,
        });
    }
    let mut text = Vec::new();
    decoder
        .take(u64::from(length))
        .read_to_end(&mut text)
        .map_err(failed)?;
    if text.len() < actual {
        return Err(RfbError::ProtocolViolation(format!(
            "ExtendedClipboard PROVIDE text truncated: need {actual}, have {}",
            text.len()
        )));
    }
    Ok(text)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn line_endings_are_never_doubled() {
        assert_eq!(to_crlf("a\r\nb\nc"), "a\r\nb\r\nc");
        assert_eq!(to_lf("a\r\nb\nc"), "a\nb\nc");
    }

    #[test]
    fn provided_text_does_not_need_the_end_of_the_zlib_stream() {
        let text = "Şimdi geri";
        let ended = encode_ext_provide_text(text).unwrap_or_default();
        let expected = ExtendedClipboardAction::ProvideText(text.to_owned());
        assert_eq!(decode_ext_clipboard(&ended).ok(), Some(expected.clone()));

        // TigerVNC only flushes the stream.
        let mut encoder = ZlibEncoder::new(Vec::new(), Compression::default());
        let content = [&[0, 0, 0, 12][..], text.as_bytes(), &[0]].concat();
        assert_eq!(content.len(), 4 + 12);
        assert!(encoder.write_all(&content).is_ok() && encoder.flush().is_ok());
        let flushed = [&ended[..4], encoder.get_ref()].concat();
        assert_eq!(decode_ext_clipboard(&flushed).ok(), Some(expected));

        // Incomplete text, no text at all, and a length above the limit.
        assert!(decode_ext_clipboard(&flushed[..flushed.len() - 8]).is_err());
        assert!(decode_ext_clipboard(&ended[..4]).is_err());
        let mut encoder = ZlibEncoder::new(Vec::new(), Compression::default());
        assert!(encoder.write_all(&[0x7F, 0xFF, 0xFF, 0xFF, b'a']).is_ok());
        let huge = [&ended[..4], &encoder.finish().unwrap_or_default()].concat();
        assert!(matches!(
            decode_ext_clipboard(&huge),
            Err(RfbError::LimitExceeded { .. })
        ));
    }
}
