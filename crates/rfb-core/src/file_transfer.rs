//! `UltraVNC` `rfbFileTransfer (7)` wire helpers (`WIN32_FIND_DATA`, drives list, and bounded
//! zlib chunk decompression).
//!
//! `UltraVNC`'s file transfer extension uses RFB message type `7` in both directions with a
//! 12-byte big-endian header:
//!
//! ```text
//! type(1)=7 | contentType(1) | contentParam(1) | pad(1)=0 | size(4 BE) | length(4 BE) | data[length]
//! ```

use std::borrow::Cow;

use flate2::{Decompress, FlushDecompress, Status};

use crate::error::RfbError;
use crate::messages::RemoteFileEntry;
use crate::protocol::MAX_FILE_TRANSFER_LEN;

/// Sentinel value in the `size` header field indicating an error or rejection (`0xFFFF_FFFF`).
pub const FT_ERROR_SIZE: u32 = u32::MAX;

/// `UltraVNC` file transfer protocol version 1 (strictly 12-byte headers + `length` bytes).
pub const FT_PROTOCOL_VERSION_1: u8 = 1;

/// Win32 `FILE_ATTRIBUTE_DIRECTORY` flag (`0x10`).
pub const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x0000_0010;

/// Win32 `FILE_ATTRIBUTE_NORMAL` flag (`0x80`).
pub const FILE_ATTRIBUTE_NORMAL: u32 = 0x0000_0080;

/// Seconds between the Windows FILETIME epoch (`1601-01-01`) and Unix epoch (`1970-01-01`).
const WINDOWS_TO_UNIX_EPOCH_SECS: i64 = 11_644_473_600;
const FILETIME_TICKS_PER_SEC: u64 = 10_000_000;

/// Standard `contentParam` values for `UltraVNC` `rfbFileTransfer (7)` messages.
pub mod ft_param {
    /// `rfbDirContentRequest`: list contents of a directory (`1`).
    pub const R_DIR_CONTENT: u8 = 1;
    /// `rfbDirContentRequest`: list root drives/mounts (`2`).
    pub const R_DRIVES_LIST: u8 = 2;

    /// `rfbDirPacket`: directory listing entry (`1`).
    pub const A_DIRECTORY: u8 = 1;
    /// `rfbDirPacket`: single file entry (`2`).
    pub const A_FILE: u8 = 2;
    /// `rfbDirPacket`: NUL-delimited drives list (`3`).
    pub const A_DRIVES_LIST: u8 = 3;

    /// `rfbCommand` / `rfbCommandReturn`: create directory (`1`).
    pub const C_DIR_CREATE: u8 = 1;
    /// `rfbCommand` / `rfbCommandReturn`: delete directory (`2`).
    pub const C_DIR_DELETE: u8 = 2;
    /// `rfbCommand` / `rfbCommandReturn`: create file (`3`).
    pub const C_FILE_CREATE: u8 = 3;
    /// `rfbCommand` / `rfbCommandReturn`: delete file (`4`).
    pub const C_FILE_DELETE: u8 = 4;
    /// `rfbCommand` / `rfbCommandReturn`: rename file (`5`).
    pub const C_FILE_RENAME: u8 = 5;
    /// `rfbCommand` / `rfbCommandReturn`: rename directory (`6`).
    pub const C_DIR_RENAME: u8 = 6;
}

/// Converts a Unix timestamp (seconds) to a Windows 64-bit `FILETIME`.
#[must_use]
pub fn unix_secs_to_filetime(unix_secs: i64) -> u64 {
    let win_secs = unix_secs.saturating_add(WINDOWS_TO_UNIX_EPOCH_SECS);
    u64::try_from(win_secs).map_or(0, |s| s.saturating_mul(FILETIME_TICKS_PER_SEC))
}

/// Converts a Windows 64-bit `FILETIME` to Unix seconds.
#[must_use]
pub fn filetime_to_unix_secs(filetime: u64) -> i64 {
    let secs = i64::try_from(filetime / FILETIME_TICKS_PER_SEC).unwrap_or(i64::MAX);
    secs.saturating_sub(WINDOWS_TO_UNIX_EPOCH_SECS)
}

/// Serializes `entry` into a 320-byte Win32 `WIN32_FIND_DATAA`-compatible record (little-endian
/// numeric fields, NUL-terminated UTF-8 filename in `cFileName[260]`).
#[must_use]
pub fn encode_win32_find_data(entry: &RemoteFileEntry) -> Vec<u8> {
    const RECORD_LEN: usize = 320;
    let mut out = vec![0u8; RECORD_LEN];

    let attrs = if entry.is_dir {
        FILE_ATTRIBUTE_DIRECTORY
    } else {
        FILE_ATTRIBUTE_NORMAL
    };
    out[0..4].copy_from_slice(&attrs.to_le_bytes());

    let ft = unix_secs_to_filetime(entry.modified_unix);
    let ft_low = u32::try_from(ft & 0xFFFF_FFFF).unwrap_or(0);
    let ft_high = u32::try_from(ft >> 32).unwrap_or(0);
    // ftCreationTime (4..12), ftLastAccessTime (12..20), ftLastWriteTime (20..28)
    for base in [4usize, 12, 20] {
        out[base..base + 4].copy_from_slice(&ft_low.to_le_bytes());
        out[base + 4..base + 8].copy_from_slice(&ft_high.to_le_bytes());
    }

    let size_high = u32::try_from(entry.size >> 32).unwrap_or(0);
    let size_low = u32::try_from(entry.size & 0xFFFF_FFFF).unwrap_or(0);
    out[28..32].copy_from_slice(&size_high.to_le_bytes());
    out[32..36].copy_from_slice(&size_low.to_le_bytes());

    // cFileName occupies bytes 44..304 (max 259 bytes + trailing NUL).
    let name_bytes = entry.name.as_bytes();
    let max_copy = name_bytes.len().min(259);
    let mut copy_len = max_copy;
    while copy_len > 0 && !entry.name.is_char_boundary(copy_len) {
        copy_len -= 1;
    }
    out[44..44 + copy_len].copy_from_slice(&name_bytes[..copy_len]);
    out[44 + copy_len] = 0;

    out
}

/// Decodes an `UltraVNC` `rfbDirPacket` payload formatted as either:
/// - `WIN32_FIND_DATAW` (592 bytes, UTF-16LE `cFileName[260]`), or
/// - `WIN32_FIND_DATAA` (320 bytes, or shorter `>= 45`-byte NUL-terminated ANSI/UTF-8 variant).
///
/// Returns `None` for empty packets (end-of-directory marker), `.`/`..`, or malformed buffers.
#[must_use]
pub fn decode_win32_find_data(data: &[u8]) -> Option<RemoteFileEntry> {
    if data.len() < 45 {
        return None;
    }
    let attrs = u32::from_le_bytes([data[0], data[1], data[2], data[3]]);
    let ft_low = u32::from_le_bytes([data[20], data[21], data[22], data[23]]);
    let ft_high = u32::from_le_bytes([data[24], data[25], data[26], data[27]]);
    let ft = (u64::from(ft_high) << 32) | u64::from(ft_low);
    let modified_unix = if ft == 0 {
        0
    } else {
        filetime_to_unix_secs(ft)
    };

    let size_high = u32::from_le_bytes([data[28], data[29], data[30], data[31]]);
    let size_low = u32::from_le_bytes([data[32], data[33], data[34], data[35]]);
    let size = (u64::from(size_high) << 32) | u64::from(size_low);
    let is_dir = (attrs & FILE_ATTRIBUTE_DIRECTORY) != 0;

    let name = if data.len() >= 592 {
        // WIN32_FIND_DATAW: UTF-16LE cFileName at bytes 44..564
        let raw = &data[44..564];
        let mut units = Vec::with_capacity(260);
        for chunk in raw.as_chunks::<2>().0 {
            let unit = u16::from_le_bytes(*chunk);
            if unit == 0 {
                break;
            }
            units.push(unit);
        }
        String::from_utf16_lossy(&units)
    } else {
        let name_end = data.len().min(304);
        let raw = &data[44..name_end];
        let nul = raw.iter().position(|&b| b == 0).unwrap_or(raw.len());
        decode_wire_string(&raw[..nul])
    };

    if name.is_empty() || name == "." || name == ".." {
        return None;
    }

    Some(RemoteFileEntry {
        name,
        is_dir,
        size: if is_dir { 0 } else { size },
        modified_unix,
    })
}

/// Encodes a list of root drives (e.g. `["C:\\", "D:\\"]` or `["/"]`) in `UltraVNC`'s
/// NUL-delimited `rfbADrivesList` format (`"C:\\l\0D:\\l\0\0"`).
#[must_use]
pub fn encode_drives_list(drives: &[String]) -> Vec<u8> {
    let mut out = Vec::new();
    for d in drives {
        out.extend_from_slice(d.as_bytes());
        // UltraVNC appends a single drive-type marker (`l` = local) before the NUL terminator
        // for Windows drive roots like `C:\`.
        if d.len() == 3 && d.as_bytes()[1] == b':' && d.as_bytes()[2] == b'\\' {
            out.push(b'l');
        }
        out.push(0);
    }
    out.push(0);
    out
}

/// Parses an `UltraVNC` `rfbADrivesList` payload into selectable root [`RemoteFileEntry`] entries.
#[must_use]
pub fn decode_drives_list(data: &[u8]) -> Vec<RemoteFileEntry> {
    let mut entries = Vec::new();
    for part in data.split(|&b| b == 0) {
        if part.is_empty() {
            continue;
        }
        let mut s = decode_wire_string(part);
        // Strip UltraVNC's trailing single-char drive-type tag (`C:\l`, `D:\c`, `E:\n`, `A:\f`).
        if s.len() == 4 {
            let b = s.as_bytes();
            if b[0].is_ascii_alphabetic()
                && b[1] == b':'
                && (b[2] == b'\\' || b[2] == b'/')
                && b[3].is_ascii_alphabetic()
            {
                s.truncate(3);
            }
        }
        if !s.is_empty() {
            entries.push(RemoteFileEntry {
                name: s,
                is_dir: true,
                size: 0,
                modified_unix: 0,
            });
        }
    }
    entries
}

/// Extracts the path portion from an `UltraVNC` `rfbFileHeader` or `rfbFileTransferOffer` payload,
/// stripping trailing NUL bytes and any optional `,MM/DD/YYYY HH:MM` timestamp suffix.
#[must_use]
pub fn extract_transfer_path(payload: &[u8]) -> String {
    let trimmed = match payload.iter().position(|&b| b == 0) {
        Some(pos) => &payload[..pos],
        None => payload,
    };
    let text = decode_wire_string(trimmed);
    if let Some((path, suffix)) = text.rsplit_once(',')
        && looks_like_ultravnc_timestamp(suffix.trim())
    {
        return path.to_owned();
    }
    text
}

fn looks_like_ultravnc_timestamp(s: &str) -> bool {
    // UltraVNC formats modification timestamps as `MM/DD/YYYY HH:MM` (16 chars) or `MM/DD/YY HH:MM`.
    let bytes = s.as_bytes();
    bytes.len() >= 14
        && bytes.len() <= 20
        && bytes.contains(&b'/')
        && bytes.contains(&b':')
        && bytes
            .iter()
            .all(|b| b.is_ascii_digit() || matches!(b, b'/' | b':' | b' ' | b'-'))
}

/// Decodes a wire filename/path as UTF-8 when valid, falling back to Latin-1 (ISO-8859-1)
/// so legacy Windows `UltraVNC` ANSI names never turn into replacement characters.
#[must_use]
pub fn decode_wire_string(bytes: &[u8]) -> String {
    match std::str::from_utf8(bytes) {
        Ok(s) => s.to_owned(),
        Err(_) => bytes.iter().map(|&b| char::from(b)).collect(),
    }
}

/// Decodes an incoming `rfbFilePacket` payload.
///
/// Per `UltraVNC`'s protocol, `size == 0` means uncompressed raw bytes, whereas `size != 0` means
/// `payload` is a standalone zlib stream (bounded by [`MAX_FILE_TRANSFER_LEN`] to prevent
/// decompression bombs).
pub fn decode_file_packet_data(size: u32, payload: &[u8]) -> Result<Cow<'_, [u8]>, RfbError> {
    if size == 0 {
        return Ok(Cow::Borrowed(payload));
    }
    let expected = usize::try_from(size).unwrap_or(MAX_FILE_TRANSFER_LEN);
    let max_out = expected.min(MAX_FILE_TRANSFER_LEN).max(payload.len());
    let limit = max_out.min(MAX_FILE_TRANSFER_LEN);

    let mut decomp = Decompress::new(true);
    let mut out = Vec::with_capacity(limit.min(64 * 1024));
    let mut chunk = [0u8; 16 * 1024];
    let mut offset = 0usize;

    loop {
        let before_in = decomp.total_in();
        let before_out = decomp.total_out();
        let status = decomp
            .decompress(&payload[offset..], &mut chunk, FlushDecompress::Finish)
            .map_err(|err| {
                RfbError::ProtocolViolation(format!("invalid zlib FilePacket chunk: {err}"))
            })?;
        let consumed = usize::try_from(decomp.total_in() - before_in).unwrap_or(0);
        let produced = usize::try_from(decomp.total_out() - before_out).unwrap_or(0);
        offset += consumed;
        if out.len().saturating_add(produced) > MAX_FILE_TRANSFER_LEN {
            return Err(RfbError::LimitExceeded {
                context: "FileTransfer.decompressed_chunk",
                actual: out.len().saturating_add(produced),
                limit: MAX_FILE_TRANSFER_LEN,
            });
        }
        out.extend_from_slice(&chunk[..produced]);
        match status {
            Status::StreamEnd => break,
            Status::Ok | Status::BufError => {
                if consumed == 0 && produced == 0 {
                    break;
                }
            }
        }
    }
    Ok(Cow::Owned(out))
}

#[cfg(test)]
mod tests {
    use flate2::{Compress, Compression, FlushCompress};

    use super::*;

    #[test]
    fn win32_find_data_roundtrips_files_and_dirs() {
        let file = RemoteFileEntry {
            name: "rapor_ğüş.pdf".to_owned(),
            is_dir: false,
            size: 123_456,
            modified_unix: 1_700_000_000,
        };
        let encoded = encode_win32_find_data(&file);
        assert_eq!(encoded.len(), 320);
        let decoded = decode_win32_find_data(&encoded);
        assert_eq!(decoded, Some(file));

        let dir = RemoteFileEntry {
            name: "Documents".to_owned(),
            is_dir: true,
            size: 0,
            modified_unix: 1_700_000_123,
        };
        let encoded_dir = encode_win32_find_data(&dir);
        assert_eq!(decode_win32_find_data(&encoded_dir), Some(dir));
    }

    #[test]
    fn win32_find_dataw_decodes_utf16le_names() {
        let mut wide = vec![0u8; 592];
        wide[0..4].copy_from_slice(&FILE_ATTRIBUTE_NORMAL.to_le_bytes());
        wide[32..36].copy_from_slice(&42u32.to_le_bytes());
        let name: Vec<u16> = "Türkçe.txt".encode_utf16().collect();
        for (i, u) in name.iter().enumerate() {
            wide[44 + i * 2..46 + i * 2].copy_from_slice(&u.to_le_bytes());
        }
        let decoded = decode_win32_find_data(&wide);
        assert_eq!(
            decoded
                .as_ref()
                .map(|e| (e.name.as_str(), e.is_dir, e.size)),
            Some(("Türkçe.txt", false, 42))
        );
    }

    #[test]
    fn drives_list_roundtrips_and_strips_ultravnc_type_suffix() {
        let encoded = encode_drives_list(&["C:\\".to_owned(), "D:\\".to_owned()]);
        assert_eq!(encoded, b"C:\\l\0D:\\l\0\0");
        let parsed = decode_drives_list(&encoded);
        assert_eq!(parsed.len(), 2);
        assert_eq!(parsed[0].name, "C:\\");
        assert_eq!(parsed[1].name, "D:\\");
        assert!(parsed[0].is_dir);
    }

    #[test]
    fn extract_transfer_path_strips_ultravnc_timestamp_and_nul() {
        assert_eq!(
            extract_transfer_path(b"C:\\Users\\alice\\notes.txt,12/28/2026 14:30\0"),
            "C:\\Users\\alice\\notes.txt"
        );
        assert_eq!(
            extract_transfer_path(b"/home/alice/a,b.txt\0"),
            "/home/alice/a,b.txt"
        );
    }

    #[test]
    fn decode_file_packet_handles_raw_and_zlib_chunks() -> Result<(), RfbError> {
        let raw = b"hello ultravnc file transfer";
        assert_eq!(decode_file_packet_data(0, raw)?.as_ref(), raw);

        let mut comp = Compress::new(Compression::default(), true);
        let mut zbuf = vec![0u8; 256];
        let _ = comp.compress(raw, &mut zbuf, FlushCompress::Finish);
        let zlen = usize::try_from(comp.total_out()).unwrap_or(0);
        let inflated =
            decode_file_packet_data(u32::try_from(raw.len()).unwrap_or(0), &zbuf[..zlen])?;
        assert_eq!(inflated.as_ref(), raw);
        Ok(())
    }
}
