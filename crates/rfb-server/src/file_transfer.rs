//! Server-side `UltraVNC` `rfbFileTransfer (7)` engine.
//!
//! Handles directory listing, drives enumeration, streaming file downloads, atomic staged file
//! uploads (with strict size verification and `Drop` cleanup), directory creation, deletion,
//! and transfer cancellation. Every operation is gated on `principal.permissions.file_transfer`.

use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Component, PathBuf};
use std::time::UNIX_EPOCH;

use rfb_core::file_transfer::{
    decode_file_packet_data, decode_wire_string, encode_drives_list, encode_win32_find_data,
    extract_transfer_path,
};
use rfb_core::{
    FT_ERROR_SIZE, FT_PROTOCOL_VERSION_1, FileTransferOp, RemoteFileEntry, ServerMessage, ft_param,
};

use crate::error::ServerError;

/// Chunk size for server-to-client download packets (`64 KiB`).
const DOWNLOAD_CHUNK_BYTES: usize = 64 * 1024;

/// Maximum accepted single upload size (`512 MiB`, strictly below `u32::MAX`).
const MAX_UPLOAD_BYTES: u64 = 512 * 1024 * 1024;

/// Maximum directory entries returned in a single listing response.
const MAX_DIR_ENTRIES: usize = 10_000;

/// Maximum wire path length accepted from a viewer.
const MAX_PATH_BYTES: usize = 4096;

/// Which files viewers may reach if their role allows file transfer.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum SharedFiles {
    /// Everything the user of the server can open.
    #[default]
    All,
    /// Only this folder and what is in it.
    Folder(PathBuf),
    /// Nothing: file transfer is turned off.
    Off,
}

impl SharedFiles {
    /// Returns an error if the folder does not exist.
    pub fn check(&self) -> Result<(), ServerError> {
        match self {
            Self::Folder(folder) if !folder.is_dir() => Err(ServerError::Config(format!(
                "the shared folder {} does not exist",
                folder.display()
            ))),
            _ => Ok(()),
        }
    }
}

impl std::str::FromStr for SharedFiles {
    type Err = String;

    /// Reads `all`, `off` or the path of a folder.
    fn from_str(raw: &str) -> Result<Self, String> {
        match raw {
            "" => Err("expected all, off or a folder".to_owned()),
            "all" => Ok(Self::All),
            "off" => Ok(Self::Off),
            _ => Ok(Self::Folder(raw.into())),
        }
    }
}

#[derive(Debug)]
struct ActiveDownload {
    file: File,
    remaining: u64,
}

#[derive(Debug)]
struct ActiveUpload {
    file: File,
    temp_path: PathBuf,
    dest_path: PathBuf,
    expected_bytes: u64,
    received_bytes: u64,
}

/// Per-connection `UltraVNC` `rfbFileTransfer (7)` state machine.
#[derive(Debug)]
pub struct ServerFileTransfer {
    connection_id: u64,
    root: Option<PathBuf>,
    announced: bool,
    download: Option<ActiveDownload>,
    upload: Option<ActiveUpload>,
    temp_seq: u64,
}

impl ServerFileTransfer {
    /// Creates a new per-connection file transfer state.
    ///
    /// When `root` is `Some(dir)`, all paths are confined strictly inside `dir`. When `None`,
    /// the server exposes the host filesystem accessible to the server OS user.
    #[must_use]
    pub const fn new(connection_id: u64, root: Option<PathBuf>) -> Self {
        Self {
            connection_id,
            root,
            announced: false,
            download: None,
            upload: None,
            temp_seq: 0,
        }
    }

    /// Announces `rfbFileTransferAccess` once after the viewer advertises `FileTransfer (-320)`.
    pub fn announce(&mut self, allowed: bool) -> Option<ServerMessage> {
        if std::mem::replace(&mut self.announced, true) {
            return None;
        }
        Some(ServerMessage::FileTransfer {
            op: FileTransferOp::FileTransferAccess,
            param: u8::from(allowed),
            size: 0,
            payload: Vec::new(),
        })
    }

    /// Returns `true` while a download has more chunks (or EOF) to send.
    #[must_use]
    pub const fn has_active_download(&self) -> bool {
        self.download.is_some()
    }

    /// Produces the next `FilePacket` chunk or final `EndOfFile` for an active download.
    pub fn next_download_message(&mut self) -> Option<ServerMessage> {
        let dl = self.download.as_mut()?;
        if dl.remaining == 0 {
            self.download = None;
            return Some(ServerMessage::FileTransfer {
                op: FileTransferOp::EndOfFile,
                param: 0,
                size: 0,
                payload: Vec::new(),
            });
        }
        let want = usize::try_from(dl.remaining)
            .map_or(DOWNLOAD_CHUNK_BYTES, |r| r.min(DOWNLOAD_CHUNK_BYTES));
        let mut buf = vec![0u8; want];
        match dl.file.read(&mut buf) {
            Ok(0) => {
                // File shrank on disk while downloading: abort cleanly.
                self.download = None;
                Some(abort_msg("file changed while reading"))
            }
            Ok(n) => {
                buf.truncate(n);
                dl.remaining = dl.remaining.saturating_sub(n as u64);
                Some(ServerMessage::FileTransfer {
                    op: FileTransferOp::FilePacket,
                    param: 0,
                    size: 0,
                    payload: buf,
                })
            }
            Err(err) => {
                self.download = None;
                Some(abort_msg(&format!("read failed: {err}")))
            }
        }
    }

    /// Handles one incoming client `FileTransfer (7)` message and returns zero or more replies.
    pub fn handle_message(
        &mut self,
        op: FileTransferOp,
        param: u8,
        size: u32,
        payload: &[u8],
    ) -> Vec<ServerMessage> {
        match op {
            FileTransferOp::ProtocolVersion => vec![ServerMessage::FileTransfer {
                op: FileTransferOp::ProtocolVersion,
                param: FT_PROTOCOL_VERSION_1,
                size: 0,
                payload: Vec::new(),
            }],
            FileTransferOp::SessionEnd | FileTransferOp::AbortFileTransfer => {
                self.abort_all();
                Vec::new()
            }
            FileTransferOp::DirContentRequest => self.handle_dir_request(param, payload),
            FileTransferOp::FileTransferRequest => vec![self.handle_download_request(payload)],
            FileTransferOp::FileTransferOffer => vec![self.handle_upload_offer(size, payload)],
            FileTransferOp::FilePacket => self.handle_upload_packet(size, payload),
            FileTransferOp::EndOfFile => vec![self.handle_upload_eof()],
            FileTransferOp::Command => vec![self.handle_command(param, payload)],
            FileTransferOp::SessionStart
            | FileTransferOp::KeepAlive
            | FileTransferOp::DirPacket
            | FileTransferOp::FileHeader
            | FileTransferOp::FileAcceptHeader
            | FileTransferOp::CommandReturn
            | FileTransferOp::FileChecksums
            | FileTransferOp::FileTransferAccess => Vec::new(),
        }
    }

    fn abort_upload(&mut self) {
        if let Some(upload) = self.upload.take() {
            drop(upload.file);
            let _ = fs::remove_file(&upload.temp_path);
        }
    }

    fn abort_all(&mut self) {
        self.download = None;
        self.abort_upload();
    }

    fn handle_dir_request(&self, param: u8, payload: &[u8]) -> Vec<ServerMessage> {
        if param == ft_param::R_DRIVES_LIST {
            let drives = self.enumerate_roots();
            return vec![ServerMessage::FileTransfer {
                op: FileTransferOp::DirPacket,
                param: ft_param::A_DRIVES_LIST,
                size: 0,
                payload: encode_drives_list(&drives),
            }];
        }

        let raw_path = decode_trimmed_path(payload);
        // On Windows without a jail root, listing "/" or "" yields logical drive roots as folders.
        #[cfg(windows)]
        if self.root.is_none() && (raw_path.is_empty() || raw_path == "/") {
            let mut out = Vec::new();
            for drive in self.enumerate_roots() {
                let entry = RemoteFileEntry {
                    name: drive,
                    is_dir: true,
                    size: 0,
                    modified_unix: 0,
                };
                out.push(ServerMessage::FileTransfer {
                    op: FileTransferOp::DirPacket,
                    param: ft_param::A_DIRECTORY,
                    size: 0,
                    payload: encode_win32_find_data(&entry),
                });
            }
            out.push(end_of_dir_msg(true));
            return out;
        }

        let Ok(dir_path) = self.resolve_existing_path(&raw_path) else {
            return vec![end_of_dir_msg(false)];
        };
        let Ok(read_dir) = fs::read_dir(&dir_path) else {
            return vec![end_of_dir_msg(false)];
        };

        let mut out = Vec::new();
        let mut complete = true;
        for item in read_dir {
            let Ok(item) = item else {
                complete = false;
                continue;
            };
            if out.len() == MAX_DIR_ENTRIES {
                complete = false;
                break;
            }
            let name = item.file_name().to_string_lossy().into_owned();
            if name.is_empty() || name == "." || name == ".." {
                continue;
            }
            let Ok(meta) = item.metadata() else {
                complete = false;
                continue;
            };
            let is_dir = meta.is_dir();
            let size = if is_dir { 0 } else { meta.len() };
            let modified_unix = meta
                .modified()
                .ok()
                .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                .and_then(|d| i64::try_from(d.as_secs()).ok())
                .unwrap_or(0);
            let entry = RemoteFileEntry {
                name,
                is_dir,
                size,
                modified_unix,
            };
            out.push(ServerMessage::FileTransfer {
                op: FileTransferOp::DirPacket,
                param: ft_param::A_DIRECTORY,
                size: 0,
                payload: encode_win32_find_data(&entry),
            });
        }
        out.push(end_of_dir_msg(complete));
        out
    }

    fn handle_download_request(&mut self, payload: &[u8]) -> ServerMessage {
        self.download = None;
        let raw_path = decode_trimmed_path(payload);
        let path = match self.resolve_existing_path(&raw_path) {
            Ok(p) => p,
            Err(err) => return file_header_error(&err),
        };
        let meta = match fs::metadata(&path) {
            Ok(m) => m,
            Err(err) => return file_header_error(&format!("cannot access file: {err}")),
        };
        if !meta.is_file() {
            return file_header_error("only regular files can be downloaded");
        }
        let len = meta.len();
        let Ok(size_u32) = u32::try_from(len) else {
            return file_header_error("file exceeds 4 GiB protocol v1 limit");
        };
        if size_u32 == FT_ERROR_SIZE {
            return file_header_error("file exceeds 4 GiB protocol v1 limit");
        }
        let file = match File::open(&path) {
            Ok(f) => f,
            Err(err) => return file_header_error(&format!("cannot open file: {err}")),
        };
        self.download = Some(ActiveDownload {
            file,
            remaining: len,
        });
        ServerMessage::FileTransfer {
            op: FileTransferOp::FileHeader,
            param: 0,
            size: size_u32,
            payload: raw_path.into_bytes(),
        }
    }

    fn handle_upload_offer(&mut self, size: u32, payload: &[u8]) -> ServerMessage {
        self.abort_upload();
        if size == FT_ERROR_SIZE {
            return accept_header_error("invalid upload size");
        }
        let expected_bytes = u64::from(size);
        if expected_bytes > MAX_UPLOAD_BYTES {
            return accept_header_error("file exceeds server upload size limit");
        }
        let raw_path = extract_transfer_path(payload);
        let dest_path = match self.resolve_target_path(&raw_path) {
            Ok(p) => p,
            Err(err) => return accept_header_error(&err),
        };
        if let Ok(meta) = fs::symlink_metadata(&dest_path)
            && (meta.is_dir() || meta.file_type().is_symlink())
        {
            return accept_header_error("refusing to overwrite a directory or symbolic link");
        }
        let Some(parent) = dest_path.parent() else {
            return accept_header_error("destination has no parent directory");
        };
        self.temp_seq = self.temp_seq.wrapping_add(1);
        let temp_name = format!(
            ".rustvnc_upload_{}_{}_{}.tmp",
            std::process::id(),
            self.connection_id,
            self.temp_seq
        );
        let temp_path = parent.join(temp_name);
        let file = match OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&temp_path)
        {
            Ok(f) => f,
            Err(err) => return accept_header_error(&format!("cannot stage upload: {err}")),
        };
        self.upload = Some(ActiveUpload {
            file,
            temp_path,
            dest_path,
            expected_bytes,
            received_bytes: 0,
        });
        ServerMessage::FileTransfer {
            op: FileTransferOp::FileAcceptHeader,
            param: 0,
            size: 0,
            payload: Vec::new(),
        }
    }

    fn handle_upload_packet(&mut self, size: u32, payload: &[u8]) -> Vec<ServerMessage> {
        let Some(upload) = self.upload.as_mut() else {
            return vec![abort_msg("no active upload")];
        };
        let decoded = match decode_file_packet_data(size, payload) {
            Ok(bytes) => bytes,
            Err(err) => {
                self.abort_upload();
                return vec![abort_msg(&err.to_string())];
            }
        };
        let new_total = upload.received_bytes.saturating_add(decoded.len() as u64);
        if new_total > upload.expected_bytes {
            self.abort_upload();
            return vec![abort_msg("upload exceeded declared size")];
        }
        if let Err(err) = upload.file.write_all(&decoded) {
            self.abort_upload();
            return vec![abort_msg(&format!("write failed: {err}"))];
        }
        upload.received_bytes = new_total;
        Vec::new()
    }

    fn handle_upload_eof(&mut self) -> ServerMessage {
        let Some(mut upload) = self.upload.take() else {
            return abort_msg("no active upload");
        };
        if upload.received_bytes != upload.expected_bytes {
            drop(upload.file);
            let _ = fs::remove_file(&upload.temp_path);
            return abort_msg("upload size mismatch");
        }
        if let Err(err) = upload.file.flush().and_then(|()| upload.file.sync_all()) {
            drop(upload.file);
            let _ = fs::remove_file(&upload.temp_path);
            return abort_msg(&format!("failed to flush upload: {err}"));
        }
        drop(upload.file);

        if let Err(err) = fs::rename(&upload.temp_path, &upload.dest_path) {
            let _ = fs::remove_file(&upload.temp_path);
            return abort_msg(&format!("failed to commit upload: {err}"));
        }

        ServerMessage::FileTransfer {
            op: FileTransferOp::EndOfFile,
            param: 0,
            size: 0,
            payload: Vec::new(),
        }
    }

    fn handle_command(&self, param: u8, payload: &[u8]) -> ServerMessage {
        let raw_path = decode_trimmed_path(payload);
        let result: Result<(), String> = match param {
            ft_param::C_DIR_CREATE => self
                .resolve_target_path(&raw_path)
                .and_then(|p| fs::create_dir(&p).map_err(|e| e.to_string())),
            ft_param::C_DIR_DELETE => self.resolve_existing_path(&raw_path).and_then(|p| {
                if self.root.as_ref().is_some_and(|r| r == &p) {
                    return Err("cannot delete root directory".to_owned());
                }
                fs::remove_dir(&p).map_err(|e| e.to_string())
            }),
            ft_param::C_FILE_DELETE => self.resolve_existing_path(&raw_path).and_then(|p| {
                let meta = fs::symlink_metadata(&p).map_err(|e| e.to_string())?;
                if meta.is_dir() {
                    return Err("target is a directory".to_owned());
                }
                fs::remove_file(&p).map_err(|e| e.to_string())
            }),
            _ => Err(format!("unsupported command parameter {param}")),
        };
        match result {
            Ok(()) => ServerMessage::FileTransfer {
                op: FileTransferOp::CommandReturn,
                param,
                size: 0,
                payload: raw_path.into_bytes(),
            },
            Err(err) => ServerMessage::FileTransfer {
                op: FileTransferOp::CommandReturn,
                param,
                size: FT_ERROR_SIZE,
                payload: err.into_bytes(),
            },
        }
    }

    fn enumerate_roots(&self) -> Vec<String> {
        if self.root.is_some() {
            return vec!["/".to_owned()];
        }
        #[cfg(windows)]
        {
            let mut drives = Vec::new();
            for letter in b'A'..=b'Z' {
                let root = format!("{}:\\", char::from(letter));
                if std::path::Path::new(&root).exists() {
                    drives.push(root);
                }
            }
            if drives.is_empty() {
                drives.push("C:\\".to_owned());
            }
            drives
        }
        #[cfg(not(windows))]
        {
            vec!["/".to_owned()]
        }
    }

    fn resolve_existing_path(&self, raw: &str) -> Result<PathBuf, String> {
        let candidate = self.normalize_path(raw)?;
        let Some(ref jail) = self.root else {
            return Ok(candidate);
        };
        let canonical_jail = fs::canonicalize(jail).map_err(|e| e.to_string())?;
        let canonical = fs::canonicalize(&candidate).map_err(|e| e.to_string())?;
        if !canonical.starts_with(&canonical_jail) {
            return Err("path escapes file transfer root".to_owned());
        }
        Ok(canonical)
    }

    fn resolve_target_path(&self, raw: &str) -> Result<PathBuf, String> {
        let candidate = self.normalize_path(raw)?;
        let Some(ref jail) = self.root else {
            return Ok(candidate);
        };
        let canonical_jail = fs::canonicalize(jail).map_err(|e| e.to_string())?;
        let parent = candidate
            .parent()
            .ok_or_else(|| "invalid destination path".to_owned())?;
        let file_name = candidate
            .file_name()
            .ok_or_else(|| "missing destination filename".to_owned())?;
        let canonical_parent = fs::canonicalize(parent).map_err(|e| e.to_string())?;
        if !canonical_parent.starts_with(&canonical_jail) {
            return Err("path escapes file transfer root".to_owned());
        }
        Ok(canonical_parent.join(file_name))
    }

    fn normalize_path(&self, raw: &str) -> Result<PathBuf, String> {
        if raw.len() > MAX_PATH_BYTES || raw.contains('\0') {
            return Err("invalid path".to_owned());
        }
        if let Some(ref jail) = self.root {
            let trimmed = raw.trim_start_matches(['/', '\\']);
            let mut out = jail.clone();
            if !trimmed.is_empty() {
                for seg in trimmed.split(['/', '\\']) {
                    match seg {
                        "" | "." => {}
                        ".." => return Err("parent traversal '..' is not allowed".to_owned()),
                        other => out.push(other),
                    }
                }
            }
            return Ok(out);
        }

        let cleaned = normalize_host_path_str(raw);
        let path = PathBuf::from(&cleaned);
        if path.components().any(|c| matches!(c, Component::ParentDir)) {
            return Err("parent traversal '..' is not allowed".to_owned());
        }
        Ok(path)
    }
}

impl Drop for ServerFileTransfer {
    fn drop(&mut self) {
        self.abort_upload();
    }
}

fn decode_trimmed_path(payload: &[u8]) -> String {
    let slice = match payload.iter().position(|&b| b == 0) {
        Some(pos) => &payload[..pos],
        None => payload,
    };
    decode_wire_string(slice)
}

fn normalize_host_path_str(raw: &str) -> String {
    #[cfg(windows)]
    {
        // Accept both `C:\Users` and `/C:/Users` (when a viewer joins `/` with `C:\`).
        let s = raw.trim_start_matches('/');
        let b = s.as_bytes();
        if b.len() >= 2 && b[0].is_ascii_alphabetic() && b[1] == b':' {
            let normalized = s.replace('/', "\\");
            if normalized.len() == 2 {
                return format!("{normalized}\\");
            }
            return normalized;
        }
        if raw.is_empty() || raw == "/" {
            return "C:\\".to_owned();
        }
        raw.replace('/', "\\")
    }
    #[cfg(not(windows))]
    {
        if raw.is_empty() {
            "/".to_owned()
        } else {
            raw.replace('\\', "/")
        }
    }
}

/// Ends a listing. `size` tells our own viewer that entries are missing; others ignore it.
const fn end_of_dir_msg(complete: bool) -> ServerMessage {
    ServerMessage::FileTransfer {
        op: FileTransferOp::DirPacket,
        param: ft_param::A_DIRECTORY,
        size: if complete { 0 } else { FT_ERROR_SIZE },
        payload: Vec::new(),
    }
}

fn file_header_error(msg: &str) -> ServerMessage {
    ServerMessage::FileTransfer {
        op: FileTransferOp::FileHeader,
        param: 0,
        size: FT_ERROR_SIZE,
        payload: msg.as_bytes().to_vec(),
    }
}

fn accept_header_error(msg: &str) -> ServerMessage {
    ServerMessage::FileTransfer {
        op: FileTransferOp::FileAcceptHeader,
        param: 0,
        size: FT_ERROR_SIZE,
        payload: msg.as_bytes().to_vec(),
    }
}

fn abort_msg(msg: &str) -> ServerMessage {
    ServerMessage::FileTransfer {
        op: FileTransferOp::AbortFileTransfer,
        param: 0,
        size: 0,
        payload: msg.as_bytes().to_vec(),
    }
}

#[cfg(test)]
mod tests {
    use rfb_core::file_transfer::decode_win32_find_data;

    use super::*;

    #[test]
    #[allow(clippy::too_many_lines)]
    fn server_file_transfer_lists_uploads_downloads_mkdir_and_deletes_inside_root()
    -> std::io::Result<()> {
        let dir = tempfile::tempdir()?;
        fs::write(dir.path().join("hello.txt"), b"hello world")?;
        let mut ft = ServerFileTransfer::new(1, Some(dir.path().to_path_buf()));

        // List directory
        let replies = ft.handle_message(
            FileTransferOp::DirContentRequest,
            ft_param::R_DIR_CONTENT,
            0,
            b"/",
        );
        let names: Vec<String> = replies
            .iter()
            .filter_map(|m| match m {
                ServerMessage::FileTransfer {
                    op: FileTransferOp::DirPacket,
                    payload,
                    ..
                } => decode_win32_find_data(payload).map(|e| e.name),
                _ => None,
            })
            .collect();
        assert_eq!(names, vec!["hello.txt"]);

        // Mkdir
        let mk = ft.handle_message(FileTransferOp::Command, ft_param::C_DIR_CREATE, 0, b"/sub");
        assert!(matches!(
            mk.as_slice(),
            [ServerMessage::FileTransfer {
                op: FileTransferOp::CommandReturn,
                size: 0,
                ..
            }]
        ));
        assert!(dir.path().join("sub").is_dir());

        // Upload
        let data = vec![0xABu8; 70_000];
        let offer = ft.handle_message(
            FileTransferOp::FileTransferOffer,
            0,
            u32::try_from(data.len()).unwrap_or(0),
            b"/sub/up.bin",
        );
        assert!(matches!(
            offer.as_slice(),
            [ServerMessage::FileTransfer {
                op: FileTransferOp::FileAcceptHeader,
                size: 0,
                ..
            }]
        ));
        assert_eq!(
            ft.handle_message(FileTransferOp::FilePacket, 0, 0, &data[..35_000]),
            Vec::new()
        );
        assert_eq!(
            ft.handle_message(FileTransferOp::FilePacket, 0, 0, &data[35_000..]),
            Vec::new()
        );
        let eof = ft.handle_message(FileTransferOp::EndOfFile, 0, 0, &[]);
        assert!(matches!(
            eof.as_slice(),
            [ServerMessage::FileTransfer {
                op: FileTransferOp::EndOfFile,
                size: 0,
                ..
            }]
        ));
        assert_eq!(fs::read(dir.path().join("sub/up.bin"))?, data);

        // Download
        let hdr = ft.handle_message(FileTransferOp::FileTransferRequest, 0, 0, b"/sub/up.bin");
        assert!(matches!(
            hdr.as_slice(),
            [ServerMessage::FileTransfer {
                op: FileTransferOp::FileHeader,
                size: 70_000,
                ..
            }]
        ));
        let mut downloaded = Vec::new();
        while let Some(msg) = ft.next_download_message() {
            match msg {
                ServerMessage::FileTransfer {
                    op: FileTransferOp::FilePacket,
                    payload,
                    ..
                } => downloaded.extend_from_slice(&payload),
                ServerMessage::FileTransfer {
                    op: FileTransferOp::EndOfFile,
                    ..
                } => break,
                other => panic!("unexpected download message: {other:?}"),
            }
        }
        assert_eq!(downloaded, data);

        // Path traversal is rejected
        let bad = ft.handle_message(
            FileTransferOp::FileTransferRequest,
            0,
            0,
            b"/../outside.txt",
        );
        assert!(matches!(
            bad.as_slice(),
            [ServerMessage::FileTransfer {
                op: FileTransferOp::FileHeader,
                size: FT_ERROR_SIZE,
                ..
            }]
        ));

        // Delete file
        let del = ft.handle_message(
            FileTransferOp::Command,
            ft_param::C_FILE_DELETE,
            0,
            b"/sub/up.bin",
        );
        assert!(matches!(
            del.as_slice(),
            [ServerMessage::FileTransfer {
                op: FileTransferOp::CommandReturn,
                size: 0,
                ..
            }]
        ));
        assert!(!dir.path().join("sub/up.bin").exists());
        Ok(())
    }

    /// Whether the only reply is a refusal.
    fn refused(replies: &[ServerMessage]) -> bool {
        matches!(
            replies,
            [ServerMessage::FileTransfer {
                op: FileTransferOp::FileHeader
                    | FileTransferOp::FileAcceptHeader
                    | FileTransferOp::CommandReturn,
                size: FT_ERROR_SIZE,
                ..
            }]
        )
    }

    #[test]
    fn no_operation_leaves_the_shared_folder() -> std::io::Result<()> {
        let dir = tempfile::tempdir()?;
        let outside = dir.path().join("outside");
        let root = dir.path().join("root");
        fs::create_dir_all(root.join("sub"))?;
        fs::create_dir_all(outside.join("empty"))?;
        fs::write(outside.join("secret.txt"), "secret")?;
        #[cfg(unix)]
        std::os::unix::fs::symlink(&outside, root.join("link"))?;

        let mut ft = ServerFileTransfer::new(1, Some(root.clone()));
        let absolute = outside.to_string_lossy().into_owned();
        for folder in [
            "/../outside",
            "../outside",
            "/sub/../../outside",
            "\\..\\outside",
            "/sub\\..\\..\\outside",
            "/link",
            &absolute,
        ] {
            let list = ft.handle_message(
                FileTransferOp::DirContentRequest,
                ft_param::R_DIR_CONTENT,
                0,
                folder.as_bytes(),
            );
            assert_eq!(list, [end_of_dir_msg(false)], "list {folder}");

            let secret = format!("{folder}/secret.txt");
            let get =
                ft.handle_message(FileTransferOp::FileTransferRequest, 0, 0, secret.as_bytes());
            assert!(refused(&get), "download {secret}: {get:?}");
            assert!(!ft.has_active_download());

            for name in ["secret.txt", "new.txt"] {
                let path = format!("{folder}/{name}");
                let put =
                    ft.handle_message(FileTransferOp::FileTransferOffer, 0, 3, path.as_bytes());
                assert!(refused(&put), "upload {path}: {put:?}");
            }
            for (command, name) in [
                (ft_param::C_FILE_DELETE, "secret.txt"),
                (ft_param::C_DIR_DELETE, "empty"),
                (ft_param::C_DIR_CREATE, "new"),
            ] {
                let path = format!("{folder}/{name}");
                let reply = ft.handle_message(FileTransferOp::Command, command, 0, path.as_bytes());
                assert!(refused(&reply), "command {command} {path}: {reply:?}");
            }
        }

        assert_eq!(fs::read_to_string(outside.join("secret.txt"))?, "secret");
        let mut left: Vec<_> = fs::read_dir(&outside)?
            .flatten()
            .map(|entry| entry.file_name())
            .collect();
        left.sort();
        assert_eq!(left, ["empty", "secret.txt"]);
        Ok(())
    }

    #[test]
    fn parent_folders_are_refused_without_a_shared_folder_too() {
        let mut ft = ServerFileTransfer::new(1, None);
        for path in ["/tmp/../etc/passwd", "C:\\Users\\..\\Windows\\win.ini"] {
            let get = ft.handle_message(FileTransferOp::FileTransferRequest, 0, 0, path.as_bytes());
            assert!(refused(&get), "{path}: {get:?}");
        }
    }
}
