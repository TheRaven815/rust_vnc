//! Dual-pane local <-> remote File Manager state & transfer queue (`FileTransfer 7` — P4.3.2).

use std::collections::HashMap;
use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use rfb_client::SessionInput;
use rfb_core::{FileTransferOp, RemoteFileEntry};

/// Chunk size for file upload packets (`64 KiB`).
const UPLOAD_CHUNK_BYTES: usize = 64 * 1024;

/// Local directory entry displayed in the left pane of the File Manager.
#[derive(Debug, Clone)]
pub struct LocalFileEntry {
    /// Filename.
    pub name: String,
    /// Full path on local disk.
    pub path: PathBuf,
    /// `true` if directory.
    pub is_dir: bool,
    /// Size in bytes.
    pub size: u64,
}

/// Direction of an active or completed file transfer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransferDirection {
    /// Local -> Remote upload.
    Upload,
    /// Remote -> Local download.
    Download,
}

/// Current lifecycle status of a queued transfer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TransferStatus {
    /// Actively transferring chunks.
    Active,
    /// Temporarily paused by user.
    Paused,
    /// Finished successfully.
    Completed,
    /// Cancelled by user.
    Cancelled,
    /// Failed with an error message.
    Failed(String),
}

/// One entry in the File Manager transfer progress queue.
#[derive(Debug, Clone)]
pub struct TransferItem {
    /// Unique transfer ID.
    pub id: u32,
    /// Filename being transferred.
    pub name: String,
    /// Local filesystem path.
    pub local_path: PathBuf,
    /// Remote path.
    #[allow(dead_code)]
    pub remote_path: String,
    /// Direction (`Upload` / `Download`).
    pub direction: TransferDirection,
    /// Bytes transferred so far.
    pub bytes_done: u64,
    /// Total file size in bytes (`0` if unknown until server replies).
    pub total_bytes: u64,
    /// Current status.
    pub status: TransferStatus,
}

impl TransferItem {
    /// Fractional progress in `0.0..=1.0`.
    #[must_use]
    pub fn progress(&self) -> f32 {
        if self.total_bytes == 0 {
            return if self.status == TransferStatus::Completed {
                1.0
            } else {
                0.0
            };
        }
        #[allow(clippy::cast_precision_loss)]
        let ratio = (self.bytes_done as f64 / self.total_bytes as f64).clamp(0.0, 1.0);
        #[allow(clippy::cast_possible_truncation)]
        {
            ratio as f32
        }
    }
}

/// Dual-pane File Manager state attached to an active VNC session.
#[derive(Debug)]
pub struct FileManagerState {
    /// Whether the File Manager drawer/window is currently open.
    pub open: bool,
    /// Security permission gate (`AllowFileTransfer`).
    pub enabled: bool,
    /// Whether the connected VNC server has negotiated `FileTransfer (-320 / 7)`.
    pub remote_supported: bool,
    /// Current local directory path.
    pub local_dir: PathBuf,
    /// Cached local directory entries.
    pub local_entries: Vec<LocalFileEntry>,
    /// Selected local filename.
    pub selected_local: Option<PathBuf>,
    /// Current remote directory path.
    pub remote_dir: String,
    /// Cached remote directory entries.
    pub remote_entries: Vec<RemoteFileEntry>,
    /// Selected remote entry name.
    pub selected_remote: Option<String>,
    /// Text input for creating a new remote folder.
    pub new_folder_name: String,
    /// Status banner message.
    pub status_message: Option<String>,
    /// Transfer progress queue.
    pub transfers: Vec<TransferItem>,
    next_transfer_id: u32,
    download_files: HashMap<u32, File>,
}

impl Default for FileManagerState {
    fn default() -> Self {
        let local_dir = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
        let mut s = Self {
            open: false,
            enabled: true,
            remote_supported: false,
            local_dir,
            local_entries: Vec::new(),
            selected_local: None,
            remote_dir: "/".to_owned(),
            remote_entries: Vec::new(),
            selected_remote: None,
            new_folder_name: String::new(),
            status_message: None,
            transfers: Vec::new(),
            next_transfer_id: 1,
            download_files: HashMap::new(),
        };
        s.refresh_local();
        s
    }
}

impl FileManagerState {
    /// Reloads the local filesystem pane from `self.local_dir`.
    pub fn refresh_local(&mut self) {
        let mut entries = Vec::new();
        if let Ok(rd) = std::fs::read_dir(&self.local_dir) {
            for item in rd.flatten() {
                let path = item.path();
                let name = item.file_name().to_string_lossy().into_owned();
                let meta = item.metadata().ok();
                let is_dir = meta.as_ref().is_some_and(std::fs::Metadata::is_dir);
                let size = meta.map_or(0, |m| m.len());
                entries.push(LocalFileEntry {
                    name,
                    path,
                    is_dir,
                    size,
                });
            }
        }
        entries.sort_by(|a, b| {
            b.is_dir.cmp(&a.is_dir).then_with(|| {
                a.name
                    .to_ascii_lowercase()
                    .cmp(&b.name.to_ascii_lowercase())
            })
        });
        self.local_entries = entries;
    }

    /// Builds a `ListDirRequest` packet for `self.remote_dir`.
    #[must_use]
    pub fn build_list_remote(&self) -> SessionInput {
        SessionInput::SendFileTransfer {
            op: FileTransferOp::ListDirRequest,
            flags: 0,
            payload: self.remote_dir.as_bytes().to_vec(),
        }
    }

    /// Enqueues uploading a local file (also used by OS drag-and-drop) and returns the initial
    /// `UploadBegin` + chunk `SessionInput`s to transmit.
    pub fn enqueue_upload(&mut self, local_path: &Path) -> Result<Vec<SessionInput>, String> {
        if !self.remote_supported {
            return Err("Remote VNC server does not support RFB File Transfer".to_owned());
        }
        if !self.enabled {
            return Err("File transfer is disabled by session policy".to_owned());
        }
        let meta = std::fs::metadata(local_path).map_err(|e| e.to_string())?;
        if meta.is_dir() {
            return Err("Only regular files can be uploaded".to_owned());
        }
        let name = local_path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .ok_or_else(|| "invalid filename".to_owned())?;
        let remote_path = join_remote(&self.remote_dir, &name);
        let id = self.next_transfer_id;
        self.next_transfer_id = self.next_transfer_id.wrapping_add(1).max(1);

        let total_bytes = meta.len();
        self.transfers.push(TransferItem {
            id,
            name,
            local_path: local_path.to_path_buf(),
            remote_path: remote_path.clone(),
            direction: TransferDirection::Upload,
            bytes_done: 0,
            total_bytes,
            status: TransferStatus::Active,
        });

        let mut packets = Vec::new();
        let mut begin_payload = Vec::with_capacity(12 + remote_path.len());
        begin_payload.extend_from_slice(&id.to_be_bytes());
        begin_payload.extend_from_slice(&total_bytes.to_be_bytes());
        begin_payload.extend_from_slice(remote_path.as_bytes());
        packets.push(SessionInput::SendFileTransfer {
            op: FileTransferOp::UploadBegin,
            flags: 0,
            payload: begin_payload,
        });

        if let Some(chunk_pkt) = self.pump_upload_chunk(id)? {
            packets.push(chunk_pkt);
        }
        Ok(packets)
    }

    /// Reads the next chunk for active upload `id` (supports pause/resume/cancel).
    pub fn pump_upload_chunk(&mut self, id: u32) -> Result<Option<SessionInput>, String> {
        let Some(item) = self.transfers.iter_mut().find(|t| t.id == id) else {
            return Ok(None);
        };
        if item.direction != TransferDirection::Upload || item.status != TransferStatus::Active {
            return Ok(None);
        }

        let mut file = File::open(&item.local_path).map_err(|e| e.to_string())?;
        file.seek(SeekFrom::Start(item.bytes_done))
            .map_err(|e| e.to_string())?;
        let mut buf = vec![0u8; UPLOAD_CHUNK_BYTES];
        let n = file.read(&mut buf).map_err(|e| e.to_string())?;
        buf.truncate(n);

        let offset = item.bytes_done;
        item.bytes_done = item.bytes_done.saturating_add(n as u64);
        let eof = item.bytes_done >= item.total_bytes || n == 0;
        if eof {
            item.status = TransferStatus::Completed;
        }

        let mut payload = Vec::with_capacity(13 + buf.len());
        payload.extend_from_slice(&id.to_be_bytes());
        payload.extend_from_slice(&offset.to_be_bytes());
        payload.push(u8::from(eof));
        payload.extend_from_slice(&buf);
        Ok(Some(SessionInput::SendFileTransfer {
            op: FileTransferOp::UploadData,
            flags: 0,
            payload,
        }))
    }

    /// Enqueues downloading a remote file into `self.local_dir` and returns the `DownloadRequest`.
    pub fn enqueue_download(&mut self, entry: &RemoteFileEntry) -> Result<SessionInput, String> {
        if !self.remote_supported {
            return Err("Remote VNC server does not support RFB File Transfer".to_owned());
        }
        if !self.enabled {
            return Err("File transfer is disabled by session policy".to_owned());
        }
        if entry.is_dir {
            return Err("Cannot download a directory directly".to_owned());
        }
        let remote_path = join_remote(&self.remote_dir, &entry.name);
        let local_path = self.local_dir.join(&entry.name);
        let id = self.next_transfer_id;
        self.next_transfer_id = self.next_transfer_id.wrapping_add(1).max(1);

        let file = OpenOptions::new()
            .create(true)
            .truncate(true)
            .write(true)
            .open(&local_path)
            .map_err(|e| format!("failed to open local file: {e}"))?;
        self.download_files.insert(id, file);

        self.transfers.push(TransferItem {
            id,
            name: entry.name.clone(),
            local_path,
            remote_path: remote_path.clone(),
            direction: TransferDirection::Download,
            bytes_done: 0,
            total_bytes: entry.size,
            status: TransferStatus::Active,
        });

        let mut payload = Vec::with_capacity(12 + remote_path.len());
        payload.extend_from_slice(&id.to_be_bytes());
        payload.extend_from_slice(&0u64.to_be_bytes()); // offset 0
        payload.extend_from_slice(remote_path.as_bytes());
        Ok(SessionInput::SendFileTransfer {
            op: FileTransferOp::DownloadRequest,
            flags: 0,
            payload,
        })
    }

    /// Cancels an active or paused transfer and returns a `CancelTransfer` packet.
    pub fn cancel_transfer(&mut self, id: u32) -> SessionInput {
        if let Some(item) = self.transfers.iter_mut().find(|t| t.id == id) {
            item.status = TransferStatus::Cancelled;
        }
        self.download_files.remove(&id);
        SessionInput::SendFileTransfer {
            op: FileTransferOp::CancelTransfer,
            flags: 0,
            payload: id.to_be_bytes().to_vec(),
        }
    }

    /// Processes an incoming server `FileTransfer (7)` packet.
    pub fn on_server_packet(&mut self, op: FileTransferOp, payload: &[u8]) {
        match op {
            FileTransferOp::ListDirResponse => match RemoteFileEntry::decode_list(payload) {
                Ok(mut list) => {
                    list.sort_by(|a, b| {
                        b.is_dir.cmp(&a.is_dir).then_with(|| {
                            a.name
                                .to_ascii_lowercase()
                                .cmp(&b.name.to_ascii_lowercase())
                        })
                    });
                    self.remote_entries = list;
                    self.status_message = None;
                }
                Err(err) => {
                    self.status_message = Some(format!("List decode error: {err}"));
                }
            },
            FileTransferOp::DownloadData if payload.len() >= 13 => {
                let id = u32::from_be_bytes([payload[0], payload[1], payload[2], payload[3]]);
                let offset = u64::from_be_bytes([
                    payload[4],
                    payload[5],
                    payload[6],
                    payload[7],
                    payload[8],
                    payload[9],
                    payload[10],
                    payload[11],
                ]);
                let eof = payload[12] != 0;
                let data = &payload[13..];
                if let Some(file) = self.download_files.get_mut(&id) {
                    let write_res = file
                        .seek(SeekFrom::Start(offset))
                        .and_then(|_| file.write_all(data));
                    if let Some(item) = self.transfers.iter_mut().find(|t| t.id == id) {
                        match write_res {
                            Ok(()) => {
                                item.bytes_done = offset.saturating_add(data.len() as u64);
                                if eof {
                                    item.status = TransferStatus::Completed;
                                    self.download_files.remove(&id);
                                    self.refresh_local();
                                }
                            }
                            Err(err) => {
                                item.status = TransferStatus::Failed(err.to_string());
                                self.download_files.remove(&id);
                            }
                        }
                    }
                }
            }
            FileTransferOp::StatusReply if payload.len() >= 5 => {
                let id = u32::from_be_bytes([payload[0], payload[1], payload[2], payload[3]]);
                let ok = payload[4] != 0;
                let msg = String::from_utf8_lossy(&payload[5..]).into_owned();
                if !ok && let Some(item) = self.transfers.iter_mut().find(|t| t.id == id) {
                    item.status = TransferStatus::Failed(msg.clone());
                }
                if !msg.is_empty() {
                    self.status_message = Some(msg);
                }
            }
            _ => {}
        }
    }
}

/// Joins a remote UNIX/POSIX-style directory path and filename cleanly.
#[must_use]
pub fn join_remote(dir: &str, name: &str) -> String {
    let trimmed = dir.trim_end_matches('/');
    if trimmed.is_empty() {
        format!("/{name}")
    } else {
        format!("{trimmed}/{name}")
    }
}

/// Computes parent directory for a remote path.
#[must_use]
pub fn parent_remote(dir: &str) -> String {
    let trimmed = dir.trim_end_matches('/');
    match trimmed.rfind('/') {
        Some(0) | None => "/".to_owned(),
        Some(idx) => trimmed[..idx].to_owned(),
    }
}
