//! Dual-pane local <-> remote File Manager state & transfer queue (`FileTransfer 7` — P4.3.2).

use std::collections::HashMap;
use std::fs::{File, OpenOptions};
use std::io::{ErrorKind, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use rfb_client::SessionInput;
use rfb_core::{FileTransferOp, RemoteFileEntry};
use tokio::sync::mpsc::Sender;

/// Chunk size for file upload packets (`64 KiB`).
const UPLOAD_CHUNK_BYTES: usize = 64 * 1024;

/// Uploads stop queueing while this many session inputs are waiting, so that they neither
/// overflow the queue nor delay keyboard and pointer input.
const MAX_QUEUED_INPUTS: usize = 4;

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
    /// Every byte was sent; waiting for the server to confirm that the file is stored.
    AwaitingConfirmation,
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
    #[allow(dead_code)]
    pub local_path: PathBuf,
    /// Remote path.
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

/// Source of an upload that still has packets to send.
#[derive(Debug)]
struct UploadSource {
    file: File,
    begin_sent: bool,
}

impl TransferItem {
    /// Whether the transfer has not reached a final status yet.
    #[must_use]
    pub const fn is_unfinished(&self) -> bool {
        matches!(
            self.status,
            TransferStatus::Active | TransferStatus::Paused | TransferStatus::AwaitingConfirmation
        )
    }

    /// Fractional progress in `0.0..=1.0`.
    #[must_use]
    pub fn progress(&self) -> f32 {
        if self.total_bytes == 0 {
            return if matches!(
                self.status,
                TransferStatus::AwaitingConfirmation | TransferStatus::Completed
            ) {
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

/// A download that has been resolved to fixed remote and local paths but not started yet.
#[derive(Debug, Clone)]
pub struct PendingDownload {
    /// Filename to download.
    pub name: String,
    /// Destination on the local disk.
    pub local_path: PathBuf,
    remote_path: String,
    size: u64,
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
    /// Download waiting for the user to confirm replacing an existing local file.
    pub pending_overwrite: Option<PendingDownload>,
    next_transfer_id: u32,
    download_files: HashMap<u32, File>,
    upload_sources: HashMap<u32, UploadSource>,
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
            pending_overwrite: None,
            next_transfer_id: 1,
            download_files: HashMap::new(),
            upload_sources: HashMap::new(),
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

    /// Enqueues uploading a local file (also used by OS drag-and-drop).
    /// [`Self::pump_uploads`] sends its packets.
    pub fn enqueue_upload(&mut self, local_path: &Path) -> Result<(), String> {
        if !self.remote_supported {
            return Err("Remote VNC server does not support RFB File Transfer".to_owned());
        }
        if !self.enabled {
            return Err("File transfer is disabled by session policy".to_owned());
        }
        // Checked before opening because Windows cannot open a directory as a file.
        if local_path.is_dir() {
            return Err("Only regular files can be uploaded".to_owned());
        }
        let file = File::open(local_path).map_err(|e| e.to_string())?;
        let total_bytes = file.metadata().map_err(|e| e.to_string())?.len();
        let name = local_path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .ok_or_else(|| "invalid filename".to_owned())?;
        let remote_path = join_remote(&self.remote_dir, &name);
        let id = self.next_transfer_id;
        self.next_transfer_id = self.next_transfer_id.wrapping_add(1).max(1);

        self.upload_sources.insert(
            id,
            UploadSource {
                file,
                begin_sent: false,
            },
        );
        self.transfers.push(TransferItem {
            id,
            name,
            local_path: local_path.to_path_buf(),
            remote_path,
            direction: TransferDirection::Upload,
            bytes_done: 0,
            total_bytes,
            status: TransferStatus::Active,
        });
        Ok(())
    }

    /// Whether an upload still has packets to send.
    #[must_use]
    pub fn has_active_uploads(&self) -> bool {
        self.transfers
            .iter()
            .any(|t| t.direction == TransferDirection::Upload && t.status == TransferStatus::Active)
    }

    /// Queues packets of all active uploads on `tx` while it has room.
    ///
    /// Data is read only after a queue slot is reserved, so a full queue delays an upload
    /// instead of losing a part of it.
    pub fn pump_uploads(&mut self, tx: &Sender<SessionInput>) {
        let ids: Vec<u32> = self
            .transfers
            .iter()
            .filter(|t| t.status == TransferStatus::Active)
            .map(|t| t.id)
            .collect();
        loop {
            let mut idle = true;
            for &id in &ids {
                if tx.max_capacity() - tx.capacity() >= MAX_QUEUED_INPUTS {
                    return;
                }
                let Ok(slot) = tx.try_reserve() else {
                    return;
                };
                if let Some(packet) = self.next_upload_packet(id) {
                    slot.send(packet);
                    idle = false;
                }
            }
            if idle {
                return;
            }
        }
    }

    /// Builds the next packet of active upload `id`. The caller must deliver it.
    /// On a local error the upload fails and the packet tells the server to drop it.
    fn next_upload_packet(&mut self, id: u32) -> Option<SessionInput> {
        let item = self.transfers.iter_mut().find(|t| t.id == id)?;
        if item.status != TransferStatus::Active {
            return None;
        }
        let source = self.upload_sources.get_mut(&id)?;
        if !source.begin_sent {
            source.begin_sent = true;
            let mut payload = Vec::with_capacity(12 + item.remote_path.len());
            payload.extend_from_slice(&id.to_be_bytes());
            payload.extend_from_slice(&item.total_bytes.to_be_bytes());
            payload.extend_from_slice(item.remote_path.as_bytes());
            return Some(SessionInput::SendFileTransfer {
                op: FileTransferOp::UploadBegin,
                flags: 0,
                payload,
            });
        }

        let remaining = item.total_bytes - item.bytes_done;
        let len =
            usize::try_from(remaining).map_or(UPLOAD_CHUNK_BYTES, |r| r.min(UPLOAD_CHUNK_BYTES));
        let eof = len as u64 == remaining;
        let mut payload = Vec::with_capacity(13 + len);
        payload.extend_from_slice(&id.to_be_bytes());
        payload.extend_from_slice(&item.bytes_done.to_be_bytes());
        payload.push(u8::from(eof));
        payload.resize(13 + len, 0);
        let read = source.file.read_exact(&mut payload[13..]).and_then(|()| {
            // The announced size must still match, or the remote copy would be incomplete.
            if eof && source.file.metadata()?.len() != item.total_bytes {
                return Err(ErrorKind::UnexpectedEof.into());
            }
            Ok(())
        });
        if let Err(err) = read {
            let reason = if err.kind() == ErrorKind::UnexpectedEof {
                "the local file changed during the upload".to_owned()
            } else {
                err.to_string()
            };
            item.status = TransferStatus::Failed(reason);
            self.upload_sources.remove(&id);
            return Some(cancel_packet(id));
        }
        item.bytes_done += len as u64;
        if eof {
            item.status = TransferStatus::AwaitingConfirmation;
            self.upload_sources.remove(&id);
        }
        Some(SessionInput::SendFileTransfer {
            op: FileTransferOp::UploadData,
            flags: 0,
            payload,
        })
    }

    /// Marks every unfinished transfer as failed, e.g. because the session closed.
    pub fn fail_unfinished(&mut self, reason: &str) {
        for item in self.transfers.iter_mut().filter(|t| t.is_unfinished()) {
            item.status = TransferStatus::Failed(reason.to_owned());
        }
        self.upload_sources.clear();
        self.download_files.clear();
    }

    /// Enqueues downloading a remote file into `self.local_dir` and returns the `DownloadRequest`.
    /// Returns `None` and sets `self.pending_overwrite` when a local file has the same name.
    pub fn enqueue_download(
        &mut self,
        entry: &RemoteFileEntry,
    ) -> Result<Option<SessionInput>, String> {
        self.pending_overwrite = None;
        if entry.is_dir {
            return Err("Cannot download a directory directly".to_owned());
        }
        // The name comes from the server; it must not be able to leave `local_dir`.
        if !is_plain_file_name(&entry.name, cfg!(windows)) {
            return Err(format!(
                "Refusing to download: unsafe file name {:?}",
                entry.name
            ));
        }
        self.start_download(
            PendingDownload {
                name: entry.name.clone(),
                local_path: self.local_dir.join(&entry.name),
                remote_path: join_remote(&self.remote_dir, &entry.name),
                size: entry.size,
            },
            false,
        )
    }

    /// Starts the download in `self.pending_overwrite`, replacing the existing local file.
    pub fn confirm_overwrite(&mut self) -> Result<Option<SessionInput>, String> {
        match self.pending_overwrite.take() {
            Some(download) => self.start_download(download, true),
            None => Ok(None),
        }
    }

    fn start_download(
        &mut self,
        download: PendingDownload,
        overwrite: bool,
    ) -> Result<Option<SessionInput>, String> {
        if !self.remote_supported {
            return Err("Remote VNC server does not support RFB File Transfer".to_owned());
        }
        if !self.enabled {
            return Err("File transfer is disabled by session policy".to_owned());
        }
        let mut options = OpenOptions::new();
        options.write(true);
        if overwrite {
            options.create(true).truncate(true);
        } else {
            options.create_new(true);
        }
        let file = match options.open(&download.local_path) {
            Ok(file) => file,
            Err(e) if !overwrite && e.kind() == ErrorKind::AlreadyExists => {
                self.pending_overwrite = Some(download);
                return Ok(None);
            }
            Err(e) => return Err(format!("failed to open local file: {e}")),
        };
        let PendingDownload {
            name,
            local_path,
            remote_path,
            size,
        } = download;
        let id = self.next_transfer_id;
        self.next_transfer_id = self.next_transfer_id.wrapping_add(1).max(1);
        self.download_files.insert(id, file);

        self.transfers.push(TransferItem {
            id,
            name,
            local_path,
            remote_path: remote_path.clone(),
            direction: TransferDirection::Download,
            bytes_done: 0,
            total_bytes: size,
            status: TransferStatus::Active,
        });

        let mut payload = Vec::with_capacity(12 + remote_path.len());
        payload.extend_from_slice(&id.to_be_bytes());
        payload.extend_from_slice(&0u64.to_be_bytes()); // offset 0
        payload.extend_from_slice(remote_path.as_bytes());
        Ok(Some(SessionInput::SendFileTransfer {
            op: FileTransferOp::DownloadRequest,
            flags: 0,
            payload,
        }))
    }

    /// Cancels an active or paused transfer and returns a `CancelTransfer` packet.
    pub fn cancel_transfer(&mut self, id: u32) -> SessionInput {
        if let Some(item) = self.transfers.iter_mut().find(|t| t.id == id) {
            item.status = TransferStatus::Cancelled;
        }
        self.download_files.remove(&id);
        self.upload_sources.remove(&id);
        cancel_packet(id)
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
                if let Some(item) = self
                    .transfers
                    .iter_mut()
                    .find(|t| t.id == id && t.is_unfinished())
                {
                    if !ok {
                        item.status = TransferStatus::Failed(msg.clone());
                        self.upload_sources.remove(&id);
                        self.download_files.remove(&id);
                    } else if item.status == TransferStatus::AwaitingConfirmation {
                        item.status = TransferStatus::Completed;
                    }
                }
                if !msg.is_empty() {
                    self.status_message = Some(msg);
                }
            }
            _ => {}
        }
    }
}

fn cancel_packet(id: u32) -> SessionInput {
    SessionInput::SendFileTransfer {
        op: FileTransferOp::CancelTransfer,
        flags: 0,
        payload: id.to_be_bytes().to_vec(),
    }
}

/// Returns `true` when `name` is a single file name that stays inside the directory it is joined to.
/// `windows` also rejects drive prefixes, alternate data streams and reserved device names.
fn is_plain_file_name(name: &str, windows: bool) -> bool {
    if matches!(name, "" | "." | "..") || name.contains(|c: char| c == '/' || c.is_control()) {
        return false;
    }
    if !windows {
        return true;
    }
    if name.contains(['\\', ':', '<', '>', '"', '|', '?', '*']) || name.ends_with(['.', ' ']) {
        return false;
    }
    let stem = name.split('.').next().unwrap_or(name).trim_end();
    let stem = stem.to_ascii_uppercase();
    let numbered_device = stem
        .strip_prefix("COM")
        .or_else(|| stem.strip_prefix("LPT"))
        .is_some_and(|n| {
            let mut chars = n.chars();
            matches!(chars.next(), Some('0'..='9' | '¹' | '²' | '³')) && chars.next().is_none()
        });
    !numbered_device
        && !matches!(
            stem.as_str(),
            "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$"
        )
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

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(name: &str) -> RemoteFileEntry {
        RemoteFileEntry {
            name: name.to_owned(),
            is_dir: false,
            size: 3,
            modified_unix: 0,
        }
    }

    #[test]
    fn only_plain_file_names_are_accepted() {
        for windows in [false, true] {
            for bad in ["", ".", "..", "../x", "/etc/passwd", "a/b", "a\0b", "a\nb"] {
                assert!(!is_plain_file_name(bad, windows), "{bad:?}");
            }
            for good in ["report.pdf", ".bashrc", "özet ğüş.txt", "a..b", "COM.txt"] {
                assert!(is_plain_file_name(good, windows), "{good:?}");
            }
        }
        for bad in [
            r"..\..\x",
            r"C:\x",
            "C:x",
            r"\\srv\share",
            "a.txt:ads",
            "x.",
            "x ",
            "nul",
            "NUL.txt",
            "com1.log",
            "COM¹",
            "lpt9",
            "CON .txt",
        ] {
            assert!(!is_plain_file_name(bad, true), "{bad:?}");
        }
        assert!(is_plain_file_name("a:b", false));
    }

    fn upload_manager(name: &str, content: &[u8]) -> std::io::Result<(FileManagerState, PathBuf)> {
        let path = std::env::temp_dir().join(format!("rustvnc-up-{}-{name}", std::process::id()));
        std::fs::write(&path, content)?;
        let fm = FileManagerState {
            remote_supported: true,
            remote_dir: "/dst".to_owned(),
            ..FileManagerState::default()
        };
        Ok((fm, path))
    }

    fn reply(id: u32, ok: bool) -> Vec<u8> {
        [&id.to_be_bytes()[..], &[u8::from(ok)], b"note"].concat()
    }

    #[test]
    fn uploads_survive_a_full_queue_and_wait_for_confirmation() -> std::io::Result<()> {
        // Three full chunks and a partial one.
        let content: Vec<u8> = (0..UPLOAD_CHUNK_BYTES * 3 + 77)
            .map(|i| u8::try_from(i % 251).unwrap_or(0))
            .collect();
        let (mut fm, path) = upload_manager("queue.bin", &content)?;
        assert_eq!(fm.enqueue_upload(&path), Ok(()));
        assert!(fm.has_active_uploads());

        // The queue is smaller than the upload and already holds user input.
        let (tx, mut rx) = tokio::sync::mpsc::channel(2);
        assert!(tx.try_send(SessionInput::RequestFullRefresh).is_ok());
        let mut received = Vec::new();
        let mut begins = 0;
        for _ in 0..20 {
            fm.pump_uploads(&tx);
            fm.pump_uploads(&tx);
            // The network takes a single packet per round.
            match rx.try_recv() {
                Ok(SessionInput::SendFileTransfer { op, payload, .. }) => {
                    assert_eq!(payload[..4], 1u32.to_be_bytes());
                    if op == FileTransferOp::UploadBegin {
                        begins += 1;
                        assert_eq!(received, [0u8; 0]);
                        assert_eq!(payload[4..12], (content.len() as u64).to_be_bytes());
                        assert_eq!(
                            &payload[12..],
                            format!("/dst/{}", fm.transfers[0].name).as_bytes()
                        );
                    } else {
                        assert_eq!(op, FileTransferOp::UploadData);
                        assert_eq!(payload[4..12], (received.len() as u64).to_be_bytes());
                        received.extend_from_slice(&payload[13..]);
                        assert_eq!(payload[12] != 0, received.len() == content.len());
                    }
                }
                Ok(_) => assert_eq!(received, [0u8; 0]),
                Err(_) => break,
            }
        }
        assert_eq!(begins, 1);
        assert!(received == content, "the upload must arrive complete");
        assert_eq!(fm.transfers[0].status, TransferStatus::AwaitingConfirmation);
        assert!(!fm.has_active_uploads());

        fm.on_server_packet(FileTransferOp::StatusReply, &reply(1, true));
        assert_eq!(fm.transfers[0].status, TransferStatus::Completed);
        // A closing session does not touch finished transfers.
        fm.fail_unfinished("closed");
        assert_eq!(fm.transfers[0].status, TransferStatus::Completed);
        std::fs::remove_file(path)
    }

    #[test]
    fn uploads_leave_queue_room_for_user_input() -> std::io::Result<()> {
        let (mut fm, path) = upload_manager("room.bin", &vec![1; UPLOAD_CHUNK_BYTES * 20])?;
        assert_eq!(fm.enqueue_upload(&path), Ok(()));
        let (tx, _rx) = tokio::sync::mpsc::channel(256);
        for _ in 0..10 {
            fm.pump_uploads(&tx);
        }
        assert_eq!(tx.max_capacity() - tx.capacity(), MAX_QUEUED_INPUTS);
        assert!(fm.has_active_uploads());

        fm.fail_unfinished("closed");
        assert_eq!(
            fm.transfers[0].status,
            TransferStatus::Failed("closed".to_owned())
        );
        std::fs::remove_file(path)
    }

    #[test]
    fn changed_or_rejected_uploads_are_not_reported_as_done() -> std::io::Result<()> {
        // The file shrinks (0 bytes) or grows (more than announced) after it was queued.
        for new_len in [0, UPLOAD_CHUNK_BYTES + 5] {
            let (mut fm, path) = upload_manager("changed.bin", &[1; 100])?;
            assert_eq!(fm.enqueue_upload(&path), Ok(()));
            std::fs::write(&path, vec![2; new_len])?;
            let (tx, mut rx) = tokio::sync::mpsc::channel(8);
            fm.pump_uploads(&tx);
            assert!(matches!(fm.transfers[0].status, TransferStatus::Failed(_)));
            let mut ops = Vec::new();
            while let Ok(SessionInput::SendFileTransfer { op, .. }) = rx.try_recv() {
                ops.push(op);
            }
            assert_eq!(
                ops,
                [FileTransferOp::UploadBegin, FileTransferOp::CancelTransfer]
            );
            std::fs::remove_file(path)?;
        }

        // An empty file is a valid upload, and the server may still refuse it.
        let (mut fm, path) = upload_manager("empty.bin", &[])?;
        assert_eq!(fm.enqueue_upload(&path), Ok(()));
        let (tx, _rx) = tokio::sync::mpsc::channel(8);
        fm.pump_uploads(&tx);
        assert_eq!(fm.transfers[0].status, TransferStatus::AwaitingConfirmation);
        fm.on_server_packet(FileTransferOp::StatusReply, &reply(1, false));
        assert_eq!(
            fm.transfers[0].status,
            TransferStatus::Failed("note".to_owned())
        );
        std::fs::remove_file(path)
    }

    #[test]
    fn download_stays_in_local_dir_and_asks_before_overwriting() {
        let root = std::env::temp_dir().join(format!("rustvnc-fm-{}", std::process::id()));
        let dir = root.join("downloads");
        assert!(std::fs::create_dir_all(&dir).is_ok());
        assert!(std::fs::write(root.join("outside.txt"), "keep").is_ok());
        assert!(std::fs::write(dir.join("a.txt"), "old").is_ok());
        let mut fm = FileManagerState {
            remote_supported: true,
            local_dir: dir.clone(),
            ..FileManagerState::default()
        };

        assert!(fm.enqueue_download(&entry("../outside.txt")).is_err());
        assert!(fm.transfers.is_empty());
        assert_eq!(
            std::fs::read_to_string(root.join("outside.txt")).ok(),
            Some("keep".to_owned())
        );

        assert!(matches!(fm.enqueue_download(&entry("a.txt")), Ok(None)));
        assert!(fm.pending_overwrite.is_some() && fm.transfers.is_empty());
        assert_eq!(
            std::fs::read_to_string(dir.join("a.txt")).ok(),
            Some("old".to_owned())
        );

        // Navigating away must not redirect the confirmed download.
        fm.local_dir.clone_from(&root);
        fm.remote_dir = "/elsewhere".to_owned();
        assert!(matches!(fm.confirm_overwrite(), Ok(Some(_))));
        assert_eq!(fm.transfers[0].local_path, dir.join("a.txt"));
        assert_eq!(fm.transfers[0].remote_path, "/a.txt");
        assert_eq!(
            std::fs::read_to_string(dir.join("a.txt")).ok(),
            Some(String::new())
        );
        assert!(matches!(fm.confirm_overwrite(), Ok(None)));

        fm.local_dir.clone_from(&dir);
        assert!(matches!(
            fm.enqueue_download(&entry("new.txt")),
            Ok(Some(_))
        ));
        assert!(dir.join("new.txt").is_file());

        drop(fm);
        let _ = std::fs::remove_dir_all(&root);
    }
}
