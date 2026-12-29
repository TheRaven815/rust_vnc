//! Dual-pane local <-> remote File Manager state & transfer queue speaking the standard
//! `UltraVNC` `rfbFileTransfer (7)` wire protocol (`P4.3.2`).

use std::collections::HashMap;
use std::fs::{File, OpenOptions};
use std::io::{ErrorKind, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use rfb_client::{QueueSender, SessionInput};
use rfb_core::file_transfer::{
    decode_drives_list, decode_file_packet_data, decode_win32_find_data, decode_wire_string,
};
use rfb_core::{FT_ERROR_SIZE, FileTransferOp, RemoteFileEntry, ft_param};

/// Chunk size for file upload packets (`64 KiB`).
const UPLOAD_CHUNK_BYTES: usize = 64 * 1024;

/// Uploads stop queueing while this many session inputs are waiting, so that they neither fill
/// the memory nor delay keyboard and pointer input.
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
    /// Actively transferring chunks (or waiting for wire turn / server accept).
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum UploadStage {
    /// Waiting to send `rfbFileTransferOffer`.
    PendingOffer,
    /// `rfbFileTransferOffer` sent; waiting for `rfbFileAcceptHeader`.
    AwaitingAccept,
    /// Accepted by server; streaming `rfbFilePacket` chunks.
    Streaming,
}

/// Source of an upload that still has packets to send.
#[derive(Debug)]
struct UploadSource {
    file: File,
    stage: UploadStage,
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
#[allow(clippy::struct_excessive_bools)]
pub struct FileManagerState {
    /// Whether the File Manager drawer/window is currently open.
    pub open: bool,
    /// Security permission gate (`AllowFileTransfer`).
    pub enabled: bool,
    /// Whether the connected VNC server supports `UltraVNC` `rfbFileTransfer (7)`.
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
    active_upload_id: Option<u32>,
    active_download_id: Option<u32>,
    download_files: HashMap<u32, File>,
    upload_sources: HashMap<u32, UploadSource>,
    listing_buffer: Vec<RemoteFileEntry>,
    listing_in_progress: bool,
    needs_remote_refresh: bool,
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
            active_upload_id: None,
            active_download_id: None,
            download_files: HashMap::new(),
            upload_sources: HashMap::new(),
            listing_buffer: Vec::new(),
            listing_in_progress: false,
            needs_remote_refresh: false,
        };
        s.refresh_local();
        s
    }
}

impl FileManagerState {
    /// Clears all remote session state and in-flight transfers (used on reconnect/redirect).
    pub fn reset_remote_session(&mut self) {
        self.open = false;
        self.remote_supported = false;
        self.remote_entries.clear();
        self.selected_remote = None;
        self.status_message = None;
        self.pending_overwrite = None;
        self.active_upload_id = None;
        self.active_download_id = None;
        self.download_files.clear();
        self.upload_sources.clear();
        self.listing_buffer.clear();
        self.listing_in_progress = false;
        self.needs_remote_refresh = false;
    }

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

    /// Builds an `UltraVNC` `rfbDirContentRequest` (`rfbRDirContent`) packet for `self.remote_dir`.
    #[must_use]
    pub fn build_list_remote(&mut self) -> SessionInput {
        self.listing_buffer.clear();
        self.listing_in_progress = true;
        SessionInput::SendFileTransfer {
            op: FileTransferOp::DirContentRequest,
            param: ft_param::R_DIR_CONTENT,
            size: 0,
            payload: self.remote_dir.as_bytes().to_vec(),
        }
    }

    /// Builds an `UltraVNC` `rfbCommand` (`rfbCDirCreate`) packet for creating a folder.
    #[must_use]
    pub fn build_mkdir(&self, folder_name: &str) -> SessionInput {
        let target = join_remote(&self.remote_dir, folder_name);
        SessionInput::SendFileTransfer {
            op: FileTransferOp::Command,
            param: ft_param::C_DIR_CREATE,
            size: 0,
            payload: target.into_bytes(),
        }
    }

    /// Builds an `UltraVNC` `rfbCommand` (`rfbCFileDelete` / `rfbCDirDelete`) packet.
    #[must_use]
    pub fn build_delete(&self, entry: &RemoteFileEntry) -> SessionInput {
        let target = join_remote(&self.remote_dir, &entry.name);
        let param = if entry.is_dir {
            ft_param::C_DIR_DELETE
        } else {
            ft_param::C_FILE_DELETE
        };
        SessionInput::SendFileTransfer {
            op: FileTransferOp::Command,
            param,
            size: 0,
            payload: target.into_bytes(),
        }
    }

    /// Returns a follow-up `DirContentRequest` if a remote mutation (mkdir/delete/upload) just
    /// completed and the UI pane should reload.
    pub fn take_pending_refresh(&mut self) -> Option<SessionInput> {
        if self.needs_remote_refresh && self.remote_supported {
            self.needs_remote_refresh = false;
            return Some(self.build_list_remote());
        }
        self.needs_remote_refresh = false;
        None
    }

    /// Enqueues uploading a local file (also used by OS drag-and-drop).
    /// [`Self::pump_uploads`] drives the `UltraVNC` offer -> accept -> chunks -> EOF handshake.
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
        if total_bytes >= u64::from(FT_ERROR_SIZE) {
            return Err("File exceeds 4 GiB UltraVNC v1 transfer limit".to_owned());
        }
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
                stage: UploadStage::PendingOffer,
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

    /// Whether an upload currently has packets ready to transmit.
    #[must_use]
    pub fn has_active_uploads(&self) -> bool {
        if let Some(id) = self.active_upload_id {
            let active = self
                .transfers
                .iter()
                .any(|t| t.id == id && t.status == TransferStatus::Active);
            let streaming = self
                .upload_sources
                .get(&id)
                .is_some_and(|s| s.stage == UploadStage::Streaming);
            return active && streaming;
        }
        self.transfers
            .iter()
            .any(|t| t.direction == TransferDirection::Upload && t.status == TransferStatus::Active)
    }

    /// Queues packets of the active upload on `tx` while the queue has room.
    ///
    /// `UltraVNC` `rfbFileTransfer` runs one upload on the wire at a time: we send
    /// `FileTransferOffer`, wait for `FileAcceptHeader`, stream `FilePacket` chunks, send
    /// `EndOfFile`, and wait for server `EndOfFile` confirmation before starting the next file.
    pub fn pump_uploads(&mut self, tx: &QueueSender<SessionInput>) {
        loop {
            if tx.is_closed() || tx.waiting() >= MAX_QUEUED_INPUTS {
                return;
            }
            if self.active_upload_id.is_none() {
                self.active_upload_id = self
                    .transfers
                    .iter()
                    .find(|t| {
                        t.direction == TransferDirection::Upload
                            && t.status == TransferStatus::Active
                            && self.upload_sources.contains_key(&t.id)
                    })
                    .map(|t| t.id);
            }
            let Some(id) = self.active_upload_id else {
                return;
            };
            let Some(packet) = self.next_upload_packet(id) else {
                return;
            };
            let _ = tx.send(packet);
        }
    }

    fn next_upload_packet(&mut self, id: u32) -> Option<SessionInput> {
        let item = self.transfers.iter_mut().find(|t| t.id == id)?;
        if item.status != TransferStatus::Active {
            return None;
        }
        let source = self.upload_sources.get_mut(&id)?;
        match source.stage {
            UploadStage::PendingOffer => {
                source.stage = UploadStage::AwaitingAccept;
                let size_u32 = u32::try_from(item.total_bytes).unwrap_or(0);
                Some(SessionInput::SendFileTransfer {
                    op: FileTransferOp::FileTransferOffer,
                    param: 0,
                    size: size_u32,
                    payload: item.remote_path.as_bytes().to_vec(),
                })
            }
            UploadStage::AwaitingAccept => None,
            UploadStage::Streaming => {
                let remaining = item.total_bytes.saturating_sub(item.bytes_done);
                if remaining == 0 {
                    // Verify file size did not change before sending EOF.
                    let actual_len = source.file.metadata().map(|m| m.len());
                    match actual_len {
                        Ok(len) if len == item.total_bytes => {
                            item.status = TransferStatus::AwaitingConfirmation;
                            self.upload_sources.remove(&id);
                            return Some(SessionInput::SendFileTransfer {
                                op: FileTransferOp::EndOfFile,
                                param: 0,
                                size: 0,
                                payload: Vec::new(),
                            });
                        }
                        Ok(_) => {
                            item.status = TransferStatus::Failed(
                                "the local file changed during the upload".to_owned(),
                            );
                            self.upload_sources.remove(&id);
                            self.active_upload_id = None;
                            return Some(abort_packet("local file changed"));
                        }
                        Err(err) => {
                            item.status = TransferStatus::Failed(err.to_string());
                            self.upload_sources.remove(&id);
                            self.active_upload_id = None;
                            return Some(abort_packet("local read error"));
                        }
                    }
                }

                let len = usize::try_from(remaining)
                    .map_or(UPLOAD_CHUNK_BYTES, |r| r.min(UPLOAD_CHUNK_BYTES));
                let mut payload = vec![0u8; len];
                if let Err(err) = source.file.read_exact(&mut payload) {
                    let reason = if err.kind() == ErrorKind::UnexpectedEof {
                        "the local file changed during the upload".to_owned()
                    } else {
                        err.to_string()
                    };
                    item.status = TransferStatus::Failed(reason);
                    self.upload_sources.remove(&id);
                    self.active_upload_id = None;
                    return Some(abort_packet("local file read failed"));
                }
                item.bytes_done = item.bytes_done.saturating_add(len as u64);
                Some(SessionInput::SendFileTransfer {
                    op: FileTransferOp::FilePacket,
                    param: 0,
                    size: 0,
                    payload,
                })
            }
        }
    }

    /// Marks every unfinished transfer as failed, e.g. because the session closed.
    pub fn fail_unfinished(&mut self, reason: &str) {
        for item in self.transfers.iter_mut().filter(|t| t.is_unfinished()) {
            item.status = TransferStatus::Failed(reason.to_owned());
        }
        self.active_upload_id = None;
        self.active_download_id = None;
        self.upload_sources.clear();
        self.download_files.clear();
        self.listing_buffer.clear();
        self.listing_in_progress = false;
    }

    /// Enqueues downloading a remote file into `self.local_dir` and returns the
    /// `FileTransferRequest`. Returns `None` and sets `self.pending_overwrite` when a local file
    /// with the same name already exists.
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
        if self.active_download_id.is_some() {
            return Err("Wait for the current download to finish".to_owned());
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
        self.active_download_id = Some(id);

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

        Ok(Some(SessionInput::SendFileTransfer {
            op: FileTransferOp::FileTransferRequest,
            param: 0,
            size: 0,
            payload: remote_path.into_bytes(),
        }))
    }

    /// Cancels an active or paused transfer and returns an `AbortFileTransfer` packet if it is
    /// currently on the wire.
    pub fn cancel_transfer(&mut self, id: u32) -> SessionInput {
        if let Some(item) = self.transfers.iter_mut().find(|t| t.id == id) {
            item.status = TransferStatus::Cancelled;
        }
        if self.active_upload_id == Some(id) {
            self.active_upload_id = None;
        }
        if self.active_download_id == Some(id) {
            self.active_download_id = None;
        }
        self.download_files.remove(&id);
        self.upload_sources.remove(&id);
        abort_packet("cancelled by user")
    }

    /// Processes an incoming server `UltraVNC` `rfbFileTransfer (7)` packet.
    #[allow(clippy::too_many_lines)]
    pub fn on_server_packet(&mut self, op: FileTransferOp, param: u8, size: u32, payload: &[u8]) {
        match op {
            FileTransferOp::FileTransferAccess => {
                self.remote_supported = param != 0;
            }
            FileTransferOp::DirPacket => {
                if param == ft_param::A_DRIVES_LIST {
                    self.remote_entries = decode_drives_list(payload);
                    self.listing_buffer.clear();
                    self.listing_in_progress = false;
                    self.status_message = None;
                    return;
                }
                if payload.is_empty() {
                    let mut list = std::mem::take(&mut self.listing_buffer);
                    sort_remote_entries(&mut list);
                    self.remote_entries = list;
                    self.listing_in_progress = false;
                    self.status_message = None;
                    return;
                }
                if let Some(entry) = decode_win32_find_data(payload) {
                    if !self.listing_in_progress {
                        self.listing_buffer.clear();
                        self.listing_in_progress = true;
                    }
                    self.listing_buffer.push(entry);
                }
            }
            FileTransferOp::FileHeader => {
                let Some(id) = self.active_download_id else {
                    return;
                };
                if size == FT_ERROR_SIZE {
                    let msg = decode_error_or(payload, "Remote server refused file download");
                    self.fail_download(id, msg);
                    return;
                }
                if let Some(item) = self.transfers.iter_mut().find(|t| t.id == id) {
                    item.total_bytes = u64::from(size);
                }
            }
            FileTransferOp::FilePacket => {
                let Some(id) = self.active_download_id else {
                    return;
                };
                let decoded = match decode_file_packet_data(size, payload) {
                    Ok(bytes) => bytes,
                    Err(err) => {
                        self.fail_download(id, err.to_string());
                        return;
                    }
                };
                if let Some(file) = self.download_files.get_mut(&id) {
                    if let Err(err) = file.write_all(&decoded) {
                        self.fail_download(id, err.to_string());
                        return;
                    }
                    if let Some(item) = self.transfers.iter_mut().find(|t| t.id == id) {
                        item.bytes_done = item.bytes_done.saturating_add(decoded.len() as u64);
                    }
                }
            }
            FileTransferOp::FileAcceptHeader => {
                let Some(id) = self.active_upload_id else {
                    return;
                };
                if size == FT_ERROR_SIZE {
                    let msg = decode_error_or(payload, "Remote server rejected file upload");
                    if let Some(item) = self.transfers.iter_mut().find(|t| t.id == id) {
                        item.status = TransferStatus::Failed(msg.clone());
                    }
                    self.upload_sources.remove(&id);
                    self.active_upload_id = None;
                    self.status_message = Some(msg);
                    return;
                }
                let resume_offset = u64::from(size);
                if let Some(source) = self.upload_sources.get_mut(&id) {
                    if resume_offset > 0
                        && let Err(err) = source.file.seek(SeekFrom::Start(resume_offset))
                    {
                        if let Some(item) = self.transfers.iter_mut().find(|t| t.id == id) {
                            item.status = TransferStatus::Failed(err.to_string());
                        }
                        self.upload_sources.remove(&id);
                        self.active_upload_id = None;
                        return;
                    }
                    source.stage = UploadStage::Streaming;
                    if let Some(item) = self.transfers.iter_mut().find(|t| t.id == id) {
                        item.bytes_done = resume_offset.min(item.total_bytes);
                    }
                }
            }
            FileTransferOp::EndOfFile => {
                if let Some(dl_id) = self.active_download_id.take() {
                    let flush_res = self
                        .download_files
                        .remove(&dl_id)
                        .map_or(Ok(()), |mut f| f.flush());
                    if let Some(item) = self.transfers.iter_mut().find(|t| t.id == dl_id) {
                        match flush_res {
                            Ok(()) if item.bytes_done == item.total_bytes => {
                                item.status = TransferStatus::Completed;
                                self.refresh_local();
                            }
                            Ok(()) => {
                                item.status = TransferStatus::Failed(format!(
                                    "incomplete download ({} of {} bytes)",
                                    item.bytes_done, item.total_bytes
                                ));
                            }
                            Err(err) => {
                                item.status = TransferStatus::Failed(err.to_string());
                            }
                        }
                    }
                } else if let Some(up_id) = self.active_upload_id
                    && let Some(item) = self.transfers.iter_mut().find(|t| t.id == up_id)
                    && item.status == TransferStatus::AwaitingConfirmation
                {
                    item.status = TransferStatus::Completed;
                    self.active_upload_id = None;
                    self.needs_remote_refresh = true;
                }
            }
            FileTransferOp::AbortFileTransfer => {
                let msg = decode_error_or(payload, "Transfer aborted by remote server");
                if let Some(dl_id) = self.active_download_id {
                    self.fail_download(dl_id, msg.clone());
                }
                if let Some(up_id) = self.active_upload_id.take() {
                    self.upload_sources.remove(&up_id);
                    if let Some(item) = self
                        .transfers
                        .iter_mut()
                        .find(|t| t.id == up_id && t.is_unfinished())
                    {
                        item.status = TransferStatus::Failed(msg.clone());
                    }
                }
                self.status_message = Some(msg);
            }
            FileTransferOp::CommandReturn => {
                if size == 0 {
                    self.status_message = None;
                    self.needs_remote_refresh = true;
                } else {
                    let msg = decode_error_or(payload, "Remote filesystem command failed");
                    self.status_message = Some(msg);
                }
            }
            FileTransferOp::DirContentRequest
            | FileTransferOp::FileTransferRequest
            | FileTransferOp::FileTransferOffer
            | FileTransferOp::Command
            | FileTransferOp::FileChecksums
            | FileTransferOp::KeepAlive
            | FileTransferOp::SessionStart
            | FileTransferOp::SessionEnd
            | FileTransferOp::ProtocolVersion => {}
        }
    }

    fn fail_download(&mut self, id: u32, reason: String) {
        self.active_download_id = None;
        self.download_files.remove(&id);
        if let Some(item) = self.transfers.iter_mut().find(|t| t.id == id) {
            item.status = TransferStatus::Failed(reason.clone());
            let _ = std::fs::remove_file(&item.local_path);
        }
        self.status_message = Some(reason);
    }
}

fn sort_remote_entries(list: &mut [RemoteFileEntry]) {
    list.sort_by(|a, b| {
        b.is_dir.cmp(&a.is_dir).then_with(|| {
            a.name
                .to_ascii_lowercase()
                .cmp(&b.name.to_ascii_lowercase())
        })
    });
}

fn decode_error_or(payload: &[u8], fallback: &str) -> String {
    let text = decode_wire_string(payload);
    let trimmed = text.trim_matches('\0').trim();
    if trimmed.is_empty() {
        fallback.to_owned()
    } else {
        trimmed.to_owned()
    }
}

fn abort_packet(reason: &str) -> SessionInput {
    SessionInput::SendFileTransfer {
        op: FileTransferOp::AbortFileTransfer,
        param: 0,
        size: 0,
        payload: reason.as_bytes().to_vec(),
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

fn is_windows_drive_path(path: &str) -> bool {
    let b = path.as_bytes();
    b.len() >= 2 && b[0].is_ascii_alphabetic() && b[1] == b':'
}

/// Joins a remote directory path and entry name cleanly (supports both POSIX `/` and Windows
/// `C:\...` remote paths returned by `UltraVNC` Windows servers).
#[must_use]
pub fn join_remote(dir: &str, name: &str) -> String {
    if is_windows_drive_path(name) {
        return name.to_owned();
    }
    if is_windows_drive_path(dir) {
        let trimmed = dir.trim_end_matches(['\\', '/']);
        return format!("{trimmed}\\{name}");
    }
    let trimmed = dir.trim_end_matches('/');
    if trimmed.is_empty() {
        format!("/{name}")
    } else {
        format!("{trimmed}/{name}")
    }
}

/// Computes parent directory for a remote path (supports both POSIX and Windows paths).
#[must_use]
pub fn parent_remote(dir: &str) -> String {
    if is_windows_drive_path(dir) {
        let trimmed = dir.trim_end_matches(['\\', '/']);
        // At drive root (`C:`), navigating up returns to `/` (drives list).
        if trimmed.len() <= 2 {
            return "/".to_owned();
        }
        return match trimmed.rfind(['\\', '/']) {
            Some(idx) if idx <= 2 => format!("{}\\", &trimmed[..2]),
            Some(idx) => trimmed[..idx].to_owned(),
            None => "/".to_owned(),
        };
    }
    let trimmed = dir.trim_end_matches('/');
    match trimmed.rfind('/') {
        Some(0) | None => "/".to_owned(),
        Some(idx) => trimmed[..idx].to_owned(),
    }
}

#[cfg(test)]
mod tests {
    use rfb_core::file_transfer::encode_win32_find_data;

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

    #[test]
    fn remote_path_helpers_handle_posix_and_windows_drives() {
        assert_eq!(join_remote("/", "C:\\"), "C:\\");
        assert_eq!(join_remote("C:\\", "Users"), "C:\\Users");
        assert_eq!(
            join_remote("C:\\Users", "alice.txt"),
            "C:\\Users\\alice.txt"
        );
        assert_eq!(parent_remote("C:\\Users\\alice"), "C:\\Users");
        assert_eq!(parent_remote("C:\\Users"), "C:\\");
        assert_eq!(parent_remote("C:\\"), "/");
        assert_eq!(join_remote("/dst", "a.txt"), "/dst/a.txt");
        assert_eq!(parent_remote("/dst/sub"), "/dst");
        assert_eq!(parent_remote("/dst"), "/");
    }

    #[test]
    fn dir_packets_accumulate_until_empty_marker() {
        let mut fm = FileManagerState {
            remote_supported: true,
            ..FileManagerState::default()
        };
        let _ = fm.build_list_remote();
        let e1 = RemoteFileEntry {
            name: "z.txt".to_owned(),
            is_dir: false,
            size: 10,
            modified_unix: 0,
        };
        let e2 = RemoteFileEntry {
            name: "docs".to_owned(),
            is_dir: true,
            size: 0,
            modified_unix: 0,
        };
        fm.on_server_packet(
            FileTransferOp::DirPacket,
            ft_param::A_DIRECTORY,
            0,
            &encode_win32_find_data(&e1),
        );
        fm.on_server_packet(
            FileTransferOp::DirPacket,
            ft_param::A_DIRECTORY,
            0,
            &encode_win32_find_data(&e2),
        );
        assert!(fm.remote_entries.is_empty(), "wait for end-of-dir marker");
        fm.on_server_packet(FileTransferOp::DirPacket, ft_param::A_DIRECTORY, 0, &[]);
        assert_eq!(fm.remote_entries.len(), 2);
        assert_eq!(fm.remote_entries[0].name, "docs");
        assert_eq!(fm.remote_entries[1].name, "z.txt");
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

    #[test]
    fn uploads_survive_a_full_queue_and_wait_for_confirmation() -> std::io::Result<()> {
        // More chunks than the upload may queue at once.
        let content: Vec<u8> = (0..UPLOAD_CHUNK_BYTES * (MAX_QUEUED_INPUTS + 2) + 77)
            .map(|i| u8::try_from(i % 251).unwrap_or(0))
            .collect();
        let (mut fm, path) = upload_manager("queue.bin", &content)?;
        assert_eq!(fm.enqueue_upload(&path), Ok(()));
        assert!(fm.has_active_uploads());

        // The queue already holds user input.
        let (tx, mut rx) = rfb_client::queue();
        assert!(tx.send(SessionInput::RequestFullRefresh).is_ok());

        // First pump sends only the offer and waits for server FileAcceptHeader.
        fm.pump_uploads(&tx);
        assert!(matches!(
            rx.try_recv(),
            Ok(SessionInput::RequestFullRefresh)
        ));
        match rx.try_recv() {
            Ok(SessionInput::SendFileTransfer {
                op: FileTransferOp::FileTransferOffer,
                size,
                payload,
                ..
            }) => {
                assert_eq!(size, u32::try_from(content.len()).unwrap_or(0));
                assert_eq!(payload, format!("/dst/{}", fm.transfers[0].name).as_bytes());
            }
            other => panic!("expected FileTransferOffer, got {other:?}"),
        }
        assert!(rx.try_recv().is_err());

        // Server accepts the upload.
        fm.on_server_packet(FileTransferOp::FileAcceptHeader, 0, 0, &[]);

        let mut received = Vec::new();
        let mut got_eof = false;
        for _ in 0..30 {
            fm.pump_uploads(&tx);
            fm.pump_uploads(&tx);
            match rx.try_recv() {
                Ok(SessionInput::SendFileTransfer {
                    op: FileTransferOp::FilePacket,
                    size,
                    payload,
                    ..
                }) => {
                    assert_eq!(size, 0);
                    received.extend_from_slice(&payload);
                }
                Ok(SessionInput::SendFileTransfer {
                    op: FileTransferOp::EndOfFile,
                    ..
                }) => {
                    got_eof = true;
                }
                Ok(other) => panic!("unexpected packet: {other:?}"),
                Err(_) => break,
            }
        }
        assert!(got_eof);
        assert_eq!(received, content, "the upload must arrive complete");
        assert_eq!(fm.transfers[0].status, TransferStatus::AwaitingConfirmation);
        assert!(!fm.has_active_uploads());

        // Server confirms completion with EndOfFile.
        fm.on_server_packet(FileTransferOp::EndOfFile, 0, 0, &[]);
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
        let (tx, mut rx) = rfb_client::queue();
        fm.pump_uploads(&tx);
        let _ = rx.try_recv(); // drain FileTransferOffer
        fm.on_server_packet(FileTransferOp::FileAcceptHeader, 0, 0, &[]);

        for _ in 0..10 {
            fm.pump_uploads(&tx);
        }
        assert_eq!(tx.waiting(), MAX_QUEUED_INPUTS);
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
            let (tx, mut rx) = rfb_client::queue();
            fm.pump_uploads(&tx);
            let _ = rx.try_recv(); // offer
            fm.on_server_packet(FileTransferOp::FileAcceptHeader, 0, 0, &[]);
            std::fs::write(&path, vec![2; new_len])?;
            fm.pump_uploads(&tx);
            assert!(matches!(fm.transfers[0].status, TransferStatus::Failed(_)));
            let mut saw_abort = false;
            while let Ok(SessionInput::SendFileTransfer { op, .. }) = rx.try_recv() {
                if op == FileTransferOp::AbortFileTransfer {
                    saw_abort = true;
                }
            }
            assert!(saw_abort);
            std::fs::remove_file(path)?;
        }

        // An empty file is a valid upload, and the server may still refuse it.
        let (mut fm, path) = upload_manager("empty.bin", &[])?;
        assert_eq!(fm.enqueue_upload(&path), Ok(()));
        let (tx, mut rx) = rfb_client::queue();
        fm.pump_uploads(&tx);
        let _ = rx.try_recv();
        fm.on_server_packet(
            FileTransferOp::FileAcceptHeader,
            0,
            FT_ERROR_SIZE,
            b"denied",
        );
        assert_eq!(
            fm.transfers[0].status,
            TransferStatus::Failed("denied".to_owned())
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

        // Finish first download before starting the next.
        fm.on_server_packet(FileTransferOp::FileHeader, 0, 3, b"/a.txt");
        fm.on_server_packet(FileTransferOp::FilePacket, 0, 0, b"new");
        fm.on_server_packet(FileTransferOp::EndOfFile, 0, 0, &[]);
        assert_eq!(fm.transfers[0].status, TransferStatus::Completed);
        assert_eq!(
            std::fs::read_to_string(dir.join("a.txt")).ok(),
            Some("new".to_owned())
        );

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
