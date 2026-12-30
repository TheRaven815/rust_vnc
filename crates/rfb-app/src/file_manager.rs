//! Dual-pane local <-> remote File Manager state speaking the standard `UltraVNC`
//! `rfbFileTransfer (7)` wire protocol.

mod paths;
mod transfers;

use std::collections::VecDeque;
use std::path::{Path, PathBuf};
use std::sync::mpsc::{Receiver, TryRecvError};

use rfb_client::{QueueSender, SessionInput};
use rfb_core::file_transfer::{decode_drives_list, decode_win32_find_data, decode_wire_string};
use rfb_core::{FT_ERROR_SIZE, FileTransferOp, RemoteFileEntry, ft_param};

use self::paths::{is_plain_file_name, is_windows_drive_path};
pub use self::paths::{join_remote, parent_remote};
#[cfg(test)]
pub use self::transfers::FolderProgress;
use self::transfers::{Asker, TransferRequest, Transfers};
pub use self::transfers::{TransferDirection, TransferItem, TransferStatus};
pub use crate::disk::LocalFileEntry;
use crate::disk::list_directory;
use crate::i18n::t;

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
    pub transfers: Transfers,
    /// Transfers waiting for the user to confirm replacing existing files.
    pub pending_overwrites: VecDeque<TransferRequest>,
    /// `remote_entries` shows `remote_dir`.
    remote_listed: bool,
    /// Uploads that wait for `remote_entries`, to know whether they replace something.
    waiting_uploads: Vec<PathBuf>,
    listing_buffer: Vec<RemoteFileEntry>,
    local_listing: Option<Receiver<Vec<LocalFileEntry>>>,
}

impl Default for FileManagerState {
    fn default() -> Self {
        let local_dir = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
        Self {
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
            transfers: Transfers::default(),
            pending_overwrites: VecDeque::new(),
            remote_listed: false,
            waiting_uploads: Vec::new(),
            listing_buffer: Vec::new(),
            local_listing: None,
        }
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
        self.forget_connection();
        self.transfers.forget_connection();
    }

    fn forget_connection(&mut self) {
        self.pending_overwrites.clear();
        self.waiting_uploads.clear();
        self.listing_buffer.clear();
        self.remote_listed = false;
    }

    /// Reloads the local filesystem pane from `self.local_dir`. [`Self::poll`] shows the result.
    pub fn refresh_local(&mut self) {
        match list_directory(self.local_dir.clone()) {
            Ok(listing) => self.local_listing = Some(listing),
            Err(err) => self.status_message = Some(err.to_string()),
        }
    }

    /// Whether [`Self::poll`] has something to do soon.
    #[must_use]
    pub fn is_busy(&self) -> bool {
        self.local_listing.is_some() || self.transfers.is_busy()
    }

    /// Takes over finished work of the local disk and continues the transfers. Returns `true` if
    /// something changed.
    pub fn poll(&mut self, tx: &QueueSender<SessionInput>) -> bool {
        let mut changed = false;
        if let Some(listing) = &self.local_listing {
            match listing.try_recv() {
                Ok(entries) => {
                    self.local_entries = entries;
                    self.local_listing = None;
                    changed = true;
                }
                Err(TryRecvError::Empty) => {}
                Err(TryRecvError::Disconnected) => self.local_listing = None,
            }
        }
        changed |= self.transfers.pump(tx);
        if let Some(message) = self.transfers.message.take() {
            self.status_message = Some(message);
        }
        if std::mem::take(&mut self.transfers.local_changed) {
            self.refresh_local();
        }
        if std::mem::take(&mut self.transfers.remote_changed) && self.remote_supported {
            self.refresh_remote();
        }
        changed
    }

    /// Asks the server for the content of `self.remote_dir`.
    pub fn refresh_remote(&mut self) {
        self.transfers.listings.push_back(Asker::Pane);
        self.transfers.outbox.push_back(packet(
            FileTransferOp::DirContentRequest,
            ft_param::R_DIR_CONTENT,
            0,
            self.remote_dir.as_bytes().to_vec(),
        ));
    }

    /// Shows the remote folder `dir`.
    pub fn open_remote(&mut self, dir: String) {
        self.remote_dir = dir;
        self.remote_listed = false;
        self.refresh_remote();
    }

    fn command(&mut self, param: u8, name: &str) {
        let path = join_remote(&self.remote_dir, name);
        self.transfers.commands.push_back(Asker::Pane);
        self.transfers.outbox.push_back(packet(
            FileTransferOp::Command,
            param,
            0,
            path.into_bytes(),
        ));
    }

    /// Creates a folder in the open remote folder.
    pub fn create_remote_folder(&mut self, name: &str) {
        self.command(ft_param::C_DIR_CREATE, name);
    }

    /// Deletes a file or an empty folder in the open remote folder.
    pub fn delete_remote(&mut self, entry: &RemoteFileEntry) {
        let param = if entry.is_dir {
            ft_param::C_DIR_DELETE
        } else {
            ft_param::C_FILE_DELETE
        };
        self.command(param, &entry.name);
    }

    fn check_allowed(&self) -> Result<(), String> {
        let locale = self.transfers.locale;
        if !self.remote_supported {
            return Err(t(
                locale,
                "Sunucu dosya aktarımını desteklemiyor.",
                "The server does not support file transfer.",
            )
            .to_owned());
        }
        if !self.enabled {
            return Err(t(
                locale,
                "Bu oturumda dosya aktarımı kapalı.",
                "File transfer is turned off in this session.",
            )
            .to_owned());
        }
        Ok(())
    }

    /// Uploads a local file or folder into the open remote folder (also used by OS
    /// drag-and-drop). Asks first if the name exists there.
    pub fn enqueue_upload(&mut self, local_path: &Path) -> Result<(), String> {
        self.check_allowed()?;
        if !self.remote_listed {
            if !self.transfers.listings.contains(&Asker::Pane) {
                self.refresh_remote();
            }
            self.waiting_uploads.push(local_path.to_path_buf());
            return Ok(());
        }
        let locale = self.transfers.locale;
        let meta = std::fs::metadata(local_path).map_err(|e| e.to_string())?;
        if !meta.is_dir() && meta.len() >= u64::from(FT_ERROR_SIZE) {
            return Err(t(
                locale,
                "4 GB'tan büyük dosyalar aktarılamaz.",
                "Files larger than 4 GB cannot be transferred.",
            )
            .to_owned());
        }
        let Some(name) = local_path.file_name() else {
            return Err(t(
                locale,
                "Bütün bir sürücü aktarılamaz.",
                "A whole drive cannot be transferred.",
            )
            .to_owned());
        };
        let name = name.to_string_lossy().into_owned();
        let request = TransferRequest {
            direction: TransferDirection::Upload,
            local_path: local_path.to_path_buf(),
            remote_path: join_remote(&self.remote_dir, &name),
            is_dir: meta.is_dir(),
            size: if meta.is_dir() { 0 } else { meta.len() },
            name,
        };
        let ignore_case = is_windows_drive_path(&self.remote_dir);
        let exists = self.remote_entries.iter().any(|entry| {
            entry.name == request.name
                || (ignore_case && entry.name.to_lowercase() == request.name.to_lowercase())
        });
        self.start_or_ask(request, exists)
    }

    /// Downloads a remote file or folder into `self.local_dir`. Asks first if the name exists
    /// there.
    pub fn enqueue_download(&mut self, entry: &RemoteFileEntry) -> Result<(), String> {
        self.check_allowed()?;
        // The name comes from the server; it must not be able to leave `local_dir`.
        if !is_plain_file_name(&entry.name, cfg!(windows)) {
            let text = t(
                self.transfers.locale,
                "Bu ad bu bilgisayarda kullanılamaz",
                "This name cannot be used on this computer",
            );
            return Err(format!("{text}: {:?}", entry.name));
        }
        let request = TransferRequest {
            name: entry.name.clone(),
            direction: TransferDirection::Download,
            local_path: self.local_dir.join(&entry.name),
            remote_path: join_remote(&self.remote_dir, &entry.name),
            is_dir: entry.is_dir,
            size: entry.size,
        };
        // Also finds links that lead nowhere.
        let exists = request.local_path.symlink_metadata().is_ok();
        self.start_or_ask(request, exists)
    }

    fn start_or_ask(&mut self, request: TransferRequest, exists: bool) -> Result<(), String> {
        if exists {
            self.pending_overwrites.push_back(request);
            return Ok(());
        }
        self.transfers.start(request)
    }

    /// Answers the question about the first of `self.pending_overwrites`.
    pub fn answer_overwrite(&mut self, replace: bool) -> Result<(), String> {
        match self.pending_overwrites.pop_front() {
            Some(request) if replace => {
                self.check_allowed()?;
                self.transfers.start(request)
            }
            _ => Ok(()),
        }
    }

    /// Marks every unfinished transfer as failed, e.g. because the session closed.
    pub fn fail_unfinished(&mut self, reason: &str) {
        self.transfers.fail_unfinished(reason);
        self.forget_connection();
    }

    /// Processes an incoming server `UltraVNC` `rfbFileTransfer (7)` packet.
    pub fn on_server_packet(&mut self, op: FileTransferOp, param: u8, size: u32, payload: &[u8]) {
        match op {
            FileTransferOp::FileTransferAccess => self.remote_supported = param != 0,
            FileTransferOp::DirPacket => self.on_dir_packet(param, size, payload),
            FileTransferOp::FileHeader => self.transfers.on_file_header(size, payload),
            FileTransferOp::FilePacket => self.transfers.on_file_packet(size, payload),
            FileTransferOp::FileAcceptHeader => self.transfers.on_accept_header(size, payload),
            FileTransferOp::EndOfFile => self.transfers.on_end_of_file(),
            FileTransferOp::AbortFileTransfer => self.transfers.on_abort(payload),
            FileTransferOp::CommandReturn => match self.transfers.commands.pop_front() {
                Some(Asker::Transfer(id)) => self.transfers.on_command_done(id),
                Some(Asker::Pane) | None => {
                    if size == 0 {
                        self.status_message = None;
                        self.refresh_remote();
                    } else {
                        let msg = decode_error_or(payload, "Remote filesystem command failed");
                        self.status_message = Some(msg);
                    }
                }
            },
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

    fn on_dir_packet(&mut self, param: u8, size: u32, payload: &[u8]) {
        let drives = param == ft_param::A_DRIVES_LIST;
        if !drives && !payload.is_empty() {
            if let Some(entry) = decode_win32_find_data(payload) {
                match self.transfers.listings.front() {
                    Some(&Asker::Transfer(id)) => self.transfers.on_listed(id, entry),
                    Some(Asker::Pane) | None => self.listing_buffer.push(entry),
                }
            }
            return;
        }
        // Only our server sets `size` here: it could not read the whole folder.
        let complete = size != FT_ERROR_SIZE;
        if let Some(Asker::Transfer(id)) = self.transfers.listings.pop_front() {
            self.transfers.on_listing_end(id, complete);
            return;
        }
        let mut entries = std::mem::take(&mut self.listing_buffer);
        if self.transfers.listings.contains(&Asker::Pane) {
            // The user has moved on to another folder.
            return;
        }
        if drives {
            entries = decode_drives_list(payload);
        } else {
            sort_remote_entries(&mut entries);
        }
        self.remote_entries = entries;
        self.remote_listed = true;
        if !complete {
            self.status_message = Some(
                t(
                    self.transfers.locale,
                    "Klasörün tamamı okunamadı.",
                    "The folder could not be read completely.",
                )
                .to_owned(),
            );
        }
        for path in std::mem::take(&mut self.waiting_uploads) {
            if let Err(error) = self.enqueue_upload(&path) {
                self.status_message = Some(error);
            }
        }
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

fn packet(op: FileTransferOp, param: u8, size: u32, payload: Vec<u8>) -> SessionInput {
    SessionInput::SendFileTransfer {
        op,
        param,
        size,
        payload,
    }
}

#[cfg(test)]
mod tests;
