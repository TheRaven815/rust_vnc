//! Transfer queue. The protocol does not say which file a message belongs to, so only one
//! transfer uses the connection at a time and its answers are matched by their order.

use std::collections::{HashMap, HashSet, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::mpsc::{Receiver, TryRecvError};

use rfb_client::{QueueSender, SessionInput};
use rfb_core::file_transfer::decode_file_packet_data;
use rfb_core::{FT_ERROR_SIZE, FileTransferOp, RemoteFileEntry, ft_param};

use super::paths::{is_plain_file_name, join_remote};
use super::{decode_error_or, packet};
use crate::disk::{
    DownloadWriter, FolderTree, MAX_FOLDER_DEPTH, MAX_FOLDER_ENTRIES, UploadReader, UploadStep,
    create_folders, scan_folder,
};
use crate::i18n::{Locale, t};

/// Nothing is queued while this many session inputs are waiting, so that transfers neither fill
/// the memory nor delay keyboard and pointer input.
pub const MAX_QUEUED_INPUTS: usize = 4;

/// Failed files that are named in the message of a folder transfer.
const MAX_NAMED_FAILURES: usize = 5;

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
    /// Running, or waiting for its turn.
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

/// Progress of a folder transfer.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct FolderProgress {
    /// The content of the folder is known.
    pub scanned: bool,
    /// Files that were transferred or failed.
    pub files_done: usize,
    /// Files in the folder.
    pub files_total: usize,
}

/// One entry in the File Manager transfer progress queue: a file or a whole folder.
#[derive(Debug, Clone)]
pub struct TransferItem {
    /// Unique transfer ID.
    pub id: u32,
    /// Name of the file or folder.
    pub name: String,
    /// Direction (`Upload` / `Download`).
    pub direction: TransferDirection,
    /// Bytes transferred so far.
    pub bytes_done: u64,
    /// Total size in bytes (`0` if unknown until the server replies).
    pub total_bytes: u64,
    /// Set for folders.
    pub folder: Option<FolderProgress>,
    /// Current status.
    pub status: TransferStatus,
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
    #[allow(clippy::cast_precision_loss, clippy::cast_possible_truncation)]
    pub fn progress(&self) -> f32 {
        let ratio = |done: f64, total: f64| (done / total).clamp(0.0, 1.0) as f32;
        if self.total_bytes > 0 {
            return ratio(self.bytes_done as f64, self.total_bytes as f64);
        }
        match (&self.status, self.folder) {
            (TransferStatus::AwaitingConfirmation | TransferStatus::Completed, _) => 1.0,
            (_, Some(folder)) if folder.files_total > 0 => {
                ratio(folder.files_done as f64, folder.files_total as f64)
            }
            _ => 0.0,
        }
    }
}

/// What to transfer: a file or folder with its fixed place on both computers.
#[derive(Debug, Clone)]
pub struct TransferRequest {
    /// Name of the file or folder.
    pub name: String,
    /// Direction (`Upload` / `Download`).
    pub direction: TransferDirection,
    /// Path on this computer.
    pub local_path: PathBuf,
    /// Path on the server.
    pub remote_path: String,
    /// `true` for a folder.
    pub is_dir: bool,
    /// Size of a file in bytes.
    pub size: u64,
}

#[derive(Debug)]
enum Task {
    CreateRemoteFolder(String),
    File(FileTask),
}

#[derive(Debug)]
struct FileTask {
    /// Name shown if the file fails.
    name: String,
    local: PathBuf,
    remote: String,
    size: u64,
}

/// What a transfer is doing right now.
#[derive(Debug)]
enum Step {
    /// The next task may start.
    Ready,
    /// Reading the local folder.
    ScanningLocal(Receiver<Option<FolderTree>>),
    /// Waiting for the content of a remote folder.
    ListingRemote(RemoteFolder, Vec<RemoteFileEntry>),
    /// Creating the local folders.
    CreatingLocal(Receiver<Vec<String>>),
    /// Waiting for the server to create a folder.
    CreatingRemote,
    /// `rfbFileTransferOffer` sent; waiting for `rfbFileAcceptHeader`.
    AwaitingAccept,
    /// Streaming `rfbFilePacket` chunks.
    Sending(UploadReader),
    /// `rfbEndOfFile` sent; waiting for the server to confirm it.
    AwaitingConfirmation,
    /// `rfbFileTransferRequest` sent; waiting for `rfbFileHeader`.
    AwaitingHeader,
    /// Receiving this many more bytes.
    Receiving(DownloadWriter, u64),
    /// Everything arrived; waiting for the local disk.
    Storing(DownloadWriter),
}

#[derive(Debug)]
struct RemoteFolder {
    remote: String,
    local: PathBuf,
    /// Path relative to the transferred folder, ending in `/` unless empty.
    prefix: String,
    depth: usize,
}

#[derive(Debug)]
struct Job {
    step: Step,
    tasks: VecDeque<Task>,
    current: Option<FileTask>,
    /// Remote folders that still have to be listed.
    to_list: Vec<RemoteFolder>,
    /// Local folders to create before the first download.
    to_create: Vec<PathBuf>,
    /// Local paths that are taken, in lower case where the file system ignores case.
    taken: HashSet<PathBuf>,
    entries: usize,
    /// Bytes of the files before `current`.
    finished_bytes: u64,
    failures: Vec<String>,
}

impl Job {
    fn new(step: Step) -> Self {
        Self {
            step,
            tasks: VecDeque::new(),
            current: None,
            to_list: Vec::new(),
            to_create: Vec::new(),
            taken: HashSet::new(),
            entries: 0,
            finished_bytes: 0,
            failures: Vec::new(),
        }
    }
}

/// Result of [`Transfers::advance`].
enum Next {
    Send(SessionInput),
    Again,
    Wait,
}

/// Who asked the server for something that it answers in order.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Asker {
    /// The list of remote files in the window.
    Pane,
    /// A folder transfer.
    Transfer(u32),
}

/// The transfers of one session.
#[derive(Debug, Default)]
pub struct Transfers {
    /// All transfers, oldest first.
    pub items: Vec<TransferItem>,
    /// Language of the messages.
    pub locale: Locale,
    /// A transfer changed files on this computer.
    pub local_changed: bool,
    /// A transfer changed files on the server.
    pub remote_changed: bool,
    /// Message for the window.
    pub message: Option<String>,
    /// Requests that go out before anything else.
    pub outbox: VecDeque<SessionInput>,
    /// Folder listings that the server still has to send.
    pub listings: VecDeque<Asker>,
    /// Commands that the server still has to answer.
    pub commands: VecDeque<Asker>,
    last_id: u32,
    active: Option<u32>,
    jobs: HashMap<u32, Job>,
    /// Answers that belong to cancelled transfers.
    stale_accepts: u32,
    stale_headers: u32,
    /// The server may still complain about packets of a failed upload.
    stale_aborts: bool,
}

impl Transfers {
    /// Adds a transfer to the end of the queue.
    pub fn start(&mut self, request: TransferRequest) -> Result<(), String> {
        let TransferRequest {
            name,
            direction,
            local_path,
            remote_path,
            is_dir,
            size,
        } = request;
        let mut job = Job::new(Step::Ready);
        if !is_dir {
            job.tasks.push_back(Task::File(FileTask {
                name: name.clone(),
                local: local_path,
                remote: remote_path,
                size,
            }));
        } else if direction == TransferDirection::Upload {
            job.step =
                Step::ScanningLocal(scan_folder(local_path.clone()).map_err(|e| e.to_string())?);
            job.to_list.push(RemoteFolder {
                remote: remote_path,
                local: local_path,
                prefix: String::new(),
                depth: 0,
            });
        } else {
            job.to_create.push(local_path.clone());
            job.to_list.push(RemoteFolder {
                remote: remote_path,
                local: local_path,
                prefix: String::new(),
                depth: 0,
            });
        }
        self.last_id = self.last_id.wrapping_add(1).max(1);
        self.jobs.insert(self.last_id, job);
        self.items.push(TransferItem {
            id: self.last_id,
            name,
            direction,
            bytes_done: 0,
            total_bytes: size,
            folder: is_dir.then(FolderProgress::default),
            status: TransferStatus::Active,
        });
        Ok(())
    }

    /// Whether a running transfer can continue without a message from the server.
    #[must_use]
    pub fn is_busy(&self) -> bool {
        let Some(id) = self.active else {
            return self
                .items
                .iter()
                .any(|item| item.status == TransferStatus::Active);
        };
        let paused = self
            .items
            .iter()
            .any(|item| item.id == id && item.status == TransferStatus::Paused);
        !paused
            && self.jobs.get(&id).is_some_and(|job| {
                !matches!(
                    job.step,
                    Step::ListingRemote(..)
                        | Step::CreatingRemote
                        | Step::AwaitingAccept
                        | Step::AwaitingConfirmation
                        | Step::AwaitingHeader
                )
            })
    }

    /// Continues the transfers and queues their packets on `tx` while the queue has room.
    /// Returns `true` if something changed.
    pub fn pump(&mut self, tx: &QueueSender<SessionInput>) -> bool {
        let mut changed = false;
        while !tx.is_closed() && tx.waiting() < MAX_QUEUED_INPUTS {
            if let Some(packet) = self.outbox.pop_front() {
                let _ = tx.send(packet);
                continue;
            }
            if self.active.is_none() {
                self.active = self
                    .items
                    .iter()
                    .find(|item| {
                        item.status == TransferStatus::Active && self.jobs.contains_key(&item.id)
                    })
                    .map(|item| item.id);
            }
            let Some(id) = self.active else {
                break;
            };
            match self.advance(id) {
                Next::Send(packet) => {
                    let _ = tx.send(packet);
                }
                Next::Again => {}
                Next::Wait => break,
            }
            changed = true;
        }
        changed
    }

    fn parts(&mut self, id: u32) -> Option<(&mut TransferItem, &mut Job)> {
        let item = self.items.iter_mut().find(|item| item.id == id)?;
        Some((item, self.jobs.get_mut(&id)?))
    }

    fn advance(&mut self, id: u32) -> Next {
        let locale = self.locale;
        let Some((item, job)) = self.parts(id) else {
            self.active = None;
            return Next::Again;
        };
        if item.status == TransferStatus::Paused {
            return Next::Wait;
        }
        match &mut job.step {
            Step::Ready => self.next_task(id),
            Step::ScanningLocal(tree) => match tree.try_recv() {
                Ok(Some(tree)) => {
                    plan_upload(item, job, tree, locale);
                    Next::Again
                }
                Err(TryRecvError::Empty) => Next::Wait,
                Ok(None) | Err(TryRecvError::Disconnected) => {
                    self.fail(id, too_many_files(locale).to_owned());
                    Next::Again
                }
            },
            Step::CreatingLocal(failed) => match failed.try_recv() {
                Ok(failed) => {
                    job.failures.extend(failed);
                    job.step = Step::Ready;
                    Next::Again
                }
                Err(TryRecvError::Empty) => Next::Wait,
                Err(TryRecvError::Disconnected) => {
                    job.step = Step::Ready;
                    Next::Again
                }
            },
            Step::Sending(reader) => match reader.next() {
                UploadStep::Wait => Next::Wait,
                UploadStep::Chunk(payload) => {
                    item.bytes_done = item.bytes_done.saturating_add(payload.len() as u64);
                    Next::Send(packet(FileTransferOp::FilePacket, 0, 0, payload))
                }
                UploadStep::End => {
                    job.step = Step::AwaitingConfirmation;
                    if item.folder.is_none() {
                        item.status = TransferStatus::AwaitingConfirmation;
                    }
                    Next::Send(packet(FileTransferOp::EndOfFile, 0, 0, Vec::new()))
                }
                UploadStep::Failed(reason) => {
                    self.finish_file(id, Err(reason));
                    Next::Send(abort_packet("local file read failed"))
                }
            },
            Step::Receiving(writer, _) => match writer.result() {
                Some(result) => {
                    let reason = result.err().unwrap_or_default();
                    self.finish_file(id, Err(reason));
                    Next::Send(abort_packet("local file write failed"))
                }
                None => Next::Wait,
            },
            Step::Storing(writer) => match writer.result() {
                Some(result) => {
                    self.finish_file(id, result);
                    Next::Again
                }
                None => Next::Wait,
            },
            Step::ListingRemote(..)
            | Step::CreatingRemote
            | Step::AwaitingAccept
            | Step::AwaitingConfirmation
            | Step::AwaitingHeader => Next::Wait,
        }
    }

    fn next_task(&mut self, id: u32) -> Next {
        let Some((item, job)) = self.parts(id) else {
            return Next::Again;
        };
        if let Some(folder) = job.to_list.pop() {
            let request = packet(
                FileTransferOp::DirContentRequest,
                ft_param::R_DIR_CONTENT,
                0,
                folder.remote.clone().into_bytes(),
            );
            job.step = Step::ListingRemote(folder, Vec::new());
            self.listings.push_back(Asker::Transfer(id));
            return Next::Send(request);
        }
        if let Some(folder) = &mut item.folder {
            folder.scanned = true;
        }
        if !job.to_create.is_empty() {
            match create_folders(std::mem::take(&mut job.to_create)) {
                Ok(failed) => job.step = Step::CreatingLocal(failed),
                Err(err) => self.fail(id, err.to_string()),
            }
            return Next::Again;
        }
        match job.tasks.pop_front() {
            Some(Task::CreateRemoteFolder(path)) => {
                job.step = Step::CreatingRemote;
                self.commands.push_back(Asker::Transfer(id));
                Next::Send(packet(
                    FileTransferOp::Command,
                    ft_param::C_DIR_CREATE,
                    0,
                    path.into_bytes(),
                ))
            }
            Some(Task::File(file)) => {
                let path = file.remote.clone().into_bytes();
                let size = u32::try_from(file.size).unwrap_or(0);
                job.current = Some(file);
                if item.direction == TransferDirection::Upload {
                    job.step = Step::AwaitingAccept;
                    Next::Send(packet(FileTransferOp::FileTransferOffer, 0, size, path))
                } else {
                    job.step = Step::AwaitingHeader;
                    Next::Send(packet(FileTransferOp::FileTransferRequest, 0, 0, path))
                }
            }
            None => {
                self.finish_folder(id);
                Next::Again
            }
        }
    }

    /// Ends the current file, and with it a transfer of a single file.
    fn finish_file(&mut self, id: u32, result: Result<(), String>) {
        let Some((item, job)) = self.parts(id) else {
            return;
        };
        let sent = matches!(job.step, Step::Sending(_) | Step::AwaitingConfirmation);
        job.step = Step::Ready;
        let file = job.current.take();
        if let Some(folder) = &mut item.folder {
            folder.files_done += 1;
            if let Some(file) = file {
                job.finished_bytes = job.finished_bytes.saturating_add(file.size);
                item.bytes_done = job.finished_bytes;
                if let Err(reason) = &result {
                    job.failures.push(format!("{}: {reason}", file.name));
                }
            }
            self.stale_aborts |= sent && result.is_err();
            return;
        }
        self.stale_aborts |= sent && result.is_err();
        match result {
            Ok(()) => self.end(id, TransferStatus::Completed),
            Err(reason) => self.fail(id, reason),
        }
    }

    fn finish_folder(&mut self, id: u32) {
        let Some(job) = self.jobs.get(&id) else {
            return;
        };
        let count = job.failures.len();
        if count == 0 {
            self.end(id, TransferStatus::Completed);
            return;
        }
        let mut message = match self.locale {
            Locale::Tr => format!("{count} öğe aktarılamadı:"),
            Locale::En => format!("{count} items were not transferred:"),
        };
        for failure in job.failures.iter().take(MAX_NAMED_FAILURES) {
            message.push('\n');
            message.push_str(failure);
        }
        if count > MAX_NAMED_FAILURES {
            message.push_str("\n…");
        }
        self.fail(id, message);
    }

    fn fail(&mut self, id: u32, reason: String) {
        self.message = Some(reason.clone());
        self.end(id, TransferStatus::Failed(reason));
    }

    fn end(&mut self, id: u32, status: TransferStatus) {
        self.jobs.remove(&id);
        if self.active == Some(id) {
            self.active = None;
        }
        if let Some(item) = self.items.iter_mut().find(|item| item.id == id) {
            item.status = status;
            match item.direction {
                TransferDirection::Upload => self.remote_changed = true,
                TransferDirection::Download => self.local_changed = true,
            }
        }
    }

    /// Cancels a transfer. Others are not affected.
    pub fn cancel(&mut self, id: u32) {
        let running = self.active == Some(id);
        if let Some((item, job)) = self.parts(id)
            && item.folder.is_none()
            && matches!(job.step, Step::Storing(_))
        {
            // Too late: the complete file is about to take its place.
            return;
        }
        if let Some(job) = self.jobs.get(&id)
            && running
        {
            let abort = match job.step {
                Step::AwaitingAccept => {
                    self.stale_accepts += 1;
                    true
                }
                Step::AwaitingHeader => {
                    self.stale_headers += 1;
                    true
                }
                Step::Sending(_) | Step::AwaitingConfirmation => {
                    self.stale_aborts = true;
                    true
                }
                Step::Receiving(..) => true,
                Step::Ready
                | Step::ScanningLocal(_)
                | Step::ListingRemote(..)
                | Step::CreatingLocal(_)
                | Step::CreatingRemote
                | Step::Storing(_) => false,
            };
            if abort {
                self.outbox.push_back(abort_packet("cancelled by user"));
            }
        }
        self.end(id, TransferStatus::Cancelled);
    }

    /// Marks every unfinished transfer as failed, e.g. because the session closed.
    pub fn fail_unfinished(&mut self, reason: &str) {
        for item in self.items.iter_mut().filter(|item| item.is_unfinished()) {
            item.status = TransferStatus::Failed(reason.to_owned());
        }
        self.forget_connection();
    }

    /// Forgets everything that belongs to the old connection.
    pub fn forget_connection(&mut self) {
        *self = Self {
            items: std::mem::take(&mut self.items),
            locale: self.locale,
            last_id: self.last_id,
            ..Self::default()
        };
    }

    /// One entry of a remote folder arrived for transfer `id`.
    pub fn on_listed(&mut self, id: u32, entry: RemoteFileEntry) {
        if let Some(job) = self.jobs.get_mut(&id)
            && let Step::ListingRemote(_, entries) = &mut job.step
            && entries.len() <= MAX_FOLDER_ENTRIES
        {
            entries.push(entry);
        }
    }

    /// A remote folder is listed. `complete` is `false` if the server could not read all of it.
    pub fn on_listing_end(&mut self, id: u32, complete: bool) {
        let locale = self.locale;
        let Some((item, job)) = self.parts(id) else {
            return;
        };
        let Step::ListingRemote(folder, entries) = std::mem::replace(&mut job.step, Step::Ready)
        else {
            return;
        };
        job.entries += entries.len();
        if job.entries > MAX_FOLDER_ENTRIES {
            self.fail(id, too_many_files(locale).to_owned());
            return;
        }
        if !complete {
            let text = t(
                locale,
                "Klasörün tamamı okunamadı",
                "The folder could not be read completely",
            );
            let name = folder.prefix.trim_end_matches('/');
            let name = if name.is_empty() { &item.name } else { name };
            job.failures.push(format!("{name}: {text}"));
        }
        plan_download(item, job, &folder, entries, locale);
    }

    /// The server answered a command of transfer `id`. A folder that exists already is fine, and
    /// files in one that could not be created fail by themselves.
    pub fn on_command_done(&mut self, id: u32) {
        if let Some(job) = self.jobs.get_mut(&id)
            && matches!(job.step, Step::CreatingRemote)
        {
            job.step = Step::Ready;
        }
    }

    /// `rfbFileHeader`: the server starts or refuses a download.
    pub fn on_file_header(&mut self, size: u32, payload: &[u8]) {
        if self.stale_headers > 0 {
            self.stale_headers -= 1;
            return;
        }
        let Some(id) = self.active else { return };
        let Some((item, job)) = self.parts(id) else {
            return;
        };
        if !matches!(job.step, Step::AwaitingHeader) {
            return;
        }
        if size == FT_ERROR_SIZE {
            let reason = decode_error_or(payload, "Remote server refused file download");
            self.finish_file(id, Err(reason));
        } else if let Some(file) = &mut job.current {
            let size = u64::from(size);
            item.total_bytes = item.total_bytes.saturating_sub(file.size) + size;
            file.size = size;
            match DownloadWriter::start(file.local.clone()) {
                Ok(writer) => job.step = Step::Receiving(writer, size),
                Err(err) => {
                    self.finish_file(id, Err(err.to_string()));
                    self.outbox.push_back(abort_packet("local file failed"));
                }
            }
        }
        self.stale_aborts = false;
    }

    /// `rfbFilePacket`: a part of a download.
    pub fn on_file_packet(&mut self, size: u32, payload: &[u8]) {
        let Some(id) = self.active else { return };
        let Some((item, job)) = self.parts(id) else {
            return;
        };
        let Step::Receiving(writer, left) = &mut job.step else {
            return;
        };
        let error = match decode_file_packet_data(size, payload) {
            Ok(data) if data.len() as u64 <= *left => {
                *left -= data.len() as u64;
                item.bytes_done = item.bytes_done.saturating_add(data.len() as u64);
                writer.write(data.into_owned());
                return;
            }
            Ok(_) => "the server sent more than it announced".to_owned(),
            Err(err) => err.to_string(),
        };
        self.finish_file(id, Err(error));
        self.outbox.push_back(abort_packet("invalid file data"));
    }

    /// `rfbFileAcceptHeader`: the server accepts or refuses an upload.
    pub fn on_accept_header(&mut self, size: u32, payload: &[u8]) {
        if self.stale_accepts > 0 {
            self.stale_accepts -= 1;
            return;
        }
        let Some(id) = self.active else { return };
        let Some((item, job)) = self.parts(id) else {
            return;
        };
        if !matches!(job.step, Step::AwaitingAccept) {
            return;
        }
        if size == FT_ERROR_SIZE {
            let reason = decode_error_or(payload, "Remote server rejected file upload");
            self.finish_file(id, Err(reason));
        } else if let Some(file) = &job.current {
            // The server may already have the start of the file.
            let offset = u64::from(size).min(file.size);
            match UploadReader::start(file.local.clone(), offset, file.size) {
                Ok(reader) => {
                    item.bytes_done = job.finished_bytes.saturating_add(offset);
                    job.step = Step::Sending(reader);
                }
                Err(err) => {
                    self.finish_file(id, Err(err.to_string()));
                    self.outbox.push_back(abort_packet("local file failed"));
                }
            }
        }
        self.stale_aborts = false;
    }

    /// `rfbEndOfFile`: a download is complete or an upload is stored.
    pub fn on_end_of_file(&mut self) {
        let Some(id) = self.active else { return };
        let Some((item, job)) = self.parts(id) else {
            return;
        };
        match std::mem::replace(&mut job.step, Step::Ready) {
            Step::Receiving(writer, 0) => {
                writer.finish();
                job.step = Step::Storing(writer);
            }
            Step::Receiving(_, left) => {
                let total = item.total_bytes;
                let reason = format!("incomplete download ({left} of {total} bytes missing)");
                self.finish_file(id, Err(reason));
            }
            Step::AwaitingConfirmation => {
                self.finish_file(id, Ok(()));
            }
            other => job.step = other,
        }
    }

    /// `rfbAbortFileTransfer`: the server gives up the current file.
    pub fn on_abort(&mut self, payload: &[u8]) {
        let Some(id) = self.active else { return };
        let Some(job) = self.jobs.get(&id) else {
            return;
        };
        let concerns_current = match job.step {
            Step::AwaitingAccept | Step::AwaitingHeader => !self.stale_aborts,
            Step::Sending(_) | Step::AwaitingConfirmation | Step::Receiving(..) => true,
            _ => false,
        };
        if concerns_current {
            let reason = decode_error_or(payload, "Transfer aborted by remote server");
            self.finish_file(id, Err(reason));
        }
    }
}

const fn too_many_files(locale: Locale) -> &'static str {
    match locale {
        Locale::Tr => "Klasör okunamadı veya 100.000'den fazla öğe içeriyor",
        Locale::En => "The folder cannot be read or contains more than 100,000 items",
    }
}

const fn too_large(locale: Locale) -> &'static str {
    match locale {
        Locale::Tr => "4 GB'tan büyük",
        Locale::En => "larger than 4 GB",
    }
}

/// Turns the content of a local folder into the tasks of an upload.
fn plan_upload(item: &mut TransferItem, job: &mut Job, tree: FolderTree, locale: Locale) {
    job.step = Step::Ready;
    let Some(root) = job.to_list.pop() else {
        return;
    };
    let remote = |path: &str| {
        path.split('/')
            .fold(root.remote.clone(), |dir, name| join_remote(&dir, name))
    };
    job.tasks
        .push_back(Task::CreateRemoteFolder(root.remote.clone()));
    job.tasks.extend(
        tree.folders
            .iter()
            .map(|path| Task::CreateRemoteFolder(remote(path))),
    );
    job.failures = tree.skipped;
    let mut count = 0;
    for (path, size) in tree.files {
        if size >= u64::from(FT_ERROR_SIZE) {
            job.failures.push(format!("{path}: {}", too_large(locale)));
            continue;
        }
        count += 1;
        item.total_bytes = item.total_bytes.saturating_add(size);
        job.tasks.push_back(Task::File(FileTask {
            local: root.local.join(&path),
            remote: remote(&path),
            name: path,
            size,
        }));
    }
    item.folder = Some(FolderProgress {
        scanned: true,
        files_done: 0,
        files_total: count,
    });
}

/// Adds the content of a remote folder to a download. The names come from the server and must not
/// leave the local folder.
fn plan_download(
    item: &mut TransferItem,
    job: &mut Job,
    folder: &RemoteFolder,
    entries: Vec<RemoteFileEntry>,
    locale: Locale,
) {
    for entry in entries {
        if matches!(entry.name.as_str(), "." | "..") {
            continue;
        }
        let name = format!("{}{}", folder.prefix, entry.name);
        let local = folder.local.join(&entry.name);
        let problem = if !is_plain_file_name(&entry.name, cfg!(windows)) {
            t(locale, "geçersiz ad", "invalid name")
        } else if !job.taken.insert(comparable(&local)) {
            t(
                locale,
                "bu bilgisayarda aynı sayılan bir ad daha var",
                "another name is the same on this computer",
            )
        } else if entry.is_dir {
            if folder.depth < MAX_FOLDER_DEPTH {
                job.to_create.push(local.clone());
                job.to_list.push(RemoteFolder {
                    remote: join_remote(&folder.remote, &entry.name),
                    local,
                    prefix: format!("{name}/"),
                    depth: folder.depth + 1,
                });
                continue;
            }
            t(locale, "çok derin", "too deep")
        } else if entry.size >= u64::from(FT_ERROR_SIZE) {
            too_large(locale)
        } else {
            item.total_bytes = item.total_bytes.saturating_add(entry.size);
            if let Some(progress) = &mut item.folder {
                progress.files_total += 1;
            }
            job.tasks.push_back(Task::File(FileTask {
                name,
                remote: join_remote(&folder.remote, &entry.name),
                local,
                size: entry.size,
            }));
            continue;
        };
        job.failures.push(format!("{name}: {problem}"));
    }
}

/// Windows and macOS treat names that differ only in case as the same.
fn comparable(path: &Path) -> PathBuf {
    if cfg!(any(windows, target_os = "macos")) {
        path.to_string_lossy().to_lowercase().into()
    } else {
        path.to_path_buf()
    }
}

fn abort_packet(reason: &str) -> SessionInput {
    packet(
        FileTransferOp::AbortFileTransfer,
        0,
        0,
        reason.as_bytes().to_vec(),
    )
}
