//! Disk access of the file manager on background threads: a slow or unreachable drive must not
//! stop the window.

use std::fs::File;
use std::io::{ErrorKind, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::mpsc::{Receiver, Sender, TryRecvError, channel, sync_channel};

/// Chunk size for file upload packets (`64 KiB`).
pub const UPLOAD_CHUNK_BYTES: usize = 64 * 1024;

/// Chunks read ahead of the network.
const CHUNKS_AHEAD: usize = 4;

const FILE_CHANGED: &str = "the local file changed during the upload";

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

fn spawn(work: impl FnOnce() + Send + 'static) -> std::io::Result<()> {
    std::thread::Builder::new()
        .name("rfb-file-disk".to_owned())
        .spawn(work)
        .map(drop)
}

/// Reads the entries of `dir` in the background: directories first, then by name.
pub fn list_directory(dir: PathBuf) -> std::io::Result<Receiver<Vec<LocalFileEntry>>> {
    let (tx, rx) = channel();
    spawn(move || {
        let _ = tx.send(read_directory(&dir));
    })?;
    Ok(rx)
}

fn read_directory(dir: &Path) -> Vec<LocalFileEntry> {
    let mut entries = Vec::new();
    if let Ok(rd) = std::fs::read_dir(dir) {
        for item in rd.flatten() {
            let meta = item.metadata().ok();
            entries.push(LocalFileEntry {
                name: item.file_name().to_string_lossy().into_owned(),
                path: item.path(),
                is_dir: meta.as_ref().is_some_and(std::fs::Metadata::is_dir),
                size: meta.map_or(0, |m| m.len()),
            });
        }
    }
    entries.sort_by_cached_key(|e| (!e.is_dir, e.name.to_ascii_lowercase()));
    entries
}

/// What an [`UploadReader`] has for the network.
#[derive(Debug, PartialEq, Eq)]
pub enum UploadStep {
    /// The disk is slower than the network; ask again later.
    Wait,
    /// The next part of the file.
    Chunk(Vec<u8>),
    /// Everything was read, and the file still has the announced size.
    End,
    /// The file cannot be sent.
    Failed(String),
}

/// Reads a file ahead of the network. Dropping it stops the reading.
#[derive(Debug)]
pub struct UploadReader {
    steps: Receiver<UploadStep>,
}

impl UploadReader {
    /// Starts to read the bytes from `offset` to `total`.
    pub fn start(mut file: File, offset: u64, total: u64) -> std::io::Result<Self> {
        let (tx, steps) = sync_channel(CHUNKS_AHEAD);
        spawn(move || {
            let last = match read_chunks(&mut file, offset, total, |chunk| {
                tx.send(UploadStep::Chunk(chunk)).is_ok()
            }) {
                Ok(true) => UploadStep::End,
                Ok(false) => return,
                Err(err) if err.kind() == ErrorKind::UnexpectedEof => {
                    UploadStep::Failed(FILE_CHANGED.to_owned())
                }
                Err(err) => UploadStep::Failed(err.to_string()),
            };
            let _ = tx.send(last);
        })?;
        Ok(Self { steps })
    }

    /// Returns the next step without waiting for the disk.
    pub fn next(&self) -> UploadStep {
        match self.steps.try_recv() {
            Ok(step) => step,
            Err(TryRecvError::Empty) => UploadStep::Wait,
            Err(TryRecvError::Disconnected) => {
                UploadStep::Failed("the local file cannot be read".to_owned())
            }
        }
    }
}

/// Returns `false` if `send` did not want any more chunks.
fn read_chunks(
    file: &mut File,
    offset: u64,
    total: u64,
    send: impl Fn(Vec<u8>) -> bool,
) -> std::io::Result<bool> {
    if offset > 0 {
        file.seek(SeekFrom::Start(offset))?;
    }
    let mut remaining = total.saturating_sub(offset);
    while remaining > 0 {
        let len =
            usize::try_from(remaining).map_or(UPLOAD_CHUNK_BYTES, |r| r.min(UPLOAD_CHUNK_BYTES));
        let mut chunk = vec![0; len];
        file.read_exact(&mut chunk)?;
        remaining -= len as u64;
        if !send(chunk) {
            return Ok(false);
        }
    }
    if file.metadata()?.len() != total {
        return Err(ErrorKind::UnexpectedEof.into());
    }
    Ok(true)
}

/// Writes a downloaded file in the background. Dropping it closes the file.
#[derive(Debug)]
pub struct DownloadWriter {
    chunks: Option<Sender<Vec<u8>>>,
    result: Receiver<Result<(), String>>,
}

impl DownloadWriter {
    /// Starts to write to `file`.
    pub fn start(mut file: File) -> std::io::Result<Self> {
        let (chunks, queue) = channel::<Vec<u8>>();
        let (tx, result) = channel();
        spawn(move || {
            let written = queue
                .into_iter()
                .try_for_each(|chunk| file.write_all(&chunk))
                .and_then(|()| file.flush());
            // The file is complete and closed when the result arrives.
            drop(file);
            let _ = tx.send(written.map_err(|e| e.to_string()));
        })?;
        Ok(Self {
            chunks: Some(chunks),
            result,
        })
    }

    /// Appends `chunk`. Errors of the disk are reported by [`Self::result`].
    pub fn write(&self, chunk: Vec<u8>) {
        if let Some(chunks) = &self.chunks {
            let _ = chunks.send(chunk);
        }
    }

    /// Tells the writer that no more chunks follow.
    pub fn finish(&mut self) {
        self.chunks = None;
    }

    /// Returns how the writing ended: `Ok` only after [`Self::finish`], errors at any time.
    pub fn result(&self) -> Option<Result<(), String>> {
        match self.result.try_recv() {
            Ok(result) => Some(result),
            Err(TryRecvError::Empty) => None,
            Err(TryRecvError::Disconnected) => {
                Some(Err("the local file cannot be written".to_owned()))
            }
        }
    }
}
