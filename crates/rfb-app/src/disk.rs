//! Disk access of the file manager on background threads: a slow or unreachable drive must not
//! stop the window.

use std::fs::{File, OpenOptions};
use std::io::{ErrorKind, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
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
    pub fn start(path: PathBuf, offset: u64, total: u64) -> std::io::Result<Self> {
        let (tx, steps) = sync_channel(CHUNKS_AHEAD);
        spawn(move || {
            let last = match read_chunks(&path, offset, total, |chunk| {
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
    path: &Path,
    offset: u64,
    total: u64,
    send: impl Fn(Vec<u8>) -> bool,
) -> std::io::Result<bool> {
    let mut file = File::open(path)?;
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

/// Most files and folders in one folder transfer.
pub const MAX_FOLDER_ENTRIES: usize = 100_000;

/// Deepest folder below the transferred one. Stops folders that contain themselves.
pub const MAX_FOLDER_DEPTH: usize = 64;

/// Content of a local folder. Paths are relative to it and use `/`.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct FolderTree {
    /// Folders below the root, parents first.
    pub folders: Vec<String>,
    /// Files with their size in bytes.
    pub files: Vec<(String, u64)>,
    /// Entries that cannot be sent: links, unreadable folders and names that are not Unicode.
    pub skipped: Vec<String>,
}

/// Lists everything below `root` in the background. `None` means that it is too much.
pub fn scan_folder(root: PathBuf) -> std::io::Result<Receiver<Option<FolderTree>>> {
    let (tx, rx) = channel();
    spawn(move || {
        let _ = tx.send(read_tree(&root));
    })?;
    Ok(rx)
}

fn read_tree(root: &Path) -> Option<FolderTree> {
    let mut tree = FolderTree::default();
    let mut open = vec![(root.to_path_buf(), String::new(), 0)];
    let mut count = 0;
    while let Some((dir, prefix, depth)) = open.pop() {
        let Ok(entries) = std::fs::read_dir(&dir) else {
            tree.skipped.push(if prefix.is_empty() {
                ".".to_owned()
            } else {
                prefix
            });
            continue;
        };
        for entry in entries {
            count += 1;
            if count > MAX_FOLDER_ENTRIES {
                return None;
            }
            let Ok(entry) = entry else {
                tree.skipped.push(format!("{prefix}?"));
                continue;
            };
            let file_name = entry.file_name();
            let path = format!("{prefix}{}", file_name.to_string_lossy());
            // Metadata of a directory entry does not follow links.
            match entry.metadata() {
                Ok(meta) if file_name.to_str().is_some() && meta.is_file() => {
                    tree.files.push((path, meta.len()));
                }
                Ok(meta)
                    if file_name.to_str().is_some()
                        && meta.is_dir()
                        && depth < MAX_FOLDER_DEPTH =>
                {
                    open.push((entry.path(), format!("{path}/"), depth + 1));
                    tree.folders.push(path);
                }
                _ => tree.skipped.push(path),
            }
        }
    }
    tree.files.sort_unstable();
    Some(tree)
}

/// Creates `folders` in the background and returns the ones that could not be created.
pub fn create_folders(folders: Vec<PathBuf>) -> std::io::Result<Receiver<Vec<String>>> {
    let (tx, rx) = channel();
    spawn(move || {
        let failed = folders
            .iter()
            .filter_map(|folder| {
                let err = std::fs::create_dir_all(folder).err()?;
                Some(format!("{}: {err}", folder.display()))
            })
            .collect();
        let _ = tx.send(failed);
    })?;
    Ok(rx)
}

/// Stores a downloaded file in the background. The data goes to a temporary file next to the
/// destination, which only replaces it once everything arrived. Dropping the writer before that
/// deletes the temporary file.
#[derive(Debug)]
pub struct DownloadWriter {
    /// `None` ends the file.
    chunks: Sender<Option<Vec<u8>>>,
    result: Receiver<Result<(), String>>,
}

impl DownloadWriter {
    /// Starts to write the file for `destination`.
    pub fn start(destination: PathBuf) -> std::io::Result<Self> {
        let (chunks, queue) = channel();
        let (tx, result) = channel();
        spawn(move || {
            let stored = store(&destination, &queue);
            if let Some(result) = stored.transpose() {
                let _ = tx.send(result.map_err(|e| e.to_string()));
            }
        })?;
        Ok(Self { chunks, result })
    }

    /// Appends `chunk`. Errors of the disk are reported by [`Self::result`].
    pub fn write(&self, chunk: Vec<u8>) {
        let _ = self.chunks.send(Some(chunk));
    }

    /// Tells the writer that the file is complete.
    pub fn finish(&self) {
        let _ = self.chunks.send(None);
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

/// Returns `Ok(None)` if the download was given up.
fn store(destination: &Path, chunks: &Receiver<Option<Vec<u8>>>) -> std::io::Result<Option<()>> {
    static NUMBER: AtomicU64 = AtomicU64::new(0);
    let number = NUMBER.fetch_add(1, Ordering::Relaxed);
    let temporary =
        destination.with_file_name(format!(".rustvnc-{}-{number}.part", std::process::id()));
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&temporary)?;
    let mut write_all = || {
        while let Ok(chunk) = chunks.recv() {
            let Some(chunk) = chunk else {
                file.flush()?;
                return Ok(Some(()));
            };
            file.write_all(&chunk)?;
        }
        Ok(None)
    };
    let mut result = write_all();
    // Closed before it is renamed or deleted.
    drop(file);
    if matches!(result, Ok(Some(()))) {
        #[cfg(unix)]
        if let Ok(old) = std::fs::metadata(destination) {
            let _ = std::fs::set_permissions(&temporary, old.permissions());
        }
        result = std::fs::rename(&temporary, destination).map(Some);
    }
    if !matches!(result, Ok(Some(()))) {
        let _ = std::fs::remove_file(&temporary);
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn folders_are_listed_with_relative_paths() -> std::io::Result<()> {
        let root = std::env::temp_dir().join(format!("rustvnc-tree-{}", std::process::id()));
        std::fs::create_dir_all(root.join("a/empty"))?;
        std::fs::write(root.join("a/ğ.txt"), "12")?;
        std::fs::write(root.join("top"), "")?;
        let tree = read_tree(&root);
        std::fs::remove_dir_all(&root)?;
        assert_eq!(
            tree,
            Some(FolderTree {
                folders: vec!["a".to_owned(), "a/empty".to_owned()],
                files: vec![("a/ğ.txt".to_owned(), 2), ("top".to_owned(), 0)],
                skipped: Vec::new(),
            })
        );
        Ok(())
    }
}
