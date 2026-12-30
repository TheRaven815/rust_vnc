//! Log file that is replaced when it becomes too large.
//!
//! `rustvnc.log` is the current file. `rustvnc.1.log`, `rustvnc.2.log` and so on hold older
//! entries, the lowest number being the newest.

use std::fs::{File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, PoisonError};

use tracing::{Event, Subscriber};
use tracing_subscriber::Layer;
use tracing_subscriber::layer::Context;

use crate::logging::{LogEntry, current_hostname, format_log_entry};

const MAX_FILE_BYTES: u64 = 2 * 1024 * 1024;
const OLD_FILES: u32 = 3;

/// Appends to a file and starts a new one when it would exceed the size limit.
#[derive(Debug)]
pub struct RotatingLogFile {
    path: PathBuf,
    file: Option<File>,
    len: u64,
    max_bytes: u64,
    old_files: u32,
}

impl RotatingLogFile {
    /// Opens `path` for appending and creates its folder. Keeps at most `old_files` older files.
    pub fn open(path: &Path, max_bytes: u64, old_files: u32) -> io::Result<Self> {
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir)?;
        }
        let file = open_append(path)?;
        Ok(Self {
            path: path.to_owned(),
            len: file.metadata()?.len(),
            file: Some(file),
            max_bytes,
            old_files,
        })
    }

    /// Writes `line` and a line break.
    pub fn write_line(&mut self, line: &str) -> io::Result<()> {
        let added = line.len() as u64 + 1;
        if self.file.is_none() || (self.len > 0 && self.len + added > self.max_bytes) {
            self.rotate(added)?;
        }
        if let Some(file) = &mut self.file {
            // One write per line keeps the lines of two programs apart.
            file.write_all(format!("{line}\n").as_bytes())?;
            self.len += added;
        }
        Ok(())
    }

    fn rotate(&mut self, added: u64) -> io::Result<()> {
        self.file = None;
        // Another program that uses the same file may have replaced it already.
        let full = std::fs::metadata(&self.path)
            .is_ok_and(|meta| meta.len() > 0 && meta.len() + added > self.max_bytes);
        if full {
            for number in (1..self.old_files).rev() {
                let _ = std::fs::rename(
                    old_path(&self.path, number),
                    old_path(&self.path, number + 1),
                );
            }
            if self.old_files == 0 || std::fs::rename(&self.path, old_path(&self.path, 1)).is_err()
            {
                // The size limit is more important than old entries.
                std::fs::remove_file(&self.path)?;
            }
        }
        let file = open_append(&self.path)?;
        self.len = file.metadata()?.len();
        self.file = Some(file);
        Ok(())
    }
}

fn open_append(path: &Path) -> io::Result<File> {
    let mut options = OpenOptions::new();
    options.append(true).create(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    options.open(path)
}

fn old_path(path: &Path, number: u32) -> PathBuf {
    path.with_extension(format!("{number}.log"))
}

/// Returns the newest entries of the log at `path`, at most about `max_bytes`, oldest first.
/// Includes the newest older file when the current one is short. Empty without a log.
#[must_use]
pub fn read_recent_log(path: &Path, max_bytes: u64) -> String {
    let current = read_end(path, max_bytes);
    let left = max_bytes.saturating_sub(current.len() as u64);
    let mut text = read_end(&old_path(path, 1), left);
    text.push_str(&current);
    text
}

/// Reads whole lines from the end of a file.
fn read_end(path: &Path, max_bytes: u64) -> String {
    let read = || -> io::Result<String> {
        let mut file = File::open(path)?;
        let start = file.metadata()?.len().saturating_sub(max_bytes);
        file.seek(SeekFrom::Start(start))?;
        let mut bytes = Vec::new();
        file.take(max_bytes).read_to_end(&mut bytes)?;
        let text = String::from_utf8_lossy(&bytes);
        Ok(match text.split_once('\n') {
            Some((_, whole_lines)) if start > 0 => whole_lines.to_owned(),
            _ => text.into_owned(),
        })
    };
    read().unwrap_or_default()
}

/// A [`tracing_subscriber::Layer`] that writes events to a [`RotatingLogFile`].
#[derive(Debug)]
pub struct FileLogLayer {
    file: Mutex<RotatingLogFile>,
    host: String,
    process: String,
}

impl FileLogLayer {
    /// Opens the log file at `path` with the default size limits. The name of the program in the
    /// entries is the name of the file.
    pub fn open(path: &Path) -> io::Result<Self> {
        Ok(Self {
            file: Mutex::new(RotatingLogFile::open(path, MAX_FILE_BYTES, OLD_FILES)?),
            host: current_hostname(),
            process: path
                .file_stem()
                .map(|name| name.to_string_lossy().into_owned())
                .unwrap_or_default(),
        })
    }
}

impl<S: Subscriber> Layer<S> for FileLogLayer {
    fn on_event(&self, event: &Event<'_>, _ctx: Context<'_, S>) {
        let entry = LogEntry::from_event(event);
        let line = format_log_entry(&entry, &self.host, &self.process, std::process::id());
        // Messages can contain text from the other computer, which must not look like entries.
        let line = line.replace(|c: char| c.is_control() && c != '\t', " ");
        // A full disk must not disturb the program, and the entry still goes to the console.
        let _ = self
            .file
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .write_line(&line);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tracing_subscriber::layer::SubscriberExt;

    /// Folder that is deleted at the end of the test.
    struct TestDir(PathBuf);

    impl TestDir {
        fn new(name: &str) -> Self {
            let dir =
                std::env::temp_dir().join(format!("rustvnc-log-{name}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            Self(dir)
        }
    }

    impl Drop for TestDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn full_files_are_replaced_and_only_the_newest_are_kept() -> io::Result<()> {
        let dir = TestDir::new("rotate");
        let path = dir.0.join("logs").join("rustvnc.log");
        let mut log = RotatingLogFile::open(&path, 20, 2)?;
        // Two lines of ten bytes fit in each file.
        for number in 0..9 {
            log.write_line(&format!("line-000{number}"))?;
        }
        let read = |path: &Path| std::fs::read_to_string(path);
        assert_eq!(read(&path)?, "line-0008\n");
        assert_eq!(read(&old_path(&path, 1))?, "line-0006\nline-0007\n");
        assert_eq!(read(&old_path(&path, 2))?, "line-0004\nline-0005\n");
        assert!(!old_path(&path, 3).exists());

        // The next start continues the same file.
        drop(log);
        RotatingLogFile::open(&path, 20, 2)?.write_line("line-0009")?;
        assert_eq!(read(&path)?, "line-0008\nline-0009\n");
        Ok(())
    }

    #[test]
    fn a_program_that_shares_the_file_does_not_rotate_it_twice() -> io::Result<()> {
        let dir = TestDir::new("shared");
        let path = dir.0.join("rustvnc.log");
        let mut first = RotatingLogFile::open(&path, 20, 3)?;
        first.write_line("line-0000")?;
        let mut second = RotatingLogFile::open(&path, 20, 3)?;
        first.write_line("line-0001")?;
        first.write_line("line-0002")?;
        second.write_line("line-0003")?;
        second.write_line("line-0004")?;
        assert_eq!(
            read_recent_log(&path, 1000).lines().count(),
            5,
            "every line is still in the two newest files"
        );
        Ok(())
    }

    #[test]
    fn recent_entries_start_with_a_whole_line() -> io::Result<()> {
        let dir = TestDir::new("recent");
        let path = dir.0.join("rustvnc.log");
        assert_eq!(read_recent_log(&path, 100), "");
        let mut log = RotatingLogFile::open(&path, 20, 2)?;
        for number in 0..3 {
            log.write_line(&format!("line-000{number}"))?;
        }
        assert_eq!(
            read_recent_log(&path, 100),
            "line-0000\nline-0001\nline-0002\n"
        );
        assert_eq!(read_recent_log(&path, 25), "line-0001\nline-0002\n");
        Ok(())
    }

    #[test]
    fn text_from_outside_cannot_add_entries() -> io::Result<()> {
        let dir = TestDir::new("inject");
        let path = dir.0.join("rustvnc.log");
        let subscriber = tracing_subscriber::registry().with(FileLogLayer::open(&path)?);
        tracing::subscriber::with_default(subscriber, || {
            tracing::info!(target: "Test", name = "a\r\n<14> forged", "Server name");
        });
        let text = std::fs::read_to_string(&path)?;
        assert_eq!(text.lines().count(), 1);
        assert!(text.contains(" rustvnc["));
        assert!(text.contains("Test: Server name name=a"));
        Ok(())
    }
}
