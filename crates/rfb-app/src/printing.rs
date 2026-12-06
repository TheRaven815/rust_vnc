//! Remote Printing spooler & local print queue controller (`EnableRemotePrinting`,
//! `ScalePrintOutput`, `ChangeServerDefaultPrinter`, `PRINTPROGRESSDLG` equivalent).
//!
//! Spools incoming remote print documents (PDF, PostScript, plain text) safely into the
//! user's data directory with filename sanitization and size caps, tracks live job progress,
//! and dispatches documents to the host OS print subsystem (`print` verb on Windows, `lp` on Unix).

use std::path::{Path, PathBuf};

/// Maximum accepted remote print job payload size (32 MiB defensive cap).
pub const MAX_PRINT_JOB_BYTES: usize = 32 * 1024 * 1024;

/// Remote printing preferences (mirrors `RealVNC` `EnableRemotePrinting` / `ScalePrintOutput`).
#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(clippy::struct_excessive_bools)]
pub struct PrintSettings {
    /// Allow remote servers to submit print jobs to this viewer.
    pub enabled: bool,
    /// Scale incoming print output to fit local paper size (`ScalePrintOutput`).
    pub scale_to_fit: bool,
    /// Request remote server to temporarily switch its default printer (`ChangeServerDefaultPrinter`).
    pub change_server_default_printer: bool,
    /// Auto-submit received jobs to the OS default printer without manual confirmation.
    pub auto_print: bool,
    /// Local spool directory for received print documents.
    pub spool_dir: PathBuf,
}

impl Default for PrintSettings {
    fn default() -> Self {
        let spool_dir = rfb_config::AppPaths::resolve_default()
            .map_or_else(|_| std::env::temp_dir(), |p| p.data_dir.join("print_spool"));
        Self {
            enabled: true,
            scale_to_fit: true,
            change_server_default_printer: false,
            auto_print: false,
            spool_dir,
        }
    }
}

/// Lifecycle state of a spooled remote print job.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PrintJobStatus {
    /// Document saved locally and awaiting user confirmation.
    Ready,
    /// Dispatched to the host OS print spooler.
    Printed,
    /// Cancelled by the user.
    Cancelled,
    /// Failed to spool or submit to OS printer.
    Failed,
}

/// Single remote print document tracked in the session print queue.
#[derive(Debug, Clone)]
pub struct PrintJob {
    /// Monotonic local job ID.
    pub id: u64,
    /// Sanitized document title.
    pub document_name: String,
    /// Detected MIME / format label (`"PDF"`, `"PostScript"`, `"Text"`).
    pub format: String,
    /// Spooled file path on disk.
    pub spool_path: PathBuf,
    /// Document size in bytes.
    pub size_bytes: usize,
    /// Current lifecycle state.
    pub status: PrintJobStatus,
    /// Optional status detail or error message.
    pub detail: String,
}

/// Per-session remote printing manager & print progress queue.
#[derive(Debug)]
pub struct RemotePrintManager {
    /// Active remote printing settings.
    pub settings: PrintSettings,
    /// Received print jobs (most recent last).
    pub jobs: Vec<PrintJob>,
    /// Next job identifier.
    next_id: u64,
}

impl Default for RemotePrintManager {
    fn default() -> Self {
        Self::new(PrintSettings::default())
    }
}

impl RemotePrintManager {
    /// Creates a new [`RemotePrintManager`] using `settings`.
    #[must_use]
    pub const fn new(settings: PrintSettings) -> Self {
        Self {
            settings,
            jobs: Vec::new(),
            next_id: 1,
        }
    }

    /// Spools a newly received remote print document onto disk and registers it in the queue.
    pub fn enqueue_document(
        &mut self,
        document_name: &str,
        data: &[u8],
    ) -> Result<&PrintJob, String> {
        if !self.settings.enabled {
            return Err("Remote printing is disabled in settings".to_owned());
        }
        if data.is_empty() {
            return Err("Print job payload is empty".to_owned());
        }
        if data.len() > MAX_PRINT_JOB_BYTES {
            return Err(format!(
                "Print job exceeds {} MiB limit",
                MAX_PRINT_JOB_BYTES / (1024 * 1024)
            ));
        }

        std::fs::create_dir_all(&self.settings.spool_dir)
            .map_err(|e| format!("failed to create print spool dir: {e}"))?;

        let (format, ext) = detect_document_format(document_name, data);
        let safe_stem: String = document_name
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                    c
                } else {
                    '_'
                }
            })
            .take(40)
            .collect();
        let stem = if safe_stem.trim_matches('_').is_empty() {
            "remote_print".to_owned()
        } else {
            safe_stem
        };

        let id = self.next_id;
        self.next_id = self.next_id.saturating_add(1);
        let filename = format!("job_{id}_{stem}.{ext}");
        let spool_path = self.settings.spool_dir.join(filename);

        std::fs::write(&spool_path, data)
            .map_err(|e| format!("failed to write print spool file: {e}"))?;

        let mut job = PrintJob {
            id,
            document_name: document_name.to_owned(),
            format: format.to_owned(),
            spool_path,
            size_bytes: data.len(),
            status: PrintJobStatus::Ready,
            detail: String::new(),
        };

        if self.settings.auto_print {
            match dispatch_to_os_printer(&job.spool_path, self.settings.scale_to_fit) {
                Ok(()) => {
                    job.status = PrintJobStatus::Printed;
                    "Sent to default printer".clone_into(&mut job.detail);
                }
                Err(err) => {
                    job.status = PrintJobStatus::Failed;
                    job.detail = err;
                }
            }
        }

        self.jobs.push(job);
        self.jobs
            .last()
            .ok_or_else(|| "print job queue unexpectedly empty".to_owned())
    }

    /// Sends queued job `job_id` to the host OS default printer.
    pub fn print_job(&mut self, job_id: u64) {
        let scale = self.settings.scale_to_fit;
        if let Some(job) = self.jobs.iter_mut().find(|j| j.id == job_id) {
            match dispatch_to_os_printer(&job.spool_path, scale) {
                Ok(()) => {
                    job.status = PrintJobStatus::Printed;
                    "Submitted to OS print spooler".clone_into(&mut job.detail);
                }
                Err(err) => {
                    job.status = PrintJobStatus::Failed;
                    job.detail = err;
                }
            }
        }
    }

    /// Marks queued job `job_id` as cancelled.
    pub fn cancel_job(&mut self, job_id: u64) {
        if let Some(job) = self.jobs.iter_mut().find(|j| j.id == job_id) {
            job.status = PrintJobStatus::Cancelled;
            "Cancelled by user".clone_into(&mut job.detail);
        }
    }

    /// Number of jobs currently waiting for user action.
    #[must_use]
    pub fn pending_count(&self) -> usize {
        self.jobs
            .iter()
            .filter(|j| j.status == PrintJobStatus::Ready)
            .count()
    }
}

fn detect_document_format(name: &str, data: &[u8]) -> (&'static str, &'static str) {
    if data.starts_with(b"%PDF-") || name.to_ascii_lowercase().ends_with(".pdf") {
        ("PDF", "pdf")
    } else if data.starts_with(b"%!PS") || name.to_ascii_lowercase().ends_with(".ps") {
        ("PostScript", "ps")
    } else {
        ("Text", "txt")
    }
}

/// Dispatches `spool_path` to the host OS default printer using standard OS printing commands.
pub fn dispatch_to_os_printer(spool_path: &Path, scale_to_fit: bool) -> Result<(), String> {
    if !spool_path.exists() {
        return Err("spool file does not exist".to_owned());
    }
    #[cfg(target_os = "windows")]
    {
        let _ = scale_to_fit;
        let path_str = spool_path.to_string_lossy().replace('\'', "''");
        let ps_cmd = format!("Start-Process -FilePath '{path_str}' -Verb Print");
        std::process::Command::new("powershell")
            .args(["-NoProfile", "-WindowStyle", "Hidden", "-Command", &ps_cmd])
            .spawn()
            .map(|_| ())
            .map_err(|e| format!("failed to invoke Windows print verb: {e}"))
    }
    #[cfg(not(target_os = "windows"))]
    {
        let mut cmd = std::process::Command::new("lp");
        if scale_to_fit {
            cmd.args(["-o", "fit-to-page"]);
        }
        cmd.arg(spool_path);
        cmd.spawn()
            .map(|_| ())
            .map_err(|e| format!("failed to invoke lp print spooler: {e}"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn remote_print_manager_spools_pdf_and_tracks_queue() -> Result<(), String> {
        let dir = std::env::temp_dir().join(format!("rustvnc_print_test_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let mut mgr = RemotePrintManager::new(PrintSettings {
            enabled: true,
            scale_to_fit: true,
            change_server_default_printer: false,
            auto_print: false,
            spool_dir: dir.clone(),
        });

        let job = mgr.enqueue_document("../Invoice #42.pdf", b"%PDF-1.7\nhello")?;
        assert_eq!(job.format, "PDF");
        assert_eq!(job.status, PrintJobStatus::Ready);
        assert!(job.spool_path.exists());
        assert!(job.spool_path.starts_with(&dir));
        let id = job.id;
        assert_eq!(mgr.pending_count(), 1);

        mgr.cancel_job(id);
        assert_eq!(mgr.pending_count(), 0);
        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }
}
