//! GitHub Releases update checker, HTTPS streaming downloader, SHA-256 verifier,
//! and safe Windows self-update applier (portable `.exe` atomic swap & `.msi` launcher).

#![forbid(unsafe_code)]

use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use rfb_config::{
    AppPaths, ConfigPriority, ConfigRegistry, ReleaseAssetInfo, SemVer, UpdateInstallKind,
    is_trusted_release_url, parse_sha256_sums, select_release_asset, verify_artifact_file,
};
use rfb_core::branding;
use serde::Deserialize;
use sha2::{Digest, Sha256};

/// Maximum update artifact size accepted from GitHub Releases (512 MiB).
const MAX_UPDATE_BYTES: u64 = 512 * 1024 * 1024;

/// Static PowerShell helper used on Windows to replace a running portable `.exe` after exit.
///
/// Receives all inputs strictly through environment variables (`RUSTVNC_PID`, `RUSTVNC_OLD_EXE`,
/// `RUSTVNC_NEW_EXE`) so no file path is ever interpolated into script source code.
#[cfg(target_os = "windows")]
const WINDOWS_APPLY_SCRIPT: &str = r#"
$ErrorActionPreference = 'Stop'
$targetPid = [int]$env:RUSTVNC_PID
$oldExe = $env:RUSTVNC_OLD_EXE
$newExe = $env:RUSTVNC_NEW_EXE
$backupExe = "$oldExe.bak"

for ($i = 0; $i -lt 80; $i++) {
    if (-not (Get-Process -Id $targetPid -ErrorAction SilentlyContinue)) {
        break
    }
    Start-Sleep -Milliseconds 250
}

$swapped = $false
for ($attempt = 0; $attempt -lt 20; $attempt++) {
    try {
        if (Test-Path -LiteralPath $backupExe) {
            Remove-Item -LiteralPath $backupExe -Force -ErrorAction SilentlyContinue
        }
        Move-Item -LiteralPath $oldExe -Destination $backupExe -Force
        Copy-Item -LiteralPath $newExe -Destination $oldExe -Force
        $swapped = $true
        break
    } catch {
        if ((-not (Test-Path -LiteralPath $oldExe)) -and (Test-Path -LiteralPath $backupExe)) {
            Move-Item -LiteralPath $backupExe -Destination $oldExe -Force -ErrorAction SilentlyContinue
        }
        Start-Sleep -Milliseconds 300
    }
}

if ($swapped) {
    Remove-Item -LiteralPath $newExe -Force -ErrorAction SilentlyContinue
    Start-Process -FilePath $oldExe
    Start-Sleep -Milliseconds 500
    Remove-Item -LiteralPath $backupExe -Force -ErrorAction SilentlyContinue
}
"#;

/// Metadata about a newer release discovered on GitHub Releases.
#[derive(Debug, Clone)]
pub struct AvailableUpdate {
    /// Currently installed application version (`branding::APP_VERSION`).
    pub current_version: String,
    /// Latest semantic version string without leading `v` (e.g., `"0.2.0"`).
    pub latest_version: String,
    /// Original GitHub tag name (e.g., `"v0.2.0"`).
    pub tag_name: String,
    /// Release title from GitHub.
    pub release_name: String,
    /// Markdown release notes body.
    pub release_notes: String,
    /// Browser URL for the GitHub release page.
    pub html_url: String,
    /// Optional ISO-8601 publication timestamp.
    pub published_at: Option<String>,
    /// Best matching downloadable artifact for the current OS / install mode.
    pub asset: Option<ReleaseAssetInfo>,
    /// Installation strategy for `asset`.
    pub install_kind: Option<UpdateInstallKind>,
    /// Expected lowercase hex SHA-256 digest parsed from `SHA256SUMS.txt` (if published).
    pub expected_sha256: Option<String>,
}

/// Result of checking GitHub Releases for a newer version.
#[derive(Debug, Clone)]
pub enum UpdateCheckResult {
    /// Current binary is already on the latest (or newer) version, or no release is published yet.
    UpToDate {
        /// Installed version.
        current_version: String,
        /// Latest published version on GitHub, if a release exists.
        latest_version: Option<String>,
        /// Releases web page URL.
        release_url: String,
    },
    /// A strictly newer release is available.
    UpdateAvailable(Box<AvailableUpdate>),
}

/// Verified downloaded update artifact staged in the local cache directory.
#[derive(Debug, Clone)]
pub struct StagedUpdate {
    /// Target release version string.
    pub version: String,
    /// Local path to the downloaded & verified artifact.
    pub file_path: PathBuf,
    /// Strategy to apply this artifact.
    pub install_kind: UpdateInstallKind,
    /// Computed SHA-256 hex digest of `file_path`.
    pub verified_sha256: String,
    /// Whether `verified_sha256` was cross-checked against a published `SHA256SUMS` digest.
    pub checksum_matched: bool,
}

/// Outcome returned by [`apply_staged_update`].
#[derive(Debug, Clone)]
#[allow(dead_code)]
pub enum ApplyOutcome {
    /// External installer or swapper was launched; the running app should exit cleanly now.
    Restarting,
    /// Artifact was verified and saved locally for manual installation.
    SavedOnly(PathBuf),
}

#[derive(Debug, Deserialize)]
struct GitHubReleaseDto {
    tag_name: String,
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    body: Option<String>,
    html_url: String,
    #[serde(default)]
    published_at: Option<String>,
    #[serde(default)]
    assets: Vec<GitHubAssetDto>,
}

#[derive(Debug, Deserialize)]
struct GitHubAssetDto {
    name: String,
    browser_download_url: String,
    #[serde(default)]
    size: u64,
}

/// Returns `true` when background startup update checks are enabled by config and environment.
#[must_use]
pub fn startup_update_check_enabled() -> bool {
    if std::env::var("RUSTVNC_NO_UPDATE_CHECK")
        .is_ok_and(|v| v == "1" || v.eq_ignore_ascii_case("true"))
    {
        return false;
    }
    let mut reg = ConfigRegistry::with_standard_defaults();
    if let Ok(paths) = AppPaths::resolve_default()
        && let Ok(raw) = fs::read_to_string(paths.config_toml_path())
    {
        let _ = reg.load_toml_str(&raw, ConfigPriority::UserSetting, "config.toml");
    }
    reg.get_bool("CheckUpdatesOnStartup").unwrap_or(true)
}

/// Cleans up any leftover `<exe>.bak` file from a previous Windows portable self-update.
pub fn cleanup_previous_update_backup() {
    if let Ok(exe) = std::env::current_exe() {
        let mut bak_os = exe.into_os_string();
        bak_os.push(".bak");
        let bak_path = PathBuf::from(bak_os);
        if bak_path.is_file() {
            let _ = fs::remove_file(&bak_path);
        }
    }
}

/// Detects whether the current Windows executable appears to be installed in a protected
/// directory (e.g., `Program Files`), where an `.msi` upgrade is preferred over portable swap.
#[must_use]
pub fn prefer_msi_installer() -> bool {
    #[cfg(target_os = "windows")]
    {
        if let Ok(exe) = std::env::current_exe() {
            let lower = exe.to_string_lossy().to_ascii_lowercase();
            if lower.contains(r"\program files\") || lower.contains(r"\program files (x86)\") {
                return true;
            }
            if let Some(dir) = exe.parent() {
                let probe = dir.join(format!(".rustvnc-write-probe-{}", std::process::id()));
                match File::create(&probe) {
                    Ok(_) => {
                        let _ = fs::remove_file(&probe);
                    }
                    Err(_) => return true,
                }
            }
        }
        false
    }
    #[cfg(not(target_os = "windows"))]
    {
        false
    }
}

fn build_http_client() -> Result<reqwest::Client, String> {
    let policy = reqwest::redirect::Policy::custom(|attempt| {
        if attempt.previous().len() >= 5 {
            return attempt.error("too many HTTPS redirects");
        }
        if !is_trusted_release_url(attempt.url().as_str()) {
            let blocked_url = attempt.url().to_string();
            return attempt.error(format!(
                "blocked redirect to untrusted host '{blocked_url}'"
            ));
        }
        attempt.follow()
    });

    let roots = rustls::RootCertStore {
        roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
    };
    // Keep the bundled Mozilla trust roots and the same TLS provider as the VNC stack.
    #[allow(deprecated)]
    let provider = rustls::crypto::ring::default_provider();
    let mut tls = rustls::ClientConfig::builder_with_provider(provider.into())
        .with_safe_default_protocol_versions()
        .map_err(|err| format!("failed to configure HTTPS protocol versions: {err}"))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    tls.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];

    reqwest::Client::builder()
        .tls_backend_preconfigured(tls)
        .https_only(true)
        .redirect(policy)
        .connect_timeout(Duration::from_secs(12))
        .timeout(Duration::from_secs(300))
        .user_agent(format!(
            "RustVNC/{} (+https://github.com/{})",
            branding::APP_VERSION,
            branding::GITHUB_REPO
        ))
        .build()
        .map_err(|err| format!("failed to build HTTPS client: {err}"))
}

/// Queries GitHub Releases for the latest stable release of `repo` (e.g., `"TheRaven815/rust_vnc"`).
pub async fn check_for_updates(repo: &str) -> Result<UpdateCheckResult, String> {
    let client = build_http_client()?;
    let api_url = format!("https://api.github.com/repos/{repo}/releases/latest");
    let current_version = branding::APP_VERSION.to_owned();

    let resp = client
        .get(&api_url)
        .header("Accept", "application/vnd.github+json")
        .header("X-GitHub-Api-Version", "2022-11-28")
        .send()
        .await
        .map_err(|err| format!("update check request failed: {err}"))?;

    if resp.status() == reqwest::StatusCode::NOT_FOUND {
        return Ok(UpdateCheckResult::UpToDate {
            current_version,
            latest_version: None,
            release_url: branding::GITHUB_RELEASES_URL.to_owned(),
        });
    }

    if !resp.status().is_success() {
        return Err(format!(
            "GitHub API returned HTTP {} while checking updates",
            resp.status().as_u16()
        ));
    }

    let dto: GitHubReleaseDto = resp
        .json()
        .await
        .map_err(|err| format!("failed to parse GitHub release JSON: {err}"))?;

    let latest_ver = SemVer::parse(&dto.tag_name)
        .ok_or_else(|| format!("invalid release semver tag '{}'", dto.tag_name))?;
    let current_ver = SemVer::parse(&current_version)
        .ok_or_else(|| format!("invalid current semver '{current_version}'"))?;

    let normalized_latest = format!(
        "{}.{}.{}",
        latest_ver.major, latest_ver.minor, latest_ver.patch
    );

    if latest_ver <= current_ver {
        return Ok(UpdateCheckResult::UpToDate {
            current_version,
            latest_version: Some(normalized_latest),
            release_url: dto.html_url,
        });
    }

    let assets: Vec<ReleaseAssetInfo> = dto
        .assets
        .into_iter()
        .map(|a| ReleaseAssetInfo {
            name: a.name,
            download_url: a.browser_download_url,
            size_bytes: a.size,
        })
        .collect();

    let selected = select_release_asset(&assets, std::env::consts::OS, prefer_msi_installer());
    let (asset, install_kind) = match selected {
        Some((a, k)) => (Some(a), Some(k)),
        None => (None, None),
    };

    let expected_sha256 = if let Some(ref target_asset) = asset {
        fetch_expected_sha256(&client, &assets, &target_asset.name).await
    } else {
        None
    };

    let release_name = dto
        .name
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| dto.tag_name.clone());

    Ok(UpdateCheckResult::UpdateAvailable(Box::new(
        AvailableUpdate {
            current_version,
            latest_version: normalized_latest,
            tag_name: dto.tag_name,
            release_name,
            release_notes: dto.body.unwrap_or_default(),
            html_url: dto.html_url,
            published_at: dto.published_at,
            asset,
            install_kind,
            expected_sha256,
        },
    )))
}

async fn fetch_expected_sha256(
    client: &reqwest::Client,
    assets: &[ReleaseAssetInfo],
    target_filename: &str,
) -> Option<String> {
    let sums_asset = assets.iter().find(|a| {
        let lower = a.name.to_ascii_lowercase();
        (lower == "sha256sums.txt" || lower == "sha256sums-windows.txt")
            && is_trusted_release_url(&a.download_url)
    })?;

    let resp = client.get(&sums_asset.download_url).send().await.ok()?;
    if !resp.status().is_success() {
        return None;
    }
    let body = resp.text().await.ok()?;
    let sums = parse_sha256_sums(&body);
    sums.get(target_filename).cloned()
}

/// Streams the selected update asset over HTTPS, reports byte progress, and verifies SHA-256.
#[allow(clippy::too_many_lines)]
pub async fn download_update<F>(
    update: &AvailableUpdate,
    mut on_progress: F,
) -> Result<StagedUpdate, String>
where
    F: FnMut(u64, Option<u64>),
{
    let asset = update
        .asset
        .as_ref()
        .ok_or_else(|| "no compatible downloadable asset found for this platform".to_owned())?;
    let install_kind = update
        .install_kind
        .unwrap_or(UpdateInstallKind::ManualArchive);

    if !is_trusted_release_url(&asset.download_url) {
        return Err(format!(
            "refusing to download update from untrusted URL '{}'",
            asset.download_url
        ));
    }

    let paths = AppPaths::resolve_default()
        .map_err(|err| format!("failed to resolve cache directory: {err}"))?;
    let updates_dir = paths.cache_dir.join("updates");
    fs::create_dir_all(&updates_dir)
        .map_err(|err| format!("failed to create updates cache dir: {err}"))?;

    let safe_name = sanitize_filename(&asset.name);
    let final_path = updates_dir.join(&safe_name);
    let part_path = updates_dir.join(format!("{safe_name}.part"));

    let client = build_http_client()?;
    let mut resp = client
        .get(&asset.download_url)
        .send()
        .await
        .map_err(|err| format!("failed to start update download: {err}"))?;

    if !resp.status().is_success() {
        return Err(format!(
            "download failed with HTTP {}",
            resp.status().as_u16()
        ));
    }

    let total_bytes = resp
        .content_length()
        .or((asset.size_bytes > 0).then_some(asset.size_bytes));
    if let Some(total) = total_bytes
        && total > MAX_UPDATE_BYTES
    {
        return Err(format!(
            "update artifact exceeds safety limit ({total} > {MAX_UPDATE_BYTES} bytes)"
        ));
    }

    let mut file = File::create(&part_path).map_err(|err| {
        format!(
            "failed to create staging file '{}': {err}",
            part_path.display()
        )
    })?;
    let mut hasher = Sha256::new();
    let mut downloaded = 0u64;
    on_progress(0, total_bytes);

    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|err| format!("download stream interrupted: {err}"))?
    {
        downloaded = downloaded.saturating_add(u64::try_from(chunk.len()).unwrap_or(0));
        if downloaded > MAX_UPDATE_BYTES {
            drop(file);
            let _ = fs::remove_file(&part_path);
            return Err("download exceeded maximum allowed artifact size".to_owned());
        }
        file.write_all(&chunk)
            .map_err(|err| format!("failed writing update chunk: {err}"))?;
        hasher.update(&chunk);
        on_progress(downloaded, total_bytes);
    }

    file.flush()
        .map_err(|err| format!("failed flushing staging file: {err}"))?;
    drop(file);

    let computed_sha256 = hex::encode(hasher.finalize());
    let mut checksum_matched = false;

    if let Some(ref expected) = update.expected_sha256 {
        let expected_size = (asset.size_bytes > 0).then_some(asset.size_bytes);
        if let Err(err) = verify_artifact_file(&part_path, expected, expected_size) {
            let _ = fs::remove_file(&part_path);
            return Err(format!("update integrity verification failed: {err}"));
        }
        checksum_matched = true;
    } else if asset.size_bytes > 0 && downloaded != asset.size_bytes {
        let _ = fs::remove_file(&part_path);
        return Err(format!(
            "downloaded size mismatch: expected {} bytes, got {downloaded}",
            asset.size_bytes
        ));
    }

    if final_path.exists() {
        let _ = fs::remove_file(&final_path);
    }
    fs::rename(&part_path, &final_path).map_err(|err| {
        let _ = fs::remove_file(&part_path);
        format!("failed finalizing staged update file: {err}")
    })?;

    Ok(StagedUpdate {
        version: update.latest_version.clone(),
        file_path: final_path,
        install_kind,
        verified_sha256: computed_sha256,
        checksum_matched,
    })
}

/// Applies a verified [`StagedUpdate`] (launches MSI installer or Windows portable swap helper).
pub fn apply_staged_update(staged: &StagedUpdate) -> Result<ApplyOutcome, String> {
    if !staged.file_path.is_file() {
        return Err(format!(
            "staged update file missing: {}",
            staged.file_path.display()
        ));
    }

    match staged.install_kind {
        UpdateInstallKind::WindowsMsi => apply_windows_msi(&staged.file_path),
        UpdateInstallKind::WindowsPortableExe => apply_windows_portable(&staged.file_path),
        UpdateInstallKind::ManualArchive => Ok(ApplyOutcome::SavedOnly(staged.file_path.clone())),
    }
}

#[cfg(target_os = "windows")]
fn apply_windows_msi(msi_path: &Path) -> Result<ApplyOutcome, String> {
    Command::new("msiexec.exe")
        .arg("/i")
        .arg(msi_path)
        .spawn()
        .map_err(|err| format!("failed to launch Windows Installer (msiexec): {err}"))?;
    Ok(ApplyOutcome::Restarting)
}

#[cfg(not(target_os = "windows"))]
#[allow(clippy::unnecessary_wraps)]
fn apply_windows_msi(msi_path: &Path) -> Result<ApplyOutcome, String> {
    Ok(ApplyOutcome::SavedOnly(msi_path.to_path_buf()))
}

#[cfg(target_os = "windows")]
fn apply_windows_portable(new_exe: &Path) -> Result<ApplyOutcome, String> {
    use std::os::windows::process::CommandExt;

    const CREATE_NO_WINDOW: u32 = 0x0800_0000;

    let current_exe = std::env::current_exe()
        .map_err(|err| format!("failed to locate current executable: {err}"))?;
    let script_dir = new_exe
        .parent()
        .ok_or_else(|| "staged update path has no parent directory".to_owned())?;
    let script_path = script_dir.join("apply-update.ps1");
    fs::write(&script_path, WINDOWS_APPLY_SCRIPT)
        .map_err(|err| format!("failed to write Windows updater helper script: {err}"))?;

    Command::new("powershell.exe")
        .creation_flags(CREATE_NO_WINDOW)
        .args([
            "-NoProfile",
            "-NonInteractive",
            "-WindowStyle",
            "Hidden",
            "-ExecutionPolicy",
            "Bypass",
            "-File",
        ])
        .arg(&script_path)
        .env("RUSTVNC_PID", std::process::id().to_string())
        .env("RUSTVNC_OLD_EXE", &current_exe)
        .env("RUSTVNC_NEW_EXE", new_exe)
        .spawn()
        .map_err(|err| format!("failed to launch Windows updater helper: {err}"))?;

    Ok(ApplyOutcome::Restarting)
}

#[cfg(not(target_os = "windows"))]
#[allow(clippy::unnecessary_wraps)]
fn apply_windows_portable(new_exe: &Path) -> Result<ApplyOutcome, String> {
    Ok(ApplyOutcome::SavedOnly(new_exe.to_path_buf()))
}

/// Opens a validated GitHub release URL in the user's default web browser.
pub fn open_release_url(url: &str) -> Result<(), String> {
    if !is_trusted_release_url(url) {
        return Err(format!("refusing to open untrusted URL '{url}'"));
    }

    #[cfg(target_os = "windows")]
    {
        Command::new("rundll32.exe")
            .args(["url.dll,FileProtocolHandler", url])
            .spawn()
            .map_err(|err| format!("failed to open browser: {err}"))?;
    }
    #[cfg(target_os = "macos")]
    {
        Command::new("open")
            .arg(url)
            .spawn()
            .map_err(|err| format!("failed to open browser: {err}"))?;
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        Command::new("xdg-open")
            .arg(url)
            .spawn()
            .map_err(|err| format!("failed to open browser: {err}"))?;
    }
    Ok(())
}

/// Formats a byte count into a human-readable string (`B`, `KB`, `MB`).
#[must_use]
pub fn format_bytes(bytes: u64) -> String {
    const KB: f64 = 1024.0;
    const MB: f64 = 1024.0 * 1024.0;
    #[allow(clippy::cast_precision_loss)]
    let b = bytes as f64;
    if b >= MB {
        format!("{:.1} MB", b / MB)
    } else if b >= KB {
        format!("{:.0} KB", b / KB)
    } else {
        format!("{bytes} B")
    }
}

fn sanitize_filename(name: &str) -> String {
    let base = Path::new(name)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("rustvnc-update.bin");
    let clean: String = base
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_') {
                c
            } else {
                '_'
            }
        })
        .collect();
    if clean.is_empty() || clean == "." || clean == ".." {
        "rustvnc-update.bin".to_owned()
    } else {
        clean
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitize_filename_strips_traversal_and_formats_bytes() {
        assert_eq!(
            sanitize_filename("../../evil/rustvnc-v0.2.0-x64.msi"),
            "rustvnc-v0.2.0-x64.msi"
        );
        assert_eq!(sanitize_filename(".."), "rustvnc-update.bin");
        assert_eq!(format_bytes(512), "512 B");
        assert_eq!(format_bytes(2048), "2 KB");
        assert_eq!(format_bytes(12 * 1024 * 1024), "12.0 MB");
    }
}
