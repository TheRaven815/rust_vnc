//! Desktop and CLI entrypoint for `rustvnc` (with single-instance `rustvnc://` & `.vnc` wakeup,
//! OS process hardening `P7.2`, Ed25519 update verification `P7.5`, and redacted diagnostics `P7.6`).

#![forbid(unsafe_code)]
#![cfg_attr(all(windows, not(debug_assertions)), windows_subsystem = "windows")]

mod address_book;
mod annotation;
mod audio;
mod background;
mod clipboard;
mod desktop;
mod dialogs;
mod disk;
mod file_manager;
mod i18n;
mod inbound_ui;
mod input;
mod recorder;
mod screen_copy;
mod session_state;
mod session_ui;
mod settings_ui;
mod theme;
mod tray;
mod updater;
mod viewer;

use std::fmt;
use std::io::{BufRead, Read};
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

use clap::parser::ValueSource;
use clap::{ArgMatches, CommandFactory, FromArgMatches, Parser, Subcommand, ValueEnum};
use ed25519_dalek::VerifyingKey;
use rfb_config::{
    AppPaths, AppStore, ConfigPriority, ConfigRegistry, DiagnosticsBundleInput,
    SignedUpdateManifest, parse_vnc_file, verify_artifact_file, write_redacted_diagnostics_zip,
};
use rfb_core::branding;
use rfb_crypto::EncryptionLevel;
use rfb_hardening::{HardeningConfig, HardeningReport, apply_process_hardening};
use rfb_ipc::logging::{MemoryLogBuffer, current_hostname, init_logging};
use rfb_ipc::{parse_file_uri, parse_vnc_uri, try_forward_to_primary};
use rfb_platform::ParentConsole;
use viewer::{EncodingPreset, LaunchOptions};
use zeroize::Zeroizing;

/// Maximum accepted byte length for a password read via `--password-stdin`.
const MAX_STDIN_PASSWORD_BYTES: usize = 1024;

#[derive(Parser)]
#[command(
    name = branding::APP_NAME,
    version = branding::APP_VERSION,
    about = "Pure-Rust cross-platform VNC Viewer (RFB 3.3–3.8, RA2/RA256, VeNCrypt TLS, ARD, Multi-Session)"
)]
struct Cli {
    /// Log filter level (`error`, `warn`, `info`, `debug`, `trace`).
    #[arg(long, global = true, default_value = "info")]
    log_level: String,

    /// Opt-out of OS process mitigations (`RestrictedMode=false`, equivalent to `RUSTVNC_DISABLE_MITIGATIONS=1`).
    #[arg(long, global = true)]
    no_mitigations: bool,

    #[command(subcommand)]
    command: Option<Command>,
}

impl fmt::Debug for Cli {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Cli")
            .field("log_level", &self.log_level)
            .field("no_mitigations", &self.no_mitigations)
            .field("command", &self.command)
            .finish()
    }
}

/// Preferred encoding CLI option for `rustvnc connect`.
#[derive(Debug, Clone, Copy, ValueEnum)]
enum EncodingArg {
    /// Automatic modern preference order (`Tight`, `ZRLE`, `CopyRect`, `Hextile`, `Zlib`, `Raw`).
    Auto,
    /// Prefer `Tight (7)` + pure-Rust JPEG.
    Tight,
    /// Prefer `ZRLE (16)` tiled zlib compression.
    Zrle,
    /// Prefer `Zlib (6)` persistent stream compression.
    Zlib,
    /// Prefer `TRLE (15)` tiled RLE.
    Trle,
    /// Prefer `Hextile (5)` with `CopyRect` + `Raw` fallback.
    Hextile,
    /// Prefer `RRE (2)` with `CopyRect` + `Raw` fallback.
    Rre,
    /// Prefer `CopyRect (1)` + `Raw (0)`.
    Copyrect,
    /// Uncompressed `Raw (0)` only.
    Raw,
}

impl From<EncodingArg> for EncodingPreset {
    fn from(value: EncodingArg) -> Self {
        match value {
            EncodingArg::Auto => Self::Auto,
            EncodingArg::Tight => Self::Tight,
            EncodingArg::Zrle => Self::Zrle,
            EncodingArg::Zlib => Self::Zlib,
            EncodingArg::Trle => Self::Trle,
            EncodingArg::Hextile => Self::Hextile,
            EncodingArg::Rre => Self::Rre,
            EncodingArg::Copyrect => Self::CopyRect,
            EncodingArg::Raw => Self::Raw,
        }
    }
}

/// Security / encryption policy CLI option.
#[derive(Debug, Clone, Copy, ValueEnum)]
enum EncryptionArg {
    /// Require strong encryption (`RA256`, `RA2`, `VeNCrypt` TLS/X.509).
    AlwaysMaximum,
    /// Prefer encrypted transport, allow unencrypted fallback with confirmation.
    PreferOn,
    /// Prefer classic unencrypted transport, still allow encrypted.
    PreferOff,
    /// Allow only unencrypted transport (`VncAuth`, `None`).
    AlwaysOff,
}

impl From<EncryptionArg> for EncryptionLevel {
    fn from(value: EncryptionArg) -> Self {
        match value {
            EncryptionArg::AlwaysMaximum => Self::AlwaysMaximum,
            EncryptionArg::PreferOn => Self::PreferOn,
            EncryptionArg::PreferOff => Self::PreferOff,
            EncryptionArg::AlwaysOff => Self::AlwaysOff,
        }
    }
}

#[derive(Subcommand)]
enum Command {
    /// Open the Address Book & Multi-Session desktop GUI (default when no subcommand is passed).
    Gui,
    /// Open a `rustvnc://...` URI or `.vnc` file (wakes up existing running instance via IPC).
    Open {
        /// `rustvnc://host:5900` URI or path to a `.vnc` file. The Linux menu entry starts the app
        /// with no target, which opens the Address Book.
        target: Option<String>,
    },
    /// Connect to a remote VNC server and open the GPU viewer window.
    Connect {
        /// Target address (`host`, `host:5900`, `host:1`, `[::1]:5900`, or `rustvnc://...`).
        /// Optional if `--vnc-file` is provided.
        target: Option<String>,
        /// Load connection parameters from a `.vnc` INI profile.
        #[arg(long)]
        vnc_file: Option<PathBuf>,
        /// Username for `RA2`/`RA256`, `VeNCrypt` `Plain`, or Apple `ARD` (env: `VNC_USERNAME`).
        #[arg(short = 'u', long, env = "VNC_USERNAME")]
        username: Option<String>,
        /// Password (prefer `--password-stdin` or `VNC_PASSWORD`).
        #[arg(short = 'p', long, env = "VNC_PASSWORD", hide_env_values = true)]
        password: Option<String>,
        /// Read one password line from standard input (overrides `VNC_PASSWORD`).
        #[arg(long)]
        password_stdin: bool,
        /// Security encryption level policy.
        #[arg(long, value_enum, default_value_t = EncryptionArg::PreferOn)]
        encryption: EncryptionArg,
        /// Proxy setting (`direct`, `system`, `http://[u:p@]host:port`, `socks5://[u:p@]host:port`).
        #[arg(long, default_value = "direct")]
        proxy: String,
        /// Open session in view-only mode (do not send keyboard/pointer events).
        #[arg(long)]
        view_only: bool,
        /// Request a shared session in `ClientInit` (true by default).
        #[arg(long, default_value_t = true, action = clap::ArgAction::Set)]
        shared: bool,
        /// Preferred framebuffer encoding order.
        #[arg(long, value_enum, default_value_t = EncodingArg::Auto)]
        encoding: EncodingArg,
    },
    /// Listen for an incoming Reverse VNC server connection (default `127.0.0.1:5500`).
    Listen {
        /// Local bind address (`host:port`).
        #[arg(long, default_value = "127.0.0.1:5500")]
        bind: String,
        /// Optional username if the remote server requests `RA2`/`VeNCrypt` auth.
        #[arg(short = 'u', long, env = "VNC_USERNAME")]
        username: Option<String>,
        /// Optional password (prefer `--password-stdin` or `VNC_PASSWORD`).
        #[arg(short = 'p', long, env = "VNC_PASSWORD", hide_env_values = true)]
        password: Option<String>,
        /// Read one password line from standard input (overrides `VNC_PASSWORD`).
        #[arg(long)]
        password_stdin: bool,
        /// Security encryption level policy.
        #[arg(long, value_enum, default_value_t = EncryptionArg::PreferOn)]
        encryption: EncryptionArg,
        /// Open incoming session in view-only mode.
        #[arg(long)]
        view_only: bool,
    },
    /// Scan the local network for `_rfb._tcp.local.` VNC servers using mDNS / Bonjour.
    Discover {
        /// Scan duration in seconds.
        #[arg(long, default_value_t = 3)]
        timeout_secs: u64,
    },
    /// Export a secret-redacted diagnostics ZIP bundle (logs, config summary, system info).
    Diagnostics {
        /// Destination `.zip` file path (defaults to `<data_dir>/rustvnc-diagnostics-<ts>.zip`).
        #[arg(short = 'o', long)]
        output: Option<PathBuf>,
    },
    /// Check GitHub Releases for a newer version and optionally download & install it.
    Update {
        /// Download, verify SHA-256, and apply the update if a newer release is available.
        #[arg(long)]
        install: bool,
    },
    /// Verify an Ed25519-signed update manifest JSON and (optionally) a downloaded artifact SHA-256.
    VerifyUpdate {
        /// Path to the signed update manifest JSON file.
        #[arg(long)]
        manifest: PathBuf,
        /// 64-char hex-encoded 32-byte Ed25519 release verifying key.
        #[arg(long)]
        pubkey_hex: String,
        /// Optional target triple to look up (defaults to current host triple).
        #[arg(long)]
        target: Option<String>,
        /// Optional local downloaded installer/binary to verify against the manifest's SHA-256.
        #[arg(long)]
        artifact: Option<PathBuf>,
    },
    /// Print build, branding, process hardening, paths, and startup log diagnostics.
    Info,
}

impl fmt::Debug for Command {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Gui => f.write_str("Gui"),
            Self::Open { target } => f.debug_struct("Open").field("target", target).finish(),
            Self::Connect {
                target,
                vnc_file,
                username,
                password,
                password_stdin,
                encryption,
                proxy,
                view_only,
                shared,
                encoding,
            } => f
                .debug_struct("Connect")
                .field("target", target)
                .field("vnc_file", vnc_file)
                .field("username", username)
                .field("password", &password.as_ref().map(|_| "[REDACTED]"))
                .field("password_stdin", password_stdin)
                .field("encryption", encryption)
                .field("proxy", proxy)
                .field("view_only", view_only)
                .field("shared", shared)
                .field("encoding", encoding)
                .finish(),
            Self::Listen {
                bind,
                username,
                password,
                password_stdin,
                encryption,
                view_only,
            } => f
                .debug_struct("Listen")
                .field("bind", bind)
                .field("username", username)
                .field("password", &password.as_ref().map(|_| "[REDACTED]"))
                .field("password_stdin", password_stdin)
                .field("encryption", encryption)
                .field("view_only", view_only)
                .finish(),
            Self::Discover { timeout_secs } => f
                .debug_struct("Discover")
                .field("timeout_secs", timeout_secs)
                .finish(),
            Self::Diagnostics { output } => f
                .debug_struct("Diagnostics")
                .field("output", output)
                .finish(),
            Self::Update { install } => f.debug_struct("Update").field("install", install).finish(),
            Self::VerifyUpdate {
                manifest,
                pubkey_hex,
                target,
                artifact,
            } => f
                .debug_struct("VerifyUpdate")
                .field("manifest", manifest)
                .field("pubkey_hex", pubkey_hex)
                .field("target", target)
                .field("artifact", artifact)
                .finish(),
            Self::Info => f.write_str("Info"),
        }
    }
}

/// Reads a single password line from `reader`, stripping only trailing `\r\n` or `\n` and
/// preserving all other whitespace. Never includes password content in error messages.
fn read_password_line(
    reader: &mut dyn BufRead,
    max_bytes: usize,
) -> Result<Zeroizing<String>, String> {
    let mut raw = Zeroizing::new(Vec::new());
    let limit = (max_bytes as u64).saturating_add(3);
    reader
        .take(limit)
        .read_until(b'\n', &mut raw)
        .map_err(|err| format!("failed to read password from stdin: {err}"))?;
    if raw.ends_with(b"\n") {
        raw.pop();
        if raw.ends_with(b"\r") {
            raw.pop();
        }
    }
    if raw.len() > max_bytes {
        return Err(format!(
            "password from stdin exceeds maximum length ({max_bytes} bytes)"
        ));
    }
    if raw.is_empty() {
        return Err("password from stdin is empty".to_owned());
    }
    let bytes = std::mem::take(&mut *raw);
    let text = String::from_utf8(bytes)
        .map_err(|_| "password from stdin is not valid UTF-8".to_owned())?;
    Ok(Zeroizing::new(text))
}

/// Resolves the CLI password from `-p`/`--password`, `VNC_PASSWORD`, and `--password-stdin`.
fn resolve_cli_password(
    password: Option<String>,
    password_source: Option<ValueSource>,
    password_stdin: bool,
    stdin_reader: &mut dyn BufRead,
) -> Result<(Zeroizing<String>, Vec<String>), String> {
    let from_cli = password_source == Some(ValueSource::CommandLine);
    if from_cli && password_stdin {
        return Err("cannot use --password (-p) together with --password-stdin".to_owned());
    }
    if password_stdin {
        // Explicit CLI `--password-stdin` wins over `VNC_PASSWORD`.
        drop(password.map(Zeroizing::new));
        let pw = read_password_line(stdin_reader, MAX_STDIN_PASSWORD_BYTES)?;
        return Ok((pw, Vec::new()));
    }
    let mut warnings = Vec::new();
    if from_cli {
        warnings.push(
            "WARNING: passing a password with -p/--password can expose it to other users in the process list; use --password-stdin or VNC_PASSWORD instead."
                .to_owned(),
        );
    }
    Ok((Zeroizing::new(password.unwrap_or_default()), warnings))
}

fn subcommand_password_source(matches: &ArgMatches, subcmd: &str) -> Option<ValueSource> {
    matches
        .subcommand_matches(subcmd)
        .and_then(|m| m.value_source("password"))
}

fn main() -> ExitCode {
    updater::cleanup_previous_update_backup();
    let matches = match Cli::command().try_get_matches() {
        Ok(matches) => matches,
        Err(err) => {
            // Help, version and usage errors.
            let _console = ParentConsole::attach();
            err.exit()
        }
    };
    let connect_pw_source = subcommand_password_source(&matches, "connect");
    let listen_pw_source = subcommand_password_source(&matches, "listen");
    let cli = match Cli::from_arg_matches(&matches) {
        Ok(c) => c,
        Err(err) => err.exit(),
    };
    // The windows must outlive a terminal they were started from, so commands that open one
    // disconnect again before that.
    let console = matches
        .subcommand_name()
        .is_some_and(|name| name != "gui")
        .then(ParentConsole::attach);
    let log_buf = init_logging(&cli.log_level, 256);

    let is_gui_cmd = matches!(
        cli.command,
        None | Some(
            Command::Gui | Command::Open { .. } | Command::Connect { .. } | Command::Listen { .. }
        )
    );
    let hardening_report = init_process_hardening(cli.no_mitigations, is_gui_cmd);

    match cli.command.unwrap_or(Command::Gui) {
        Command::Info => run_info(&log_buf, &hardening_report),
        Command::Gui | Command::Open { target: None } => {
            run_gui(LaunchOptions::default(), log_buf, hardening_report, console)
        }
        Command::Open {
            target: Some(target),
        } => run_open(&target, log_buf, hardening_report, console),
        Command::Connect {
            target,
            vnc_file,
            username,
            password,
            password_stdin,
            encryption,
            proxy,
            view_only,
            shared,
            encoding,
        } => run_connect(
            ConnectCliArgs {
                target,
                vnc_file,
                username,
                password,
                password_source: connect_pw_source,
                password_stdin,
                encryption,
                proxy,
                view_only,
                shared,
                encoding,
            },
            log_buf,
            hardening_report,
            console,
        ),
        Command::Listen {
            bind,
            username,
            password,
            password_stdin,
            encryption,
            view_only,
        } => run_listen(
            ListenCliArgs {
                bind,
                username,
                password,
                password_source: listen_pw_source,
                password_stdin,
                encryption,
                view_only,
            },
            log_buf,
            hardening_report,
            console,
        ),
        Command::Discover { timeout_secs } => run_discover(timeout_secs),
        Command::Diagnostics { output } => run_diagnostics(output, &log_buf, &hardening_report),
        Command::Update { install } => run_update(install),
        Command::VerifyUpdate {
            manifest,
            pubkey_hex,
            target,
            artifact,
        } => run_verify_update(
            &manifest,
            &pubkey_hex,
            target.as_deref(),
            artifact.as_deref(),
        ),
    }
}

struct ConnectCliArgs {
    target: Option<String>,
    vnc_file: Option<PathBuf>,
    username: Option<String>,
    password: Option<String>,
    password_source: Option<ValueSource>,
    password_stdin: bool,
    encryption: EncryptionArg,
    proxy: String,
    view_only: bool,
    shared: bool,
    encoding: EncodingArg,
}

fn run_connect(
    args: ConnectCliArgs,
    log_buf: MemoryLogBuffer,
    hardening_report: HardeningReport,
    console: Option<ParentConsole>,
) -> ExitCode {
    let mut stdin = std::io::stdin().lock();
    let (resolved_password, warnings) = match resolve_cli_password(
        args.password,
        args.password_source,
        args.password_stdin,
        &mut stdin,
    ) {
        Ok(res) => res,
        Err(err) => {
            eprintln!("Invalid password option: {err}");
            return ExitCode::FAILURE;
        }
    };
    drop(stdin);
    for warning in warnings {
        eprintln!("{warning}");
    }

    let mut opts = LaunchOptions {
        target: args.target.unwrap_or_default(),
        username: args.username.unwrap_or_default(),
        password: resolved_password,
        encryption: args.encryption.into(),
        proxy_setting: args.proxy,
        shared: args.shared,
        view_only: args.view_only,
        encoding: args.encoding.into(),
        auto_connect: true,
        ..LaunchOptions::default()
    };

    if let Some(path) = args.vnc_file
        && let Err(err) = apply_vnc_file(&path, &mut opts)
    {
        eprintln!("Failed to load .vnc file '{}': {err}", path.display());
        return ExitCode::FAILURE;
    }

    if opts.target.is_empty() {
        eprintln!("Missing target address (provide <target> or --vnc-file <path>)");
        return ExitCode::FAILURE;
    }
    run_gui(opts, log_buf, hardening_report, console)
}

struct ListenCliArgs {
    bind: String,
    username: Option<String>,
    password: Option<String>,
    password_source: Option<ValueSource>,
    password_stdin: bool,
    encryption: EncryptionArg,
    view_only: bool,
}

fn run_listen(
    args: ListenCliArgs,
    log_buf: MemoryLogBuffer,
    hardening_report: HardeningReport,
    console: Option<ParentConsole>,
) -> ExitCode {
    let mut stdin = std::io::stdin().lock();
    let (resolved_password, warnings) = match resolve_cli_password(
        args.password,
        args.password_source,
        args.password_stdin,
        &mut stdin,
    ) {
        Ok(res) => res,
        Err(err) => {
            eprintln!("Invalid password option: {err}");
            return ExitCode::FAILURE;
        }
    };
    drop(stdin);
    for warning in warnings {
        eprintln!("{warning}");
    }
    run_gui(
        LaunchOptions {
            username: args.username.unwrap_or_default(),
            password: resolved_password,
            encryption: args.encryption.into(),
            view_only: args.view_only,
            auto_listen: true,
            listen_bind: args.bind,
            ..LaunchOptions::default()
        },
        log_buf,
        hardening_report,
        console,
    )
}

fn run_info(log_buf: &MemoryLogBuffer, hardening_report: &HardeningReport) -> ExitCode {
    println!("{} v{}", branding::APP_DISPLAY_NAME, branding::APP_VERSION);
    println!("URI scheme : {}://", branding::URI_SCHEME);
    println!("Default RFB: {}", branding::DEFAULT_RFB_PORT);
    println!("Reverse VNC: {}", branding::DEFAULT_REVERSE_PORT);
    println!("Security   : RA256, RA2, VeNCrypt (TLS/X.509), Apple ARD, VncAuth, None");
    println!("Encodings  : Tight (JPEG), ZRLE, TRLE, Zlib, Hextile, CopyRect, RRE, Raw");
    println!(
        "Channels   : ExtendedClipboard, FileTransfer, TextChat, QEMU Audio, XVP, AVI Recorder"
    );
    println!(
        "Accelerators: turbojpeg={}, h264={}",
        cfg!(feature = "turbojpeg"),
        cfg!(feature = "h264")
    );
    println!(
        "Hardening  : restricted_mode={} ({} applied)",
        hardening_report.restricted_mode_enabled,
        hardening_report.applied_count()
    );
    for policy in &hardening_report.policies {
        println!(
            "  - {} [{:?}]: {}",
            policy.name, policy.status, policy.detail
        );
    }
    if let Ok(paths) = AppPaths::resolve_default() {
        println!("Config TOML: {}", paths.config_toml_path().display());
        println!("SQLite DB  : {}", paths.sqlite_db_path().display());
        println!("Vault path : {}", paths.vault_path().display());
    }
    let mut stdout = std::io::stdout().lock();
    let _ = log_buf.snapshot_into(
        &mut stdout,
        &current_hostname(),
        branding::APP_NAME,
        std::process::id(),
    );
    ExitCode::SUCCESS
}

fn init_process_hardening(
    cli_no_mitigations: bool,
    allow_dynamic_code_for_gpu: bool,
) -> HardeningReport {
    let mut reg = ConfigRegistry::with_standard_defaults();
    let mut allowed_write_paths = Vec::new();
    if let Ok(paths) = AppPaths::resolve_default() {
        if let Ok(raw_toml) = std::fs::read_to_string(paths.config_toml_path()) {
            let _ = reg.load_toml_str(&raw_toml, ConfigPriority::UserSetting, "config.toml");
        }
        // Off by default: file transfer, `.vnc` files and links opened in the browser need the
        // user's own folders, which the sandbox hides.
        if reg.get_bool("FilesystemSandbox") == Some(true) {
            // The sandbox can only allow folders that already exist.
            if let Err(err) = paths.ensure_dirs() {
                tracing::warn!(target: "Hardening", %err, "Failed to create application folders");
            }
            allowed_write_paths = vec![paths.config_dir, paths.data_dir, paths.cache_dir];
        }
    }

    let restricted_mode = !cli_no_mitigations && reg.get_bool("RestrictedMode").unwrap_or(true);
    apply_process_hardening(&HardeningConfig {
        restricted_mode,
        allow_dynamic_code_for_gpu,
        allowed_read_paths: Vec::new(),
        allowed_write_paths,
    })
}

fn run_diagnostics(
    output: Option<PathBuf>,
    log_buf: &MemoryLogBuffer,
    hardening_report: &HardeningReport,
) -> ExitCode {
    let paths = match AppPaths::resolve_default() {
        Ok(p) => p,
        Err(err) => {
            eprintln!("Failed to resolve application directories: {err}");
            return ExitCode::FAILURE;
        }
    };
    let _ = paths.ensure_dirs();

    let mut reg = ConfigRegistry::with_standard_defaults();
    if let Ok(raw_toml) = std::fs::read_to_string(paths.config_toml_path()) {
        let _ = reg.load_toml_str(&raw_toml, ConfigPriority::UserSetting, "config.toml");
    }
    let config_summary = reg.export_user_toml().unwrap_or_default();

    let mut log_bytes = Vec::new();
    let _ = log_buf.snapshot_into(
        &mut log_bytes,
        &current_hostname(),
        branding::APP_NAME,
        std::process::id(),
    );
    let logs_text = String::from_utf8_lossy(&log_bytes).into_owned();

    let bookmarks_json = AppStore::open(&paths.sqlite_db_path())
        .and_then(|s| s.list_bookmarks())
        .and_then(|list| {
            serde_json::to_string_pretty(&list)
                .map_err(|e| rfb_config::ConfigError::Parse(e.to_string()))
        })
        .unwrap_or_else(|_| "[]".to_owned());

    let stamp = time::OffsetDateTime::now_utc().unix_timestamp();
    let out_path = output.unwrap_or_else(|| {
        paths
            .data_dir
            .join(format!("rustvnc-diagnostics-{stamp}.zip"))
    });

    let input = DiagnosticsBundleInput {
        app_version: branding::APP_VERSION.to_owned(),
        os: std::env::consts::OS.to_owned(),
        arch: std::env::consts::ARCH.to_owned(),
        hardening_report_json: serde_json::to_string(hardening_report).ok(),
        config_summary,
        logs_text,
        bookmarks_json,
        build_features: vec![
            format!("turbojpeg={}", cfg!(feature = "turbojpeg")),
            format!("h264={}", cfg!(feature = "h264")),
        ],
    };

    match write_redacted_diagnostics_zip(&out_path, &input) {
        Ok(bytes) => {
            println!(
                "Redacted diagnostics ZIP written to {} ({bytes} bytes)",
                out_path.display()
            );
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("Failed to write diagnostics bundle: {err}");
            ExitCode::FAILURE
        }
    }
}

fn run_verify_update(
    manifest_path: &std::path::Path,
    pubkey_hex: &str,
    target: Option<&str>,
    artifact_path: Option<&std::path::Path>,
) -> ExitCode {
    let raw_key = match hex::decode(pubkey_hex.trim()) {
        Ok(k) => k,
        Err(err) => {
            eprintln!("Invalid hex public key: {err}");
            return ExitCode::FAILURE;
        }
    };
    let Ok(key_arr) = <[u8; 32]>::try_from(raw_key.as_slice()) else {
        eprintln!("Ed25519 verifying key must be exactly 32 bytes (64 hex chars)");
        return ExitCode::FAILURE;
    };
    let vk = match VerifyingKey::from_bytes(&key_arr) {
        Ok(vk) => vk,
        Err(err) => {
            eprintln!("Invalid Ed25519 public key: {err}");
            return ExitCode::FAILURE;
        }
    };

    let raw_manifest = match std::fs::read_to_string(manifest_path) {
        Ok(s) => s,
        Err(err) => {
            eprintln!(
                "Failed to read manifest '{}': {err}",
                manifest_path.display()
            );
            return ExitCode::FAILURE;
        }
    };
    let signed: SignedUpdateManifest = match serde_json::from_str(&raw_manifest) {
        Ok(m) => m,
        Err(err) => {
            eprintln!("Invalid signed update manifest JSON: {err}");
            return ExitCode::FAILURE;
        }
    };

    let now_unix = time::OffsetDateTime::now_utc().unix_timestamp();
    let manifest = match signed.verify_ed25519(&vk, now_unix) {
        Ok(m) => m,
        Err(err) => {
            eprintln!("Update manifest verification FAILED: {err}");
            return ExitCode::FAILURE;
        }
    };

    let is_newer = manifest
        .is_newer_than(branding::APP_VERSION)
        .unwrap_or(false);
    println!(
        "Signature VALID — release v{} (channel: {}, newer_than_current={is_newer})",
        manifest.version, manifest.channel
    );

    if let Some(art_path) = artifact_path {
        let host_target = default_host_target();
        let lookup = target.unwrap_or(host_target);
        let Some(entry) = manifest.artifact_for_target(lookup) else {
            eprintln!("No artifact entry found in manifest for target '{lookup}'");
            return ExitCode::FAILURE;
        };
        match verify_artifact_file(art_path, &entry.sha256_hex, Some(entry.size_bytes)) {
            Ok(digest) => {
                println!(
                    "Artifact SHA-256 VALID ({lookup}): {digest} ({} bytes)",
                    entry.size_bytes
                );
            }
            Err(err) => {
                eprintln!("Artifact verification FAILED: {err}");
                return ExitCode::FAILURE;
            }
        }
    }

    ExitCode::SUCCESS
}

fn run_update(install: bool) -> ExitCode {
    let Ok(rt) = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    else {
        eprintln!("Failed to start Tokio runtime");
        return ExitCode::FAILURE;
    };

    println!(
        "Checking GitHub Releases ({}) for updates (current: v{})...",
        branding::GITHUB_REPO,
        branding::APP_VERSION
    );

    match rt.block_on(updater::check_for_updates(branding::GITHUB_REPO)) {
        Ok(updater::UpdateCheckResult::UpToDate {
            current_version,
            latest_version,
            ..
        }) => {
            if let Some(latest) = latest_version {
                println!("RustVNC v{current_version} is up to date (latest: v{latest}).");
            } else {
                println!(
                    "RustVNC v{current_version} is installed; no release published on GitHub yet."
                );
            }
            ExitCode::SUCCESS
        }
        Ok(updater::UpdateCheckResult::UpdateAvailable(update)) => {
            println!(
                "Update available: v{} -> v{} ({})",
                update.current_version, update.latest_version, update.html_url
            );
            if !install {
                println!("Run `rustvnc update --install` to download, verify, and apply it.");
                return ExitCode::SUCCESS;
            }
            println!("Downloading release artifact...");
            match rt.block_on(updater::download_update(&update, |_, _| {})) {
                Ok(staged) => {
                    println!(
                        "Verified artifact (SHA-256: {}): {}",
                        staged.verified_sha256,
                        staged.file_path.display()
                    );
                    match updater::apply_staged_update(&staged) {
                        Ok(updater::ApplyOutcome::Restarting) => {
                            println!("Update installer launched; exiting to apply update...");
                            ExitCode::SUCCESS
                        }
                        Ok(updater::ApplyOutcome::SavedOnly(path)) => {
                            println!("Saved verified update package to {}", path.display());
                            ExitCode::SUCCESS
                        }
                        Err(err) => {
                            eprintln!("Failed to apply update: {err}");
                            ExitCode::FAILURE
                        }
                    }
                }
                Err(err) => {
                    eprintln!("Update download failed: {err}");
                    ExitCode::FAILURE
                }
            }
        }
        Err(err) => {
            eprintln!("Update check failed: {err}");
            ExitCode::FAILURE
        }
    }
}

const fn default_host_target() -> &'static str {
    if cfg!(all(target_os = "windows", target_arch = "x86_64")) {
        "x86_64-pc-windows-msvc"
    } else if cfg!(all(target_os = "linux", target_arch = "x86_64")) {
        "x86_64-unknown-linux-gnu"
    } else if cfg!(target_os = "macos") {
        "universal-apple-darwin"
    } else {
        "unknown"
    }
}

fn run_open(
    target: &str,
    log_buf: MemoryLogBuffer,
    hardening_report: HardeningReport,
    console: Option<ParentConsole>,
) -> ExitCode {
    let Ok(rt) = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    else {
        eprintln!("Failed to start Tokio runtime");
        return ExitCode::FAILURE;
    };

    // Single-instance IPC handoff (`P4.1.5`): wake up existing desktop window if already running.
    if let Ok(paths) = AppPaths::resolve_default() {
        let desc = paths.data_dir.join("instance.json");
        if let Ok(true) = rt.block_on(try_forward_to_primary(&desc, target)) {
            return ExitCode::SUCCESS;
        }
    }

    let mut opts = LaunchOptions {
        auto_connect: true,
        ..LaunchOptions::default()
    };
    if let Some(uri) = parse_vnc_uri(target) {
        opts.target = uri.target_string();
        if let Some(u) = uri.username {
            opts.username = u;
        }
        if let Some(enc) = uri.encryption.as_deref().and_then(EncryptionLevel::parse) {
            opts.encryption = sanitize_cli_external_encryption(enc, "URI");
        }
        if let Some(vo) = uri.view_only {
            opts.view_only = vo;
        }
        if let Some(sh) = uri.shared {
            opts.shared = sh;
        }
    } else {
        let path = parse_file_uri(target).unwrap_or_else(|| PathBuf::from(target));
        if path.exists() {
            if let Err(err) = apply_vnc_file(&path, &mut opts) {
                eprintln!("Failed to load .vnc file '{target}': {err}");
                return ExitCode::FAILURE;
            }
        } else {
            target.clone_into(&mut opts.target);
        }
    }

    drop(console);
    if let Err(err) = viewer::run_app_window(rt.handle(), opts, log_buf, hardening_report) {
        eprintln!("Viewer error: {err}");
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}

fn apply_vnc_file(path: &std::path::Path, opts: &mut LaunchOptions) -> Result<(), String> {
    let raw = std::fs::read_to_string(path).map_err(|e| e.to_string())?;
    let vnc = parse_vnc_file(&raw).map_err(|e| e.to_string())?;
    if opts.target.is_empty() {
        opts.target = vnc.effective_target();
    }
    if opts.username.is_empty()
        && let Some(u) = vnc.username
    {
        opts.username = u;
    }
    if opts.password.is_empty()
        && let Some(pw) = vnc.password
    {
        opts.password = pw;
    }
    if let Some(enc_str) = vnc.encryption.as_deref()
        && let Some(parsed) = EncryptionLevel::parse(enc_str)
    {
        opts.encryption = sanitize_cli_external_encryption(parsed, ".vnc file");
    }
    if let Some(vo) = vnc.view_only {
        opts.view_only = vo;
    }
    if let Some(sh) = vnc.shared {
        opts.shared = sh;
    }
    Ok(())
}

fn sanitize_cli_external_encryption(requested: EncryptionLevel, source: &str) -> EncryptionLevel {
    if requested == EncryptionLevel::AlwaysOff {
        eprintln!(
            "WARNING: {source} requested Encryption=AlwaysOff; downgrading to PreferOff so interactive confirmation is required."
        );
        EncryptionLevel::PreferOff
    } else {
        requested
    }
}

fn run_discover(timeout_secs: u64) -> ExitCode {
    let Ok(rt) = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    else {
        eprintln!("Failed to start Tokio runtime");
        return ExitCode::FAILURE;
    };

    println!("Scanning LAN for VNC servers (_rfb._tcp.local.) for {timeout_secs}s...");
    match rt.block_on(rfb_transport::discover_vnc_servers(Duration::from_secs(
        timeout_secs.max(1),
    ))) {
        Ok(servers) => {
            if servers.is_empty() {
                println!("No VNC servers advertised via mDNS on the local network.");
            } else {
                for srv in servers {
                    println!(
                        "  - {} -> {} (host: {})",
                        srv.name,
                        srv.target_string(),
                        srv.hostname
                    );
                }
            }
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("mDNS discovery failed: {err}");
            ExitCode::FAILURE
        }
    }
}

fn run_gui(
    options: LaunchOptions,
    log_buf: MemoryLogBuffer,
    hardening_report: HardeningReport,
    console: Option<ParentConsole>,
) -> ExitCode {
    let rt = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(err) => {
            eprintln!("Failed to start Tokio runtime: {err}");
            return ExitCode::FAILURE;
        }
    };

    drop(console);
    if let Err(err) = viewer::run_app_window(rt.handle(), options, log_buf, hardening_report) {
        tracing::error!(target: "Viewer", %err, "Viewer exited with error");
        eprintln!("Viewer error: {err}");
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn open_without_a_target_is_accepted_for_the_linux_menu_entry() {
        let parsed = Cli::try_parse_from(["rustvnc", "open"]).map(|cli| cli.command);
        assert!(matches!(parsed, Ok(Some(Command::Open { target: None }))));
    }

    #[test]
    fn password_stdin_preserves_whitespace_and_rejects_empty_invalid_utf8_and_oversized() {
        let mut crlf = std::io::Cursor::new(b"  pass word \t\r\nignored\n".as_slice());
        assert_eq!(
            read_password_line(&mut crlf, 64)
                .ok()
                .as_deref()
                .map(String::as_str),
            Some("  pass word \t")
        );

        let mut empty = std::io::Cursor::new(b"\n".as_slice());
        assert!(read_password_line(&mut empty, 64).is_err());

        let mut bad = std::io::Cursor::new(&[0xC3u8, 0x28, b'\n'][..]);
        let err = read_password_line(&mut bad, 64).err().unwrap_or_default();
        assert!(err.contains("UTF-8"));

        let over = format!("{}\n", "x".repeat(65));
        let mut long = std::io::Cursor::new(over.as_bytes());
        assert!(read_password_line(&mut long, 64).is_err());
    }

    #[test]
    fn cli_password_precedence_warnings_help_and_redacted_debug()
    -> Result<(), Box<dyn std::error::Error>> {
        // -p + --password-stdin is rejected
        let mut cur = std::io::Cursor::new(b"stdin-pw\n".as_slice());
        assert!(
            resolve_cli_password(
                Some("cli-pw".to_owned()),
                Some(ValueSource::CommandLine),
                true,
                &mut cur,
            )
            .is_err()
        );

        // --password-stdin wins over VNC_PASSWORD env var without warning
        let mut cur = std::io::Cursor::new(b"stdin-pw\n".as_slice());
        let (pw, warns) = resolve_cli_password(
            Some("env-pw".to_owned()),
            Some(ValueSource::EnvVariable),
            true,
            &mut cur,
        )?;
        assert_eq!(pw.as_str(), "stdin-pw");
        assert_eq!(warns, Vec::<String>::new());

        // -p emits one warning; env var alone emits none
        let mut empty = std::io::Cursor::new(&[][..]);
        let (pw_cli, warns_cli) = resolve_cli_password(
            Some("cli-pw".to_owned()),
            Some(ValueSource::CommandLine),
            false,
            &mut empty,
        )?;
        assert_eq!(pw_cli.as_str(), "cli-pw");
        assert_eq!(warns_cli.len(), 1);

        let (pw_env, warns_env) = resolve_cli_password(
            Some("env-pw".to_owned()),
            Some(ValueSource::EnvVariable),
            false,
            &mut empty,
        )?;
        assert_eq!(pw_env.as_str(), "env-pw");
        assert_eq!(warns_env, Vec::<String>::new());

        // Both connect and listen hide VNC_PASSWORD values in --help
        let cmd = Cli::command();
        for sub in ["connect", "listen"] {
            let arg = cmd
                .find_subcommand(sub)
                .and_then(|c| c.get_arguments().find(|a| a.get_id() == "password"));
            assert!(
                arg.is_some_and(clap::Arg::is_hide_env_values_set),
                "{sub} must hide env values for password"
            );
        }

        // Debug redacts passwords
        let parsed = Cli::try_parse_from([
            "rustvnc",
            "connect",
            "127.0.0.1:5900",
            "-p",
            "TopSecretViewerPw!",
        ])?;
        let dbg = format!("{parsed:?}");
        assert!(!dbg.contains("TopSecretViewerPw!"));
        assert!(dbg.contains("[REDACTED]"));
        Ok(())
    }
}
