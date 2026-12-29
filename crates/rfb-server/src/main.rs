//! CLI & Service entrypoint for `rustvnc-server` (`P6`).

#![forbid(unsafe_code)]

use std::fmt;
use std::io::{BufRead, Read};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::{Arc, Mutex, PoisonError};

use clap::parser::ValueSource;
use clap::{ArgMatches, CommandFactory, FromArgMatches, Parser, Subcommand};
use rfb_core::branding;
use rfb_hardening::{HardeningConfig, apply_process_hardening};
use rfb_ipc::logging::init_logging;
use rfb_server::capture::{SyntheticCapturer, create_default_capturer};
use rfb_server::identity::IDENTITY_FILE_NAME;
use rfb_server::input::create_default_injector;
use rfb_server::{
    AuthConfig, BrokerHandler, BrokerRequest, BrokerResponse, ConnectionApprover, InputInjector,
    NativePromptApprover, PrivacyConfig, PrivacyController, RfbServer, Role, ScreenArea,
    ServerConfig, ServerError, ServerEvent, StaticApprover, UserAccount,
    WINDOWS_SERVICE_LIMITATION, broker_endpoint_name, default_identity_path, prepare_process,
    query_host_session_info, run_broker_server, run_windows_service_dispatcher,
    windows_service_sc_commands,
};
use zeroize::Zeroizing;

/// Maximum accepted byte length for a password read via `--password-stdin`.
const MAX_STDIN_PASSWORD_BYTES: usize = 1024;

#[derive(Parser)]
#[command(
    name = "rustvnc-server",
    version = branding::APP_VERSION,
    about = "Pure-Rust Inbound VNC Server (VeNCrypt TLS 1.3, RA256, DXGI/GDI, SendInput, RBAC, Privacy Mode, Service/Broker IPC)"
)]
struct Cli {
    /// Log level (`error`, `warn`, `info`, `debug`, `trace`).
    #[arg(long, global = true, default_value = "info")]
    log_level: String,

    /// Disable OS process hardening mitigations (`--no-mitigations`).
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

#[derive(Subcommand)]
enum Command {
    /// Run inbound VNC server in User Mode (no admin required).
    Run {
        /// Bind address (`host:port`).
        #[arg(long, default_value = "127.0.0.1:5900")]
        bind: String,
        /// Remote desktop name advertised in `ServerInit`.
        #[arg(long, default_value = "RustVNC Host")]
        name: String,
        /// Username for `VeNCrypt X509Plain` and `RA256` user login.
        #[arg(short = 'u', long)]
        username: Option<String>,
        /// Password for user account or shared VNC password (prefer `--password-stdin` or `RUSTVNC_SERVER_PASSWORD`).
        #[arg(
            short = 'p',
            long,
            env = "RUSTVNC_SERVER_PASSWORD",
            hide_env_values = true
        )]
        password: Option<String>,
        /// Read one password line from standard input (overrides `RUSTVNC_SERVER_PASSWORD`).
        #[arg(long)]
        password_stdin: bool,
        /// Role for the configured user (`admin`, `standard`, `viewonly`, `inputonly`).
        #[arg(long, default_value = "admin", value_parser = parse_role)]
        role: Role,
        /// Maximum simultaneous viewers.
        #[arg(long, default_value_t = 4)]
        max_viewers: usize,
        /// Require interactive local confirmation popup (`AllowConnection`) for every viewer.
        #[arg(long)]
        require_approval: bool,
        /// Enable Privacy Mode (blank physical screen & lock local input while viewer connected).
        /// Windows only.
        #[arg(long)]
        privacy_mode: bool,
        /// Also offer `VeNCrypt X509Vnc` (TLS + DES, uses only the first 8 password bytes) when
        /// `--username` is configured, for viewers that cannot send a username.
        #[arg(long)]
        allow_x509_vnc: bool,
        /// Allow unencrypted `VncAuth (2)` (DES, uses only the first 8 password bytes) in
        /// addition to TLS 1.3 / RA256. Does not enable `X509Vnc` when `--username` is set.
        #[arg(long)]
        allow_vnc_auth: bool,
        /// Allow viewers without a password (for local LAN testing only). Without this flag the
        /// server refuses to start when no password is set.
        #[arg(long)]
        allow_none: bool,
        /// Use synthetic offscreen test framebuffer instead of OS screen capture.
        #[arg(long)]
        synthetic: bool,
        /// Select a specific 0-based monitor index to share (default: primary display).
        #[arg(long)]
        monitor: Option<usize>,
    },
    /// [Experimental] Run as a Windows service. It cannot show or control the desktop of a
    /// signed-in user yet; use `run` for that.
    Service {
        /// Bind address for the Session 0 service listener.
        #[arg(long, default_value = "0.0.0.0:5900")]
        bind: String,
        /// File holding the VNC password. Only SYSTEM and Administrators should have access to its
        /// folder, because the server also keeps its private keys there (`server-identity.pem`).
        #[arg(long)]
        password_file: PathBuf,
    },
    /// [Experimental] Run the User-Session Named Pipe Broker agent
    /// (`\\.\pipe\RustVnc.<Session>.Broker`). The service does not use it yet.
    Broker {
        /// OS session ID to bind (defaults to active console session).
        #[arg(long)]
        session_id: Option<u32>,
        /// Secret that programs using the broker must present.
        #[arg(long, env = "RUSTVNC_BROKER_TOKEN", hide_env_values = true)]
        token: String,
    },
    /// Print host capture/session info, Windows Service install commands, and hardening status.
    Info,
}

impl fmt::Debug for Command {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Run {
                bind,
                name,
                username,
                password,
                password_stdin,
                role,
                ..
            } => f
                .debug_struct("Run")
                .field("bind", bind)
                .field("name", name)
                .field("username", username)
                .field("password", &password.as_ref().map(|_| "[REDACTED]"))
                .field("password_stdin", password_stdin)
                .field("role", role)
                .finish_non_exhaustive(),
            Self::Service {
                bind,
                password_file,
            } => f
                .debug_struct("Service")
                .field("bind", bind)
                .field("password_file", password_file)
                .finish(),
            Self::Broker { session_id, .. } => f
                .debug_struct("Broker")
                .field("session_id", session_id)
                .field("token", &"[REDACTED]")
                .finish(),
            Self::Info => f.write_str("Info"),
        }
    }
}

struct DefaultBrokerHandler {
    session_id: u32,
    privacy: Arc<PrivacyController>,
    /// Kept between requests: it knows which buttons and modifiers are held.
    injector: Mutex<Box<dyn InputInjector>>,
}

impl fmt::Debug for DefaultBrokerHandler {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DefaultBrokerHandler")
            .field("session_id", &self.session_id)
            .finish_non_exhaustive()
    }
}

impl DefaultBrokerHandler {
    fn inject(
        &self,
        event: impl FnOnce(&mut dyn InputInjector) -> Result<(), ServerError>,
    ) -> BrokerResponse {
        let mut injector = self.injector.lock().unwrap_or_else(PoisonError::into_inner);
        match event(&mut **injector) {
            Ok(()) => BrokerResponse::Ok,
            Err(err) => BrokerResponse::Error(err.to_string()),
        }
    }
}

impl BrokerHandler for DefaultBrokerHandler {
    fn handle(&self, req: BrokerRequest) -> BrokerResponse {
        match req {
            BrokerRequest::Heartbeat => {
                let info = query_host_session_info();
                BrokerResponse::Pong {
                    session_id: self.session_id,
                    desktop_name: info.input_desktop_name,
                }
            }
            BrokerRequest::GetDesktopState => {
                let info = query_host_session_info();
                let (w, h, count) = create_default_capturer().map_or((1920, 1080, 1), |c| {
                    let (cw, ch) = c.dimensions();
                    (cw, ch, c.monitors().len())
                });
                BrokerResponse::DesktopState {
                    session_id: self.session_id,
                    desktop_name: info.input_desktop_name,
                    width: w,
                    height: h,
                    monitor_count: count,
                }
            }
            BrokerRequest::SetPrivacyMode {
                blank_screen,
                lock_local_input,
            } => BrokerResponse::PrivacyUpdated(
                self.privacy.set_privacy(blank_screen, lock_local_input),
            ),
            BrokerRequest::InjectPointer {
                button_mask,
                ext_buttons,
                x,
                y,
                fb_width,
                fb_height,
            } => {
                let area = ScreenArea {
                    x: 0,
                    y: 0,
                    width: fb_width,
                    height: fb_height,
                };
                self.inject(|inj| inj.inject_pointer(button_mask, ext_buttons, x, y, area))
            }
            BrokerRequest::InjectKey {
                down,
                keysym,
                xt_scancode,
            } => self.inject(|inj| inj.inject_key(down, keysym, xt_scancode)),
            BrokerRequest::InjectSas => self.inject(|inj| inj.inject_sas()),
            BrokerRequest::ShowApprovalDialog(_req) => {
                BrokerResponse::ApprovalResult(rfb_server::ApprovalDecision::Deny)
            }
        }
    }
}

fn parse_role(raw: &str) -> Result<Role, String> {
    Role::parse(raw).ok_or_else(|| "expected admin, standard, viewonly or inputonly".to_owned())
}

/// Reads a single password line from `reader`, stripping only a trailing `\r\n` or `\n` and
/// preserving all other whitespace. Never echoes password bytes into errors.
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

/// Resolves the effective password from `-p`/`--password`, `RUSTVNC_SERVER_PASSWORD`, and
/// `--password-stdin`, enforcing CLI precedence and returning any CLI security warnings.
fn resolve_run_password(
    password: Option<String>,
    password_source: Option<ValueSource>,
    password_stdin: bool,
    stdin_reader: &mut dyn BufRead,
) -> Result<(Option<Zeroizing<String>>, Vec<String>), String> {
    let from_cli = password_source == Some(ValueSource::CommandLine);
    if from_cli && password_stdin {
        return Err("cannot use --password (-p) together with --password-stdin".to_owned());
    }
    if password_stdin {
        // Explicit CLI `--password-stdin` wins over `RUSTVNC_SERVER_PASSWORD`.
        drop(password.map(Zeroizing::new));
        let pw = read_password_line(stdin_reader, MAX_STDIN_PASSWORD_BYTES)?;
        return Ok((Some(pw), Vec::new()));
    }
    let mut warnings = Vec::new();
    if from_cli {
        warnings.push(
            "WARNING: passing a password with -p/--password can expose it to other users in the process list; use --password-stdin or RUSTVNC_SERVER_PASSWORD instead."
                .to_owned(),
        );
    }
    Ok((password.map(Zeroizing::new), warnings))
}

fn subcommand_password_source(matches: &ArgMatches, subcmd: &str) -> Option<ValueSource> {
    matches
        .subcommand_matches(subcmd)
        .and_then(|m| m.value_source("password"))
}

/// Builds the `run` authentication policy, refusing anything that would start an open server
/// without an explicit `--allow-none`, and returning any non-fatal startup warnings.
fn run_auth_config(
    username: Option<String>,
    password: Option<Zeroizing<String>>,
    role: Role,
    allow_x509_vnc: bool,
    allow_vnc_auth: bool,
    allow_none: bool,
) -> Result<(AuthConfig, Vec<String>), String> {
    let mut warnings = Vec::new();
    let mut auth = AuthConfig {
        allow_x509_vnc: false,
        allow_unencrypted_vnc_auth: allow_vnc_auth,
        allow_none,
        default_role: role,
        ..AuthConfig::default()
    };
    match (username, password) {
        (Some(_), None) => {
            return Err(
                "--username needs a password (--password-stdin, --password, or RUSTVNC_SERVER_PASSWORD)"
                    .to_owned(),
            );
        }
        (None, None) if allow_x509_vnc => {
            return Err(
                "--allow-x509-vnc requires a password (--password-stdin, --password, or RUSTVNC_SERVER_PASSWORD)"
                    .to_owned(),
            );
        }
        (None, None) if allow_vnc_auth => {
            return Err(
                "--allow-vnc-auth requires a password (--password-stdin, --password, or RUSTVNC_SERVER_PASSWORD)"
                    .to_owned(),
            );
        }
        (None, None) if !allow_none => {
            return Err(
                "no password set; use --password-stdin, --password, or RUSTVNC_SERVER_PASSWORD, or --allow-none to let anyone connect"
                    .to_owned(),
            );
        }
        (None, None) => {}
        (Some(user), Some(pw)) => {
            auth.allow_x509_vnc = allow_x509_vnc;
            if allow_x509_vnc || allow_vnc_auth {
                auth.vnc_password = Some(pw.clone());
            }
            auth.users.push(UserAccount {
                username: user,
                password: pw,
                role,
                permissions: role.default_permissions(),
            });
        }
        (None, Some(pw)) => {
            auth.allow_x509_vnc = true;
            auth.vnc_password = Some(pw);
            if allow_x509_vnc {
                warnings.push(
                    "WARNING: --allow-x509-vnc has no extra effect without --username; X509Vnc is already enabled for password-only setups"
                        .to_owned(),
                );
            }
        }
    }
    auth.validate().map_err(|err| err.to_string())?;
    Ok((auth, warnings))
}

/// Builds the `service` configuration with the password stored in `password_file`.
fn service_config(bind: String, password_file: &Path) -> Result<ServerConfig, String> {
    let raw = std::fs::read_to_string(password_file)
        .map(Zeroizing::new)
        .map_err(|err| {
            format!(
                "cannot read password file '{}': {err}",
                password_file.display()
            )
        })?;
    let password = raw
        .trim_start_matches('\u{feff}')
        .trim_end_matches(['\r', '\n']);
    let cfg = ServerConfig {
        bind_addr: bind,
        auth: AuthConfig {
            vnc_password: Some(Zeroizing::new(password.to_owned())),
            ..AuthConfig::default()
        },
        // Not the profile folder of SYSTEM: Windows feature updates may clear it.
        identity_path: Some(password_file.with_file_name(IDENTITY_FILE_NAME)),
        ..ServerConfig::default()
    };
    cfg.auth.validate().map_err(|err| err.to_string())?;
    Ok(cfg)
}

#[allow(clippy::too_many_lines)]
fn main() -> ExitCode {
    let matches = Cli::command().get_matches();
    let run_pw_source = subcommand_password_source(&matches, "run");
    let cli = match Cli::from_arg_matches(&matches) {
        Ok(c) => c,
        Err(err) => err.exit(),
    };
    let _log = init_logging(&cli.log_level, 256);
    prepare_process();

    let hardening = apply_process_hardening(&HardeningConfig {
        restricted_mode: !cli.no_mitigations,
        allow_dynamic_code_for_gpu: true,
        ..HardeningConfig::default()
    });

    match cli.command.unwrap_or(Command::Info) {
        Command::Info => {
            let sess = query_host_session_info();
            println!(
                "rustvnc-server v{} ({})",
                branding::APP_VERSION,
                std::env::consts::OS
            );
            println!("Active Session : {}", sess.active_console_session_id);
            println!("Input Desktop  : {}", sess.input_desktop_name);
            println!("Session 0 Mode : {}", sess.running_in_session_zero);
            println!("Broker IPC     : {}", sess.broker_endpoint);
            println!(
                "Hardening      : {}/{} mitigations applied ({})",
                hardening.applied_count(),
                hardening.policies.len(),
                hardening.platform
            );
            if let Ok(capturer) = create_default_capturer() {
                let monitors = capturer.monitors();
                if !monitors.is_empty() {
                    println!("Monitors       :");
                    for (idx, m) in monitors.iter().enumerate() {
                        let tag = if m.primary { " [primary]" } else { "" };
                        println!(
                            "  [{idx}] {} ({}x{} @ {},{}){tag}",
                            m.name, m.width, m.height, m.x, m.y
                        );
                    }
                }
            }
            if let Ok(exe) = std::env::current_exe() {
                println!("\nWindows Service Commands (elevated Command Prompt):");
                println!("  {WINDOWS_SERVICE_LIMITATION}");
                for cmd in windows_service_sc_commands(&exe) {
                    println!("  {cmd}");
                }
            }
            ExitCode::SUCCESS
        }
        Command::Broker { session_id, token } => {
            let sid =
                session_id.unwrap_or_else(|| query_host_session_info().active_console_session_id);
            let endpoint = broker_endpoint_name(sid);
            let tok = Zeroizing::new(token);
            let Ok(rt) = tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()
            else {
                eprintln!("Failed to initialize Tokio runtime");
                return ExitCode::FAILURE;
            };
            let handler = Arc::new(DefaultBrokerHandler {
                session_id: sid,
                privacy: Arc::new(PrivacyController::new(PrivacyConfig::default())),
                injector: Mutex::new(create_default_injector()),
            });
            println!("Broker listening on {endpoint} (session {sid})");
            let cancel = tokio_util::sync::CancellationToken::new();
            let cancel_sig = cancel.clone();
            rt.spawn(async move {
                wait_for_shutdown_signal().await;
                cancel_sig.cancel();
            });
            let res = rt.block_on(run_broker_server(endpoint, tok, handler, cancel));
            match res {
                Ok(()) => ExitCode::SUCCESS,
                Err(e) => {
                    eprintln!("Broker failed: {e}");
                    ExitCode::FAILURE
                }
            }
        }
        Command::Service {
            bind,
            password_file,
        } => {
            eprintln!("{WINDOWS_SERVICE_LIMITATION}");
            let res = run_windows_service_dispatcher(Box::new(move |stop_token, running| {
                let cfg = service_config(bind, &password_file)?;
                let rt = tokio::runtime::Builder::new_multi_thread()
                    .enable_all()
                    .build()
                    .map_err(|err| format!("failed to create Tokio runtime: {err}"))?;
                rt.block_on(async move {
                    let handle = RfbServer::start_default(cfg)
                        .await
                        .map_err(|err| format!("failed to start the server: {err}"))?;
                    running();
                    stop_token.cancelled().await;
                    handle.shutdown().await;
                    Ok(())
                })
            }));
            match res {
                Ok(()) => ExitCode::SUCCESS,
                Err(e) => {
                    eprintln!("{e}");
                    ExitCode::FAILURE
                }
            }
        }
        Command::Run {
            bind,
            name,
            username,
            password,
            password_stdin,
            role,
            max_viewers,
            require_approval,
            privacy_mode,
            allow_x509_vnc,
            allow_vnc_auth,
            allow_none,
            synthetic,
            monitor,
        } => {
            if privacy_mode && !cfg!(windows) {
                eprintln!("Failed to start rustvnc-server: --privacy-mode only works on Windows");
                return ExitCode::FAILURE;
            }
            let mut stdin = std::io::stdin().lock();
            let (resolved_password, pw_warnings) =
                match resolve_run_password(password, run_pw_source, password_stdin, &mut stdin) {
                    Ok(res) => res,
                    Err(err) => {
                        eprintln!("Failed to start rustvnc-server: {err}");
                        return ExitCode::FAILURE;
                    }
                };
            drop(stdin);
            for warning in pw_warnings {
                eprintln!("{warning}");
            }

            let (auth, warnings) = match run_auth_config(
                username,
                resolved_password,
                role,
                allow_x509_vnc,
                allow_vnc_auth,
                allow_none,
            ) {
                Ok(result) => result,
                Err(err) => {
                    eprintln!("Failed to start rustvnc-server: {err}");
                    return ExitCode::FAILURE;
                }
            };
            for warning in warnings {
                eprintln!("{warning}");
            }

            let cfg = ServerConfig {
                bind_addr: bind,
                desktop_name: name,
                max_viewers,
                monitor_index: monitor,
                auth,
                privacy: PrivacyConfig {
                    blank_screen: privacy_mode,
                    lock_local_input: privacy_mode,
                    ..PrivacyConfig::default()
                },
                identity_path: default_identity_path(),
                ..ServerConfig::default()
            };

            let Ok(rt) = tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()
            else {
                eprintln!("Failed to create Tokio runtime");
                return ExitCode::FAILURE;
            };

            rt.block_on(async move {
                let approver: Arc<dyn ConnectionApprover> = if require_approval {
                    Arc::new(NativePromptApprover::default())
                } else {
                    Arc::new(StaticApprover::allow())
                };

                let started = if synthetic {
                    RfbServer::start_with_backends(
                        cfg,
                        Box::new(SyntheticCapturer::new(1280, 720).with_animation(true)),
                        Box::new(rfb_server::NoopInputInjector),
                        approver,
                    )
                    .await
                } else {
                    RfbServer::start_with_approver(cfg, approver).await
                };
                let mut handle = match started {
                    Ok(h) => h,
                    Err(e) => {
                        eprintln!("Failed to start rustvnc-server: {e}");
                        return ExitCode::FAILURE;
                    }
                };

                println!("rustvnc-server listening on {}", handle.local_addr);
                println!("TLS X.509 SHA-256: {}", handle.tls_cert_sha256);
                if allow_none && !handle.local_addr.ip().is_loopback() {
                    eprintln!(
                        "WARNING: --allow-none lets anyone who can reach {} connect without a password",
                        handle.local_addr
                    );
                }

                let shutdown_sig = wait_for_shutdown_signal();
                tokio::pin!(shutdown_sig);

                loop {
                    let ev = tokio::select! {
                        () = &mut shutdown_sig => {
                            println!("Shutdown signal received; stopping rustvnc-server...");
                            break;
                        }
                        () = handle.cancel.cancelled() => break,
                        maybe_ev = handle.events_rx.recv() => match maybe_ev {
                            Some(ev) => ev,
                            None => break,
                        },
                    };
                    match ev {
                        ServerEvent::ViewerConnected {
                            connection_id,
                            peer,
                            username,
                            role,
                            security_detail,
                        } => {
                            println!(
                                "[+{connection_id}] Viewer connected: {peer} user={username} role={role:?} ({security_detail})"
                            );
                        }
                        ServerEvent::ViewerDisconnected {
                            connection_id,
                            reason,
                        } => {
                            println!("[-{connection_id}] Viewer disconnected: {reason}");
                        }
                        ServerEvent::ViewerRejected { peer, reason } => {
                            println!("[!] Viewer rejected ({peer}): {reason}");
                        }
                        ServerEvent::PrivacyIncomplete { reason } => {
                            eprintln!("WARNING: Privacy Mode is incomplete: {reason}");
                        }
                    }
                }
                handle.shutdown().await;
                ExitCode::SUCCESS
            })
        }
    }
}

async fn wait_for_shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let mut term = signal(SignalKind::terminate()).ok();
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            () = async {
                if let Some(ref mut s) = term {
                    let _ = s.recv().await;
                } else {
                    std::future::pending::<()>().await;
                }
            } => {}
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn misspelled_role_is_rejected_instead_of_becoming_admin() {
        let parse = |role| {
            Cli::try_parse_from(["rustvnc-server", "run", "--allow-none", "--role", role])
                .map(|cli| cli.command)
        };
        assert!(parse("viewonyl").is_err());
        assert!(matches!(
            parse("viewonly"),
            Ok(Some(Command::Run {
                role: Role::ViewOnly,
                ..
            }))
        ));
    }

    #[test]
    fn run_needs_a_password_or_explicit_allow_none() {
        let build = |user: Option<&str>, pw: Option<&str>, allow_none| {
            run_auth_config(
                user.map(str::to_owned),
                pw.map(|s| Zeroizing::new(s.to_owned())),
                Role::Standard,
                false,
                false,
                allow_none,
            )
        };
        assert!(build(None, None, false).is_err());
        assert!(build(None, Some(""), false).is_err());
        assert!(build(Some("bob"), None, true).is_err());
        assert!(build(None, None, true).is_ok());
        assert!(
            build(Some("bob"), Some("pw"), false)
                .is_ok_and(|(auth, warnings)| auth.users.len() == 1 && warnings.is_empty())
        );
    }

    #[test]
    fn username_setup_disables_x509_vnc_by_default_and_honors_strict_opt_in_flags()
    -> Result<(), String> {
        use rfb_core::SecurityTypeId;
        use rfb_crypto::VeNCryptSubtype;

        // Default username + password: only X509Plain and RA256 (user+pass).
        let (default_auth, warnings) = run_auth_config(
            Some("alice".to_owned()),
            Some(Zeroizing::new("long-strong-password".to_owned())),
            Role::Admin,
            false,
            false,
            false,
        )?;
        assert_eq!(warnings, Vec::<String>::new());
        assert_eq!(
            default_auth.offered_vencrypt_subtypes(),
            [VeNCryptSubtype::X509Plain]
        );
        assert!(
            !default_auth
                .offered_security_types()
                .contains(&SecurityTypeId::VncAuth)
        );
        assert!(default_auth.vnc_password.is_none());
        assert!(!default_auth.has_des_truncated_password());

        // --allow-vnc-auth alone does NOT offer X509Vnc or password-only RA2.
        let (vnc_only, _) = run_auth_config(
            Some("alice".to_owned()),
            Some(Zeroizing::new("long-strong-password".to_owned())),
            Role::Admin,
            false,
            true,
            false,
        )?;
        assert_eq!(
            vnc_only.offered_vencrypt_subtypes(),
            [VeNCryptSubtype::X509Plain]
        );
        assert!(
            vnc_only
                .offered_security_types()
                .contains(&SecurityTypeId::VncAuth)
        );
        assert!(
            vnc_only
                .verify_vnc_password_plain("long-strong-password")
                .is_none()
        );
        assert!(vnc_only.has_des_truncated_password());

        // --allow-x509-vnc alone offers X509Vnc, NOT VncAuth and NOT password-only RA2.
        let (x509_only, _) = run_auth_config(
            Some("alice".to_owned()),
            Some(Zeroizing::new("long-strong-password".to_owned())),
            Role::Admin,
            true,
            false,
            false,
        )?;
        assert_eq!(
            x509_only.offered_vencrypt_subtypes(),
            [VeNCryptSubtype::X509Plain, VeNCryptSubtype::X509Vnc]
        );
        assert!(
            !x509_only
                .offered_security_types()
                .contains(&SecurityTypeId::VncAuth)
        );
        assert!(
            x509_only
                .verify_vnc_password_plain("long-strong-password")
                .is_none()
        );
        assert!(x509_only.has_des_truncated_password());

        // Ineffective flags produce an error or warning instead of being silently ignored.
        assert!(
            run_auth_config(None, None, Role::Admin, true, false, true).is_err(),
            "--allow-x509-vnc without password must fail"
        );
        assert!(
            run_auth_config(None, None, Role::Admin, false, true, true).is_err(),
            "--allow-vnc-auth without password must fail"
        );
        let (pw_only, pw_warnings) = run_auth_config(
            None,
            Some(Zeroizing::new("long-strong-password".to_owned())),
            Role::Admin,
            true,
            false,
            false,
        )?;
        assert_eq!(
            pw_only.offered_vencrypt_subtypes(),
            [VeNCryptSubtype::X509Vnc]
        );
        assert!(pw_only.has_des_truncated_password());
        assert_ne!(
            pw_warnings,
            Vec::<String>::new(),
            "redundant --allow-x509-vnc without --username must warn"
        );
        Ok(())
    }

    #[test]
    fn password_stdin_strips_only_line_ending_and_validates_bounds_and_utf8() {
        let mut crlf = std::io::Cursor::new(b"  s3cret \t \r\nsecond-line\n".as_slice());
        assert_eq!(
            read_password_line(&mut crlf, 64)
                .ok()
                .as_deref()
                .map(String::as_str),
            Some("  s3cret \t ")
        );

        let mut lf = std::io::Cursor::new(b"pw\n".as_slice());
        assert_eq!(
            read_password_line(&mut lf, 64)
                .ok()
                .as_deref()
                .map(String::as_str),
            Some("pw")
        );

        let mut empty = std::io::Cursor::new(b"\r\n".as_slice());
        assert!(read_password_line(&mut empty, 64).is_err());

        let mut bad_utf8 = std::io::Cursor::new(&[0xFFu8, 0xFE, b'\n'][..]);
        let err = read_password_line(&mut bad_utf8, 64)
            .err()
            .unwrap_or_default();
        assert!(err.contains("UTF-8"));

        let long_line = format!("{}\n", "a".repeat(65));
        let mut too_long = std::io::Cursor::new(long_line.as_bytes());
        assert!(read_password_line(&mut too_long, 64).is_err());
    }

    #[test]
    fn password_source_precedence_warnings_and_help_hiding()
    -> Result<(), Box<dyn std::error::Error>> {
        // -p + --password-stdin is an error
        let mut cur = std::io::Cursor::new(b"from-stdin\n".as_slice());
        assert!(
            resolve_run_password(
                Some("from-cli".to_owned()),
                Some(ValueSource::CommandLine),
                true,
                &mut cur,
            )
            .is_err()
        );

        // --password-stdin beats env var without a -p warning
        let mut cur = std::io::Cursor::new(b"from-stdin\n".as_slice());
        let (pw, warnings) = resolve_run_password(
            Some("from-env".to_owned()),
            Some(ValueSource::EnvVariable),
            true,
            &mut cur,
        )?;
        assert_eq!(pw.as_deref().map(String::as_str), Some("from-stdin"));
        assert_eq!(warnings, Vec::<String>::new());

        // -p emits one short warning; env var alone emits no warning
        let mut empty = std::io::Cursor::new(&[][..]);
        let (pw_cli, warn_cli) = resolve_run_password(
            Some("from-cli".to_owned()),
            Some(ValueSource::CommandLine),
            false,
            &mut empty,
        )?;
        assert_eq!(pw_cli.as_deref().map(String::as_str), Some("from-cli"));
        assert_eq!(warn_cli.len(), 1);

        let (pw_env, warn_env) = resolve_run_password(
            Some("from-env".to_owned()),
            Some(ValueSource::EnvVariable),
            false,
            &mut empty,
        )?;
        assert_eq!(pw_env.as_deref().map(String::as_str), Some("from-env"));
        assert_eq!(warn_env, Vec::<String>::new());

        // Clap hides env values for secret arguments in --help
        let cmd = Cli::command();
        let run_pw_arg = cmd
            .find_subcommand("run")
            .and_then(|c| c.get_arguments().find(|a| a.get_id() == "password"));
        assert!(run_pw_arg.is_some_and(clap::Arg::is_hide_env_values_set));
        let broker_tok_arg = cmd
            .find_subcommand("broker")
            .and_then(|c| c.get_arguments().find(|a| a.get_id() == "token"));
        assert!(broker_tok_arg.is_some_and(clap::Arg::is_hide_env_values_set));

        // Redacting Debug on Cli never exposes password or token
        let parsed = Cli::try_parse_from(["rustvnc-server", "run", "-p", "DoNotLeakServerPw!"])?;
        let dbg = format!("{parsed:?}");
        assert!(!dbg.contains("DoNotLeakServerPw!"));
        assert!(dbg.contains("[REDACTED]"));
        Ok(())
    }

    #[test]
    fn service_needs_a_usable_password_file() {
        assert!(Cli::try_parse_from(["rustvnc-server", "service"]).is_err());

        let path = std::env::temp_dir().join(format!("rustvnc-pw-{}.txt", std::process::id()));
        let build = || service_config("127.0.0.1:0".to_owned(), &path);
        assert!(build().is_err(), "missing file");
        assert!(std::fs::write(&path, "\r\n").is_ok());
        assert!(build().is_err(), "empty password");
        assert!(std::fs::write(&path, "\u{feff}s3cret \r\n").is_ok());
        let cfg = build();
        let _ = std::fs::remove_file(&path);
        assert!(cfg.is_ok_and(|c| {
            c.auth.verify_vnc_password_plain("s3cret ").is_some()
                && c.identity_path == Some(path.with_file_name(IDENTITY_FILE_NAME))
        }));
    }
}
