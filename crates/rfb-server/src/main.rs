//! CLI & Service entrypoint for `rustvnc-server` (`P6`).

#![forbid(unsafe_code)]

use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use clap::{Parser, Subcommand};
use rfb_core::branding;
use rfb_hardening::{HardeningConfig, apply_process_hardening};
use rfb_ipc::logging::init_logging;
use rfb_server::capture::{SyntheticCapturer, create_default_capturer};
use rfb_server::input::create_default_injector;
use rfb_server::{
    AuthConfig, BrokerHandler, BrokerRequest, BrokerResponse, CodeConnectRegistry,
    ConnectionApprover, NativePromptApprover, PrivacyConfig, PrivacyController, RfbServer, Role,
    ServerConfig, ServerEvent, StaticApprover, UserAccount, broker_endpoint_name,
    generate_broker_token, generate_device_id, query_host_session_info, run_broker_server,
    run_windows_service_dispatcher, windows_service_sc_commands,
};
use zeroize::Zeroizing;

#[derive(Debug, Parser)]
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

#[derive(Debug, Subcommand)]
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
        /// Password for user account or shared VNC password.
        #[arg(short = 'p', long, env = "RUSTVNC_SERVER_PASSWORD")]
        password: Option<String>,
        /// Role for the configured user (`admin`, `standard`, `viewonly`, `inputonly`).
        #[arg(long, default_value = "admin")]
        role: String,
        /// Maximum simultaneous viewers.
        #[arg(long, default_value_t = 4)]
        max_viewers: usize,
        /// Require interactive local confirmation popup (`AllowConnection`) for every viewer.
        #[arg(long)]
        require_approval: bool,
        /// Enable Privacy Mode (blank physical screen & lock local input while viewer connected).
        #[arg(long)]
        privacy_mode: bool,
        /// Allow unencrypted `VncAuth (2)` fallback in addition to TLS 1.3 / RA256.
        #[arg(long)]
        allow_vnc_auth: bool,
        /// Allow unauthenticated `None (1)` (for local LAN testing only).
        #[arg(long)]
        allow_none: bool,
        /// Use synthetic offscreen test framebuffer instead of OS screen capture.
        #[arg(long)]
        synthetic: bool,
    },
    /// Run as a Windows Session 0 Service via Win32 Service Control Manager (SCM).
    Service {
        /// Bind address for the Session 0 service listener.
        #[arg(long, default_value = "0.0.0.0:5900")]
        bind: String,
    },
    /// Run the interactive User-Session Named Pipe Broker agent (`\\.\pipe\RustVnc.<Session>.Broker`).
    Broker {
        /// OS session ID to bind (defaults to active console session).
        #[arg(long)]
        session_id: Option<u32>,
        /// Shared authentication token (generated automatically if omitted).
        #[arg(long, env = "RUSTVNC_BROKER_TOKEN")]
        token: Option<String>,
    },
    /// Mint a one-time 9-digit Code Connect ticket and print its formatted code.
    CodeConnect {
        /// Lifetime in seconds before the code expires.
        #[arg(long, default_value_t = 300)]
        ttl_secs: u64,
    },
    /// Print host capture/session info, Windows Service install commands, and hardening status.
    Info,
}

#[derive(Debug)]
struct DefaultBrokerHandler {
    session_id: u32,
    privacy: Arc<PrivacyController>,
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
                let mut inj = create_default_injector();
                match inj.inject_pointer(button_mask, ext_buttons, x, y, fb_width, fb_height) {
                    Ok(()) => BrokerResponse::Ok,
                    Err(e) => BrokerResponse::Error(e.to_string()),
                }
            }
            BrokerRequest::InjectKey {
                down,
                keysym,
                xt_scancode,
            } => {
                let mut inj = create_default_injector();
                match inj.inject_key(down, keysym, xt_scancode) {
                    Ok(()) => BrokerResponse::Ok,
                    Err(e) => BrokerResponse::Error(e.to_string()),
                }
            }
            BrokerRequest::InjectSas => {
                let mut inj = create_default_injector();
                match inj.inject_sas() {
                    Ok(()) => BrokerResponse::Ok,
                    Err(e) => BrokerResponse::Error(e.to_string()),
                }
            }
            BrokerRequest::ShowApprovalDialog(_req) => {
                BrokerResponse::ApprovalResult(rfb_server::ApprovalDecision::Deny)
            }
        }
    }
}

#[allow(clippy::too_many_lines)]
fn main() -> ExitCode {
    let cli = Cli::parse();
    let _log = init_logging(&cli.log_level, 256);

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
            if let Ok(exe) = std::env::current_exe() {
                println!("\nWindows Service Commands:");
                for cmd in windows_service_sc_commands(&exe) {
                    println!("  {cmd}");
                }
            }
            ExitCode::SUCCESS
        }
        Command::CodeConnect { ttl_secs } => {
            let dev_id = generate_device_id();
            let reg = CodeConnectRegistry::new();
            let ticket = reg.mint(&dev_id, Duration::from_secs(ttl_secs));
            println!("Device ID   : {}", ticket.device_id);
            println!("Code Connect: {}", ticket.display_code);
            println!("Expires Unix: {} ({ttl_secs}s)", ticket.expires_unix);
            ExitCode::SUCCESS
        }
        Command::Broker { session_id, token } => {
            let sid =
                session_id.unwrap_or_else(|| query_host_session_info().active_console_session_id);
            let endpoint = broker_endpoint_name(sid);
            let tok = token.map_or_else(generate_broker_token, Zeroizing::new);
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
            });
            println!("Broker listening on {endpoint} (session {sid})");
            let cancel = tokio_util::sync::CancellationToken::new();
            let res = rt.block_on(run_broker_server(endpoint, tok, handler, cancel));
            match res {
                Ok(()) => ExitCode::SUCCESS,
                Err(e) => {
                    eprintln!("Broker failed: {e}");
                    ExitCode::FAILURE
                }
            }
        }
        Command::Service { bind } => {
            let res = run_windows_service_dispatcher(Box::new(move |stop_token| {
                if let Ok(rt) = tokio::runtime::Builder::new_multi_thread()
                    .enable_all()
                    .build()
                {
                    let cfg = ServerConfig {
                        bind_addr: bind,
                        ..ServerConfig::default()
                    };
                    rt.block_on(async move {
                        if let Ok(handle) = RfbServer::start_default(cfg).await {
                            stop_token.cancelled().await;
                            handle.shutdown().await;
                        }
                    });
                }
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
            role,
            max_viewers,
            require_approval,
            privacy_mode,
            allow_vnc_auth,
            allow_none,
            synthetic,
        } => {
            let parsed_role = Role::parse(&role).unwrap_or(Role::Admin);
            let mut auth = AuthConfig {
                allow_unencrypted_vnc_auth: allow_vnc_auth,
                allow_none,
                default_role: parsed_role,
                ..AuthConfig::default()
            };
            if let Some(pw) = password {
                if let Some(u) = username {
                    auth.users
                        .push(UserAccount::new(u, pw.clone(), parsed_role));
                }
                auth.vnc_password = Some(Zeroizing::new(pw));
            }

            let cfg = ServerConfig {
                bind_addr: bind,
                desktop_name: name,
                max_viewers,
                auth,
                privacy: PrivacyConfig {
                    blank_screen: privacy_mode,
                    lock_local_input: privacy_mode,
                    ..PrivacyConfig::default()
                },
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

                loop {
                    let ev = tokio::select! {
                        () = handle.cancel.cancelled() => break,
                        Some(ev) = handle.events_rx.recv() => ev,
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
                    }
                }
                handle.shutdown().await;
                ExitCode::SUCCESS
            })
        }
    }
}
