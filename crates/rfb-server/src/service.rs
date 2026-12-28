//! Windows Service Mode (Session 0 `SYSTEM` lifecycle via Win32 SCM), active console session &
//! input desktop detection (`WTSGetActiveConsoleSessionId` / `OpenInputDesktop`), and User Mode
//! System Tray state model (`P6.7`).

use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::broker::broker_endpoint_name;

/// Canonical Windows Service name registered with Service Control Manager (SCM).
pub const WINDOWS_SERVICE_NAME: &str = "RustVncServer";
/// Human-readable display name shown in `services.msc`.
pub const WINDOWS_SERVICE_DISPLAY_NAME: &str = "RustVNC Server (Experimental)";
/// What the service cannot do yet, shown wherever it is offered.
pub const WINDOWS_SERVICE_LIMITATION: &str = "Experimental: the service runs in Session 0 and cannot show or control the desktop of a signed-in user yet. Use `rustvnc-server run` in the user's own session instead.";

/// Execution mode for `rustvnc-server`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ServerRunMode {
    /// Non-admin single-user session mode (with optional system tray indicator).
    UserMode,
    /// Windows Service Control Manager (Session 0 `SYSTEM`) delegating desktop capture to Broker.
    ServiceMode,
    /// Interactive user-session Broker agent serving `\\.\pipe\RustVnc.<Session>.Broker`.
    BrokerAgent {
        /// OS session ID served by this broker agent.
        session_id: u32,
    },
}

/// Snapshot of the host OS session and active Win32 input desktop (e.g. `Default` vs `Winlogon`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostSessionInfo {
    /// Active physical console session ID (`WTSGetActiveConsoleSessionId` on Windows, `0` elsewhere).
    pub active_console_session_id: u32,
    /// Active input desktop name (`"Default"`, `"Winlogon"`, `"Screen-saver"`, or `"unknown"`).
    pub input_desktop_name: String,
    /// Expected Session Broker IPC endpoint for the active console session.
    pub broker_endpoint: String,
    /// Whether this process is running in Session 0 (typically a Windows Service).
    pub running_in_session_zero: bool,
}

/// System Tray status snapshot for User Mode & Service companion UI (`P6.7`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrayStatusSnapshot {
    /// Current server execution mode.
    pub mode: ServerRunMode,
    /// Listening bind address (e.g. `"0.0.0.0:5900"`).
    pub listen_addr: String,
    /// Number of currently authenticated connected viewers.
    pub active_viewers: usize,
    /// Whether Privacy Mode (blanking / local lock) is currently engaged.
    pub privacy_active: bool,
    /// Optional active 9-digit Code Connect code.
    pub active_code_connect: Option<String>,
}

/// Queries the current OS session and active input desktop (`Winlogon` / `Default`).
#[must_use]
pub fn query_host_session_info() -> HostSessionInfo {
    #[cfg(windows)]
    {
        let active_id = windows_active_console_session_id();
        let current_id = windows_current_process_session_id();
        let desktop = windows_input_desktop_name().unwrap_or_else(|| "unknown".to_owned());
        HostSessionInfo {
            active_console_session_id: active_id,
            input_desktop_name: desktop,
            broker_endpoint: broker_endpoint_name(active_id),
            running_in_session_zero: current_id == 0,
        }
    }
    #[cfg(not(windows))]
    {
        HostSessionInfo {
            active_console_session_id: 1,
            input_desktop_name: std::env::var("XDG_SESSION_TYPE")
                .unwrap_or_else(|_| "headless".to_owned()),
            broker_endpoint: broker_endpoint_name(1),
            running_in_session_zero: false,
        }
    }
}

/// Generates command lines for an elevated Command Prompt (`cmd.exe`) that create an
/// administrator-only password file, then install, start, stop, and uninstall `RustVncServer`
/// as a Session 0 `LocalSystem` Windows Service.
#[must_use]
pub fn windows_service_sc_commands(exe_path: &Path) -> Vec<String> {
    let dir = r"%ProgramData%\RustVNC Server";
    let password_file = format!(r"{dir}\password.txt");
    let bin = format!(
        r#"\"{}\" service --password-file \"{password_file}\""#,
        exe_path.display()
    );
    vec![
        format!("mkdir \"{dir}\""),
        // SYSTEM and Administrators only, by SID so it works on every Windows language.
        format!(
            "icacls.exe \"{dir}\" /inheritance:r /grant:r *S-1-5-18:(OI)(CI)F *S-1-5-32-544:(OI)(CI)F"
        ),
        format!("notepad.exe \"{password_file}\""),
        format!(
            "sc.exe create {WINDOWS_SERVICE_NAME} binPath= \"{bin}\" start= auto DisplayName= \"{WINDOWS_SERVICE_DISPLAY_NAME}\""
        ),
        format!(
            "sc.exe description {WINDOWS_SERVICE_NAME} \"Experimental. Cannot show the desktop of a signed-in user yet.\""
        ),
        format!("sc.exe start {WINDOWS_SERVICE_NAME}"),
        format!("sc.exe stop {WINDOWS_SERVICE_NAME}"),
        format!("sc.exe delete {WINDOWS_SERVICE_NAME}"),
    ]
}

#[cfg(windows)]
#[allow(unsafe_code)]
fn windows_active_console_session_id() -> u32 {
    use windows::Win32::System::RemoteDesktop::WTSGetActiveConsoleSessionId;
    // SAFETY: `WTSGetActiveConsoleSessionId` has no pointer preconditions.
    unsafe { WTSGetActiveConsoleSessionId() }
}

#[cfg(windows)]
#[allow(unsafe_code)]
fn windows_current_process_session_id() -> u32 {
    use windows::Win32::System::RemoteDesktop::ProcessIdToSessionId;
    let mut sid = 0u32;
    // SAFETY: `sid` is a valid mutable stack u32.
    let ok = unsafe { ProcessIdToSessionId(std::process::id(), &raw mut sid) };
    if ok.is_ok() { sid } else { 1 }
}

#[cfg(windows)]
#[allow(unsafe_code)]
fn windows_input_desktop_name() -> Option<String> {
    use std::ffi::c_void;
    use windows::Win32::System::StationsAndDesktops::{
        CloseDesktop, DESKTOP_ACCESS_FLAGS, GetUserObjectInformationW, OpenInputDesktop, UOI_NAME,
    };

    // SAFETY: Handle returned by `OpenInputDesktop` is closed via `CloseDesktop` before returning.
    unsafe {
        let hdesk = OpenInputDesktop(
            windows::Win32::System::StationsAndDesktops::DESKTOP_CONTROL_FLAGS(0),
            false,
            DESKTOP_ACCESS_FLAGS(0x0001), // DESKTOP_READOBJECTS
        )
        .ok()?;

        let mut buf = [0u16; 128];
        let mut needed = 0u32;
        let ok = GetUserObjectInformationW(
            windows::Win32::Foundation::HANDLE(hdesk.0),
            UOI_NAME,
            Some(buf.as_mut_ptr().cast::<c_void>()),
            u32::try_from(std::mem::size_of_val(&buf)).unwrap_or(256),
            Some(&raw mut needed),
        );
        let _ = CloseDesktop(hdesk);
        if ok.is_err() {
            return None;
        }
        let len = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
        Some(String::from_utf16_lossy(&buf[..len]))
    }
}

/// Work done by the service: gets a stop token and a callback to report that it is running.
pub type ServiceMain = Box<
    dyn FnOnce(tokio_util::sync::CancellationToken, &dyn Fn()) -> Result<(), String>
        + Send
        + 'static,
>;

/// Writes an error to the Windows "Application" event log. A service has no console to print to.
#[cfg(windows)]
#[allow(unsafe_code)]
fn log_service_error(message: &str) {
    use windows::Win32::System::EventLog::{
        DeregisterEventSource, EVENTLOG_ERROR_TYPE, RegisterEventSourceW, ReportEventW,
    };
    use windows::core::{HSTRING, PCWSTR};

    let message = HSTRING::from(message);
    // SAFETY: Both strings are NUL-terminated and outlive the calls; the handle is closed.
    unsafe {
        let Ok(log) = RegisterEventSourceW(None, &HSTRING::from(WINDOWS_SERVICE_NAME)) else {
            return;
        };
        let _ = ReportEventW(
            log,
            EVENTLOG_ERROR_TYPE,
            0,
            1,
            None,
            0,
            Some(&[PCWSTR(message.as_ptr())]),
            None,
        );
        let _ = DeregisterEventSource(log);
    }
}

/// Dispatches the process into the Windows Service Control Manager (`StartServiceCtrlDispatcherW`).
///
/// When launched by Windows SCM in Session 0, this registers the service control handler and runs
/// `on_run` until `SERVICE_CONTROL_STOP`/`SHUTDOWN`. `on_run` calls its second argument once the
/// server accepts connections, which reports `SERVICE_RUNNING`. An error it returns goes to the
/// Windows event log, and the service stops with a failure code. When invoked interactively from a console outside SCM, returns an
/// informative error directing the user to `rustvnc-server run` or `sc.exe start`.
#[cfg(windows)]
#[allow(unsafe_code, clippy::too_many_lines)]
pub fn run_windows_service_dispatcher(
    on_run: ServiceMain,
) -> Result<(), crate::error::ServerError> {
    use std::sync::{Mutex, OnceLock};
    use tokio_util::sync::CancellationToken;
    use windows::Win32::Foundation::ERROR_SERVICE_SPECIFIC_ERROR;
    use windows::Win32::System::Services::{
        RegisterServiceCtrlHandlerExW, SERVICE_ACCEPT_SHUTDOWN, SERVICE_ACCEPT_STOP,
        SERVICE_CONTROL_INTERROGATE, SERVICE_CONTROL_SHUTDOWN, SERVICE_CONTROL_STOP,
        SERVICE_RUNNING, SERVICE_START_PENDING, SERVICE_STATUS, SERVICE_STATUS_CURRENT_STATE,
        SERVICE_STATUS_HANDLE, SERVICE_STOP_PENDING, SERVICE_STOPPED, SERVICE_TABLE_ENTRYW,
        SERVICE_WIN32_OWN_PROCESS, SetServiceStatus, StartServiceCtrlDispatcherW,
    };
    use windows::core::{PCWSTR, PWSTR};

    /// Longest expected start: a new RSA key may have to be generated first.
    const START_WAIT_MS: u32 = 60_000;
    static CALLBACK: OnceLock<Mutex<Option<ServiceMain>>> = OnceLock::new();
    static STOP_TOKEN: OnceLock<CancellationToken> = OnceLock::new();
    static STATUS_HANDLE: OnceLock<Mutex<Option<isize>>> = OnceLock::new();

    fn report_status(
        handle: SERVICE_STATUS_HANDLE,
        state: SERVICE_STATUS_CURRENT_STATE,
        wait_ms: u32,
        failed: bool,
    ) {
        let accepted = if state == SERVICE_RUNNING {
            SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN
        } else {
            0
        };
        let status = SERVICE_STATUS {
            dwServiceType: SERVICE_WIN32_OWN_PROCESS,
            dwCurrentState: state,
            dwControlsAccepted: accepted,
            dwWin32ExitCode: if failed {
                ERROR_SERVICE_SPECIFIC_ERROR.0
            } else {
                0
            },
            dwServiceSpecificExitCode: u32::from(failed),
            dwCheckPoint: 0,
            dwWaitHint: wait_ms,
        };
        // SAFETY: `handle` is the valid `SERVICE_STATUS_HANDLE` returned by `RegisterServiceCtrlHandlerExW`.
        unsafe {
            let _ = SetServiceStatus(handle, &raw const status);
        }
    }

    unsafe extern "system" fn ctrl_handler(
        control: u32,
        _event_type: u32,
        _event_data: *mut std::ffi::c_void,
        _context: *mut std::ffi::c_void,
    ) -> u32 {
        match control {
            SERVICE_CONTROL_STOP | SERVICE_CONTROL_SHUTDOWN => {
                if let Some(tok) = STOP_TOKEN.get() {
                    tok.cancel();
                }
                if let Some(m) = STATUS_HANDLE.get()
                    && let Ok(g) = m.lock()
                    && let Some(raw) = *g
                {
                    report_status(
                        SERVICE_STATUS_HANDLE(raw as *mut std::ffi::c_void),
                        SERVICE_STOP_PENDING,
                        3000,
                        false,
                    );
                }
                0
            }
            SERVICE_CONTROL_INTERROGATE => 0,
            _ => 120, // ERROR_CALL_NOT_IMPLEMENTED
        }
    }

    unsafe extern "system" fn service_main(_argc: u32, _argv: *mut PWSTR) {
        let name_w: Vec<u16> = WINDOWS_SERVICE_NAME
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();
        // SAFETY: `name_w` is NUL-terminated UTF-16 and `ctrl_handler` matches `LPHANDLER_FUNCTION_EX`.
        let Ok(handle) = (unsafe {
            RegisterServiceCtrlHandlerExW(PCWSTR(name_w.as_ptr()), Some(ctrl_handler), None)
        }) else {
            return;
        };

        let h_cell = STATUS_HANDLE.get_or_init(|| Mutex::new(None));
        if let Ok(mut g) = h_cell.lock() {
            *g = Some(handle.0 as isize);
        }

        report_status(handle, SERVICE_START_PENDING, START_WAIT_MS, false);
        let tok = STOP_TOKEN.get_or_init(CancellationToken::new).clone();
        let on_run = CALLBACK
            .get()
            .and_then(|cell| cell.lock().ok().and_then(|mut g| g.take()));
        let running = || report_status(handle, SERVICE_RUNNING, 0, false);
        let result = on_run.map_or(Ok(()), |on_run| on_run(tok, &running));
        if let Err(err) = &result {
            log_service_error(err);
        }
        report_status(handle, SERVICE_STOPPED, 0, result.is_err());
    }

    let cell = CALLBACK.get_or_init(|| Mutex::new(None));
    if let Ok(mut guard) = cell.lock() {
        *guard = Some(on_run);
    }

    let mut svc_name_w: Vec<u16> = WINDOWS_SERVICE_NAME
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    let table = [
        SERVICE_TABLE_ENTRYW {
            lpServiceName: PWSTR(svc_name_w.as_mut_ptr()),
            lpServiceProc: Some(service_main),
        },
        SERVICE_TABLE_ENTRYW {
            lpServiceName: PWSTR::null(),
            lpServiceProc: None,
        },
    ];

    // SAFETY: `table` is NUL-terminated as required by `StartServiceCtrlDispatcherW`.
    unsafe { StartServiceCtrlDispatcherW(table.as_ptr()) }.map_err(|e| {
        crate::error::ServerError::Broker(format!(
            "StartServiceCtrlDispatcherW failed ({e}). Start via Windows Service Manager (`sc.exe start {WINDOWS_SERVICE_NAME}`) or use `rustvnc-server run` for User Mode."
        ))
    })
}

#[cfg(not(windows))]
pub fn run_windows_service_dispatcher(
    _on_run: ServiceMain,
) -> Result<(), crate::error::ServerError> {
    Err(crate::error::ServerError::Broker(
        "Windows Service Mode is only supported on Windows; use `rustvnc-server run` (systemd/launchd)".to_owned(),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host_session_info_and_sc_commands_are_well_formed() {
        let info = query_host_session_info();
        assert_ne!(info.broker_endpoint, "");
        assert_ne!(info.input_desktop_name, "");

        let cmds =
            windows_service_sc_commands(Path::new(r"C:\Program Files\RustVNC\rustvnc-server.exe"));
        assert!(cmds.iter().any(|c| c.contains(
            r#"sc.exe create RustVncServer binPath= "\"C:\Program Files\RustVNC\rustvnc-server.exe\" service --password-file \"%ProgramData%\RustVNC Server\password.txt\"" start= auto"#
        )));
    }
}
