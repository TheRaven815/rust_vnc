//! Cross-platform desktop URL and folder launchers.
//!
//! On Linux, `rustvnc` enables `PR_SET_NO_NEW_PRIVS`, `seccomp-bpf`, and optionally Landlock.
//! Because those restrictions are inherited by direct child processes, spawning `xdg-open`
//! directly can prevent `setuid` wrappers (such as Snap's `snap-confine` used by Ubuntu's
//! default Firefox/Chromium packages) from starting. We therefore prefer session-level
//! D-Bus / XDG Desktop Portal and `systemd-run --user` launch paths so the browser or file
//! manager runs outside `rustvnc`'s restricted process tree, falling back to `xdg-open` only
//! when neither session service is available.

#[cfg(any(test, all(unix, not(target_os = "macos"))))]
use std::fmt::Write as _;
use std::path::Path;
use std::process::Command;

/// Opens a validated HTTP/HTTPS URL in the user's default browser.
pub fn open_url_in_browser(url: &str) -> Result<(), String> {
    #[cfg(target_os = "windows")]
    {
        Command::new("rundll32.exe")
            .args(["url.dll,FileProtocolHandler", url])
            .spawn()
            .map(|_| ())
            .map_err(|err| format!("failed to open browser: {err}"))
    }
    #[cfg(target_os = "macos")]
    {
        Command::new("open")
            .arg(url)
            .spawn()
            .map(|_| ())
            .map_err(|err| format!("failed to open browser: {err}"))
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        let owned = url.to_owned();
        spawn_linux_desktop_worker("open-url", move || open_url_linux(&owned))
    }
}

/// Opens a local directory in the host OS file manager, creating it first if needed.
pub fn open_folder_in_file_manager(dir: &Path) -> Result<(), String> {
    std::fs::create_dir_all(dir).map_err(|e| e.to_string())?;
    #[cfg(target_os = "windows")]
    {
        Command::new("explorer")
            .arg(dir)
            .spawn()
            .map(|_| ())
            .map_err(|e| format!("failed to open folder: {e}"))
    }
    #[cfg(target_os = "macos")]
    {
        Command::new("open")
            .arg(dir)
            .spawn()
            .map(|_| ())
            .map_err(|e| format!("failed to open folder: {e}"))
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        let abs = std::fs::canonicalize(dir).unwrap_or_else(|_| dir.to_path_buf());
        spawn_linux_desktop_worker("open-folder", move || open_folder_linux(&abs))
    }
}

/// Quotes a string as a `GVariant` string literal for `gdbus call`.
#[cfg(any(test, all(unix, not(target_os = "macos"))))]
#[must_use]
pub fn gvariant_quote(value: &str) -> String {
    let mut out = String::with_capacity(value.len() + 2);
    out.push('\'');
    for ch in value.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '\'' => out.push_str("\\'"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => {
                let _ = write!(out, "\\u{:04x}", u32::from(c));
            }
            c => out.push(c),
        }
    }
    out.push('\'');
    out
}

/// Encodes raw POSIX path bytes as a `file://` URI per RFC 3986.
#[cfg(any(test, all(unix, not(target_os = "macos"))))]
#[must_use]
pub fn file_uri_from_unix_bytes(path_bytes: &[u8]) -> String {
    let mut out = String::with_capacity(7 + path_bytes.len());
    out.push_str("file://");
    if !path_bytes.starts_with(b"/") {
        out.push('/');
    }
    for &b in path_bytes {
        if b.is_ascii_alphanumeric() || matches!(b, b'/' | b'-' | b'.' | b'_' | b'~') {
            out.push(char::from(b));
        } else {
            let _ = write!(out, "%{b:02X}");
        }
    }
    out
}

#[cfg(all(unix, not(target_os = "macos")))]
fn spawn_linux_desktop_worker(
    name: &str,
    f: impl FnOnce() -> Result<(), String> + Send + 'static,
) -> Result<(), String> {
    std::thread::Builder::new()
        .name(format!("rustvnc-{name}"))
        .spawn(move || {
            if let Err(err) = f() {
                tracing::warn!(target: "Desktop", %err, "Failed to launch Linux desktop handler");
            }
        })
        .map(|_| ())
        .map_err(|err| format!("failed to start {name}: {err}"))
}

#[cfg(all(unix, not(target_os = "macos")))]
fn run_quiet_status(cmd: &mut Command) -> bool {
    use std::process::Stdio;
    cmd.stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|status| status.success())
}

#[cfg(all(unix, not(target_os = "macos")))]
fn open_url_linux(url: &str) -> Result<(), String> {
    // 1. Prefer XDG Desktop Portal so the browser is launched by xdg-desktop-portal outside
    //    our PR_SET_NO_NEW_PRIVS / seccomp / Landlock context (fixes Snap browsers).
    let quoted = gvariant_quote(url);
    if run_quiet_status(Command::new("gdbus").args([
        "call",
        "--session",
        "--timeout",
        "3",
        "--dest",
        "org.freedesktop.portal.Desktop",
        "--object-path",
        "/org/freedesktop/portal/desktop",
        "--method",
        "org.freedesktop.portal.OpenURI.OpenURI",
        "",
        &quoted,
        "{}",
    ])) {
        return Ok(());
    }

    // 2. Ask systemd --user to launch xdg-open in a clean transient unit without our
    //    PR_SET_NO_NEW_PRIVS or Landlock restrictions.
    if run_quiet_status(Command::new("systemd-run").args([
        "--user",
        "--quiet",
        "--collect",
        "--no-block",
        "--",
        "xdg-open",
        url,
    ])) {
        return Ok(());
    }

    // 3. Fallback for minimal desktops without a portal or systemd user session.
    Command::new("xdg-open")
        .arg(url)
        .spawn()
        .map(|_| ())
        .map_err(|err| format!("failed to open browser: {err}"))
}

#[cfg(all(unix, not(target_os = "macos")))]
fn open_folder_linux(dir: &Path) -> Result<(), String> {
    use std::os::unix::ffi::OsStrExt;

    let uri = file_uri_from_unix_bytes(dir.as_os_str().as_bytes());
    let arg_list = format!("[{}]", gvariant_quote(&uri));
    // 1. Prefer D-Bus FileManager1 activation so the file manager runs in the user's session.
    if run_quiet_status(Command::new("gdbus").args([
        "call",
        "--session",
        "--timeout",
        "3",
        "--dest",
        "org.freedesktop.FileManager1",
        "--object-path",
        "/org/freedesktop/FileManager1",
        "--method",
        "org.freedesktop.FileManager1.ShowFolders",
        &arg_list,
        "",
    ])) {
        return Ok(());
    }

    // 2. Launch xdg-open under systemd --user without inheriting PR_SET_NO_NEW_PRIVS/Landlock.
    if run_quiet_status(
        Command::new("systemd-run")
            .args([
                "--user",
                "--quiet",
                "--collect",
                "--no-block",
                "--",
                "xdg-open",
            ])
            .arg(dir),
    ) {
        return Ok(());
    }

    // 3. Fallback to direct xdg-open.
    Command::new("xdg-open")
        .arg(dir)
        .spawn()
        .map(|_| ())
        .map_err(|err| format!("failed to open folder: {err}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gvariant_quote_escapes_special_and_control_chars() {
        assert_eq!(
            gvariant_quote("https://github.com/a'b\\c\n"),
            "'https://github.com/a\\'b\\\\c\\n'"
        );
    }

    #[test]
    fn file_uri_encodes_spaces_unicode_and_reserved_chars() {
        assert_eq!(
            file_uri_from_unix_bytes(b"/home/user/My Recordings/100% #1.avi"),
            "file:///home/user/My%20Recordings/100%25%20%231.avi"
        );
        assert_eq!(
            file_uri_from_unix_bytes("/home/türk/kayıt".as_bytes()),
            "file:///home/t%C3%BCrk/kay%C4%B1t"
        );
    }
}
