//! Names and paths of files on this computer and on the server.

/// Returns `true` when `name` is a single file name that stays inside the directory it is joined to.
/// `windows` also rejects drive prefixes, alternate data streams and reserved device names.
pub fn is_plain_file_name(name: &str, windows: bool) -> bool {
    if matches!(name, "" | "." | "..") || name.contains(|c: char| c == '/' || c.is_control()) {
        return false;
    }
    if !windows {
        return true;
    }
    if name.contains(['\\', ':', '<', '>', '"', '|', '?', '*']) || name.ends_with(['.', ' ']) {
        return false;
    }
    let stem = name.split('.').next().unwrap_or(name).trim_end();
    let stem = stem.to_ascii_uppercase();
    let numbered_device = stem
        .strip_prefix("COM")
        .or_else(|| stem.strip_prefix("LPT"))
        .is_some_and(|n| {
            let mut chars = n.chars();
            matches!(chars.next(), Some('0'..='9' | '¹' | '²' | '³')) && chars.next().is_none()
        });
    !numbered_device
        && !matches!(
            stem.as_str(),
            "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$"
        )
}

pub fn is_windows_drive_path(path: &str) -> bool {
    let b = path.as_bytes();
    b.len() >= 2 && b[0].is_ascii_alphabetic() && b[1] == b':'
}

/// Joins a remote directory path and entry name cleanly (supports both POSIX `/` and Windows
/// `C:\...` remote paths returned by `UltraVNC` Windows servers).
#[must_use]
pub fn join_remote(dir: &str, name: &str) -> String {
    if is_windows_drive_path(name) {
        return name.to_owned();
    }
    if is_windows_drive_path(dir) {
        let trimmed = dir.trim_end_matches(['\\', '/']);
        return format!("{trimmed}\\{name}");
    }
    let trimmed = dir.trim_end_matches('/');
    if trimmed.is_empty() {
        format!("/{name}")
    } else {
        format!("{trimmed}/{name}")
    }
}

/// Computes parent directory for a remote path (supports both POSIX and Windows paths).
#[must_use]
pub fn parent_remote(dir: &str) -> String {
    if is_windows_drive_path(dir) {
        let trimmed = dir.trim_end_matches(['\\', '/']);
        // At drive root (`C:`), navigating up returns to `/` (drives list).
        if trimmed.len() <= 2 {
            return "/".to_owned();
        }
        return match trimmed.rfind(['\\', '/']) {
            Some(idx) if idx <= 2 => format!("{}\\", &trimmed[..2]),
            Some(idx) => trimmed[..idx].to_owned(),
            None => "/".to_owned(),
        };
    }
    let trimmed = dir.trim_end_matches('/');
    match trimmed.rfind('/') {
        Some(0) | None => "/".to_owned(),
        Some(idx) => trimmed[..idx].to_owned(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_plain_file_names_are_accepted() {
        for windows in [false, true] {
            for bad in ["", ".", "..", "../x", "/etc/passwd", "a/b", "a\0b", "a\nb"] {
                assert!(!is_plain_file_name(bad, windows), "{bad:?}");
            }
            for good in ["report.pdf", ".bashrc", "özet ğüş.txt", "a..b", "COM.txt"] {
                assert!(is_plain_file_name(good, windows), "{good:?}");
            }
        }
        for bad in [
            r"..\..\x",
            r"C:\x",
            "C:x",
            r"\\srv\share",
            "a.txt:ads",
            "x.",
            "x ",
            "nul",
            "NUL.txt",
            "com1.log",
            "COM¹",
            "lpt9",
            "CON .txt",
        ] {
            assert!(!is_plain_file_name(bad, true), "{bad:?}");
        }
        assert!(is_plain_file_name("a:b", false));
    }

    #[test]
    fn remote_path_helpers_handle_posix_and_windows_drives() {
        assert_eq!(join_remote("/", "C:\\"), "C:\\");
        assert_eq!(join_remote("C:\\", "Users"), "C:\\Users");
        assert_eq!(
            join_remote("C:\\Users", "alice.txt"),
            "C:\\Users\\alice.txt"
        );
        assert_eq!(parent_remote("C:\\Users\\alice"), "C:\\Users");
        assert_eq!(parent_remote("C:\\Users"), "C:\\");
        assert_eq!(parent_remote("C:\\"), "/");
        assert_eq!(join_remote("/dst", "a.txt"), "/dst/a.txt");
        assert_eq!(parent_remote("/dst/sub"), "/dst");
        assert_eq!(parent_remote("/dst"), "/");
    }
}
