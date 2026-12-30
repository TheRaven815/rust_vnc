//! Entries in the application menu of the current user.

use std::io;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use super::AssociationStatus;

const DESKTOP_FILE: &str = "io.github.rustvnc.Viewer.desktop";
const DESKTOP_ENTRY: &str =
    include_str!("../../../../packaging/linux/io.github.rustvnc.Viewer.desktop");
const FILE_TYPES: &str = include_str!("../../../../packaging/linux/rustvnc-mime.xml");
const ICON: &[u8] = include_bytes!("../../../../packaging/assets/rustvnc-icon-64.png");
const LINK_TYPE: &str = "x-scheme-handler/rustvnc";
const PROFILE_TYPE: &str = "application/x-vnc";

pub(super) fn status(exe: &Path) -> AssociationStatus {
    let user_entry = data_home()
        .and_then(|dir| std::fs::read_to_string(entry_path(&dir)).ok())
        .map(|text| text == desktop_entry(&program(exe)));
    match user_entry {
        Some(true) if is_default() => AssociationStatus::User,
        None if is_default() => AssociationStatus::Installation,
        _ => AssociationStatus::None,
    }
}

pub(super) fn associate(exe: &Path) -> io::Result<()> {
    let data = data_home().ok_or(io::ErrorKind::NotFound)?;
    write_files(&data, &program(exe))?;
    refresh(&data);
    let status = Command::new("xdg-mime")
        .args(["default", DESKTOP_FILE, LINK_TYPE, PROFILE_TYPE])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()?;
    if !status.success() {
        return Err(io::Error::other(format!("xdg-mime: {status}")));
    }
    Ok(())
}

pub(super) fn dissociate() -> io::Result<()> {
    let data = data_home().ok_or(io::ErrorKind::NotFound)?;
    remove_files(&data)?;
    refresh(&data);
    Ok(())
}

/// Path that starts this program again. An `AppImage` runs from a temporary folder.
fn program(exe: &Path) -> PathBuf {
    std::env::var_os("APPIMAGE").map_or_else(|| exe.to_owned(), PathBuf::from)
}

fn data_home() -> Option<PathBuf> {
    std::env::var_os("XDG_DATA_HOME")
        .map(PathBuf::from)
        .filter(|path| path.is_absolute())
        .or_else(|| Some(PathBuf::from(std::env::var_os("HOME")?).join(".local/share")))
}

fn entry_path(data: &Path) -> PathBuf {
    data.join("applications").join(DESKTOP_FILE)
}

fn other_files(data: &Path) -> [(PathBuf, &'static [u8]); 2] {
    [
        (
            data.join("mime/packages/rustvnc.xml"),
            FILE_TYPES.as_bytes(),
        ),
        (
            data.join("icons/hicolor/64x64/apps/io.github.rustvnc.Viewer.png"),
            ICON,
        ),
    ]
}

fn write_files(data: &Path, exe: &Path) -> io::Result<()> {
    let entry = desktop_entry(exe);
    let files = [(entry_path(data), entry.as_bytes())]
        .into_iter()
        .chain(other_files(data));
    for (path, content) in files {
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir)?;
        }
        std::fs::write(path, content)?;
    }
    Ok(())
}

fn remove_files(data: &Path) -> io::Result<()> {
    let files = other_files(data).map(|(path, _)| path);
    for path in files.into_iter().chain([entry_path(data)]) {
        match std::fs::remove_file(path) {
            Err(err) if err.kind() != io::ErrorKind::NotFound => return Err(err),
            _ => {}
        }
    }
    Ok(())
}

/// The packaged menu entry, but with the path of this program.
fn desktop_entry(exe: &Path) -> String {
    let mut quoted = String::from("\"");
    for c in exe.to_string_lossy().chars() {
        match c {
            // Escaped once for the quotes and once for the file format.
            '\\' => quoted.push_str(r"\\\\"),
            '"' | '`' | '$' => quoted.extend([r"\\", c.to_string().as_str()]),
            '%' => quoted.push_str("%%"),
            _ => quoted.push(c),
        }
    }
    quoted.push('"');
    DESKTOP_ENTRY.replace("Exec=rustvnc ", &format!("Exec={quoted} "))
}

/// Updates the lists that desktops keep of these files. Many desktops do without them.
fn refresh(data: &Path) {
    for (tool, dir) in [
        ("update-mime-database", "mime"),
        ("update-desktop-database", "applications"),
    ] {
        let _ = Command::new(tool)
            .arg(data.join(dir))
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
}

fn is_default() -> bool {
    Command::new("xdg-mime")
        .args(["query", "default", LINK_TYPE])
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .is_ok_and(|output| output.stdout.trim_ascii() == DESKTOP_FILE.as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn menu_entry_starts_this_program() {
        let exec = |path| {
            desktop_entry(Path::new(path))
                .lines()
                .find_map(|line| line.strip_prefix("Exec=").map(str::to_owned))
        };
        assert_eq!(
            exec("/home/a b/rustvnc").as_deref(),
            Some("\"/home/a b/rustvnc\" open %u")
        );
        assert_eq!(
            exec("/tmp/100%$x/rustvnc").as_deref(),
            Some(r#""/tmp/100%%\\$x/rustvnc" open %u"#)
        );
    }

    #[test]
    fn files_are_added_and_removed() -> io::Result<()> {
        let data = std::env::temp_dir().join(format!("rustvnc-assoc-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&data);
        let exe = Path::new("/opt/rustvnc");
        write_files(&data, exe)?;
        assert_eq!(
            std::fs::read_to_string(entry_path(&data))?,
            desktop_entry(exe)
        );
        remove_files(&data)?;
        remove_files(&data)?;
        assert!(!entry_path(&data).exists());
        assert!(other_files(&data).iter().all(|(path, _)| !path.exists()));
        std::fs::remove_dir_all(&data)
    }
}
