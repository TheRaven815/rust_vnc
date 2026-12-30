//! Entries in the Windows registry.

#![allow(unsafe_code)]

use std::io;
use std::path::Path;
use std::ptr;

use windows_sys::Win32::Foundation::{ERROR_FILE_NOT_FOUND, ERROR_SUCCESS, WIN32_ERROR};
use windows_sys::Win32::System::Registry::{
    HKEY, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, REG_SZ, RRF_RT_REG_SZ, RegDeleteKeyValueW,
    RegDeleteTreeW, RegGetValueW, RegSetKeyValueW,
};
use windows_sys::Win32::UI::Shell::{SHCNE_ASSOCCHANGED, SHCNF_IDLIST, SHChangeNotify};

use super::AssociationStatus;

const CLASSES: &str = r"Software\Classes";
const SCHEME: &str = "rustvnc";
const FILE_TYPE: &str = "RustVNC.Profile";
const EXTENSION: &str = ".vnc";
const OPEN: &str = r"shell\open\command";

pub(super) fn status(exe: &Path) -> AssociationStatus {
    let command = open_command(exe);
    let opens = |root, key: String| {
        read(root, &key).map(|found| found.to_lowercase() == command.to_lowercase())
    };
    let link = format!(r"{CLASSES}\{SCHEME}\{OPEN}");
    // The entry of the user wins over the one of the installation.
    match opens(HKEY_CURRENT_USER, link.clone()) {
        Some(true) => AssociationStatus::User,
        None if opens(HKEY_LOCAL_MACHINE, link) == Some(true) => AssociationStatus::Installation,
        _ => AssociationStatus::None,
    }
}

pub(super) fn associate(exe: &Path) -> io::Result<()> {
    associate_in(CLASSES, exe)?;
    notify_explorer();
    Ok(())
}

pub(super) fn dissociate() -> io::Result<()> {
    dissociate_in(CLASSES)?;
    notify_explorer();
    Ok(())
}

fn associate_in(classes: &str, exe: &Path) -> io::Result<()> {
    let command = open_command(exe);
    for (key, name, value) in [
        (SCHEME.to_owned(), "", "URL:RustVNC Protocol"),
        (SCHEME.to_owned(), "URL Protocol", ""),
        (format!(r"{SCHEME}\{OPEN}"), "", &command),
        (FILE_TYPE.to_owned(), "", "RustVNC Connection Profile"),
        (format!(r"{FILE_TYPE}\{OPEN}"), "", &command),
        (EXTENSION.to_owned(), "", FILE_TYPE),
    ] {
        write(&format!(r"{classes}\{key}"), name, value)?;
    }
    Ok(())
}

fn dissociate_in(classes: &str) -> io::Result<()> {
    let extension = format!(r"{classes}\{EXTENSION}");
    // Another program may have taken over the files since.
    if read(HKEY_CURRENT_USER, &extension).as_deref() == Some(FILE_TYPE) {
        let key = wide(&extension);
        // SAFETY: `key` is NUL-terminated; a null name selects the default value.
        removed(unsafe { RegDeleteKeyValueW(HKEY_CURRENT_USER, key.as_ptr(), ptr::null()) })?;
    }
    for name in [SCHEME, FILE_TYPE] {
        let key = wide(&format!(r"{classes}\{name}"));
        // SAFETY: `key` is NUL-terminated and never empty, so only this program's key is deleted.
        removed(unsafe { RegDeleteTreeW(HKEY_CURRENT_USER, key.as_ptr()) })?;
    }
    Ok(())
}

fn open_command(exe: &Path) -> String {
    format!("\"{}\" open \"%1\"", exe.display())
}

fn notify_explorer() {
    // SAFETY: This event takes no items.
    unsafe {
        SHChangeNotify(
            SHCNE_ASSOCCHANGED.cast_signed(),
            SHCNF_IDLIST,
            ptr::null(),
            ptr::null(),
        );
    }
}

/// Reads the default value of a key.
fn read(root: HKEY, key: &str) -> Option<String> {
    let key = wide(key);
    let mut buffer = vec![0u16; 2048];
    let mut bytes = u32::try_from(size_of_val(buffer.as_slice())).ok()?;
    // SAFETY: `buffer` has room for `bytes` bytes, and the other pointers are valid or null.
    let result = unsafe {
        RegGetValueW(
            root,
            key.as_ptr(),
            ptr::null(),
            RRF_RT_REG_SZ,
            ptr::null_mut(),
            buffer.as_mut_ptr().cast(),
            &raw mut bytes,
        )
    };
    (result == ERROR_SUCCESS).then(|| {
        let text = buffer.split(|&unit| unit == 0).next().unwrap_or_default();
        String::from_utf16_lossy(text)
    })
}

/// Writes a value of the current user, creating the key if needed.
fn write(key: &str, name: &str, value: &str) -> io::Result<()> {
    let (key, name, value) = (wide(key), wide(name), wide(value));
    let bytes =
        u32::try_from(size_of_val(value.as_slice())).map_err(|_| io::ErrorKind::InvalidInput)?;
    // SAFETY: The strings are NUL-terminated and `value` has `bytes` bytes.
    check(unsafe {
        RegSetKeyValueW(
            HKEY_CURRENT_USER,
            key.as_ptr(),
            name.as_ptr(),
            REG_SZ,
            value.as_ptr().cast(),
            bytes,
        )
    })
}

fn check(result: WIN32_ERROR) -> io::Result<()> {
    if result == ERROR_SUCCESS {
        return Ok(());
    }
    Err(io::Error::from_raw_os_error(result.cast_signed()))
}

/// Like [`check`], but something that does not exist counts as removed.
fn removed(result: WIN32_ERROR) -> io::Result<()> {
    if result == ERROR_FILE_NOT_FOUND {
        return Ok(());
    }
    check(result)
}

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain([0]).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Key of the current user that is deleted at the end of the test.
    struct TestKey(String);

    impl Drop for TestKey {
        fn drop(&mut self) {
            let key = wide(&self.0);
            // SAFETY: `key` is NUL-terminated and names a key only this test uses.
            unsafe { RegDeleteTreeW(HKEY_CURRENT_USER, key.as_ptr()) };
        }
    }

    #[test]
    fn entries_are_added_and_removed_without_touching_other_programs() -> io::Result<()> {
        let root = TestKey(format!(r"Software\RustVNC-test-{}", std::process::id()));
        let value = |key: &str| read(HKEY_CURRENT_USER, &format!(r"{}\{key}", root.0));
        let exe = Path::new(r"C:\Program Files\Uzak Masaüstü\rustvnc.exe");
        let command = r#""C:\Program Files\Uzak Masaüstü\rustvnc.exe" open "%1""#;

        associate_in(&root.0, exe)?;
        associate_in(&root.0, exe)?;
        assert_eq!(
            value(r"rustvnc\shell\open\command").as_deref(),
            Some(command)
        );
        assert_eq!(
            value(r"RustVNC.Profile\shell\open\command").as_deref(),
            Some(command)
        );
        assert_eq!(value(".vnc").as_deref(), Some(FILE_TYPE));

        dissociate_in(&root.0)?;
        dissociate_in(&root.0)?;
        assert_eq!(value("rustvnc"), None);
        assert_eq!(value(FILE_TYPE), None);
        assert_eq!(value(".vnc"), None);

        associate_in(&root.0, exe)?;
        write(&format!(r"{}\.vnc", root.0), "", "Other.Program")?;
        dissociate_in(&root.0)?;
        assert_eq!(value(".vnc").as_deref(), Some("Other.Program"));
        Ok(())
    }

    #[test]
    fn an_unknown_program_is_not_associated() {
        let exe = Path::new(r"C:\does-not-exist\rustvnc.exe");
        assert_eq!(status(exe), AssociationStatus::None);
    }
}
