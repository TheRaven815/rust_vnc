//! Build script for `rfb-app`: embeds the Windows `PerMonitorV2` + `asInvoker` application manifest
//! and the multi-resolution application icon + version info resource into `rustvnc.exe` when
//! targeting Windows MSVC (`P7.4`).

#![forbid(unsafe_code)]

use std::path::{Path, PathBuf};
use std::process::Command;

fn main() {
    println!("cargo:rerun-if-changed=../../packaging/windows/rustvnc.exe.manifest");
    println!("cargo:rerun-if-changed=../../packaging/windows/rustvnc.rc");
    println!("cargo:rerun-if-changed=../../packaging/windows/rustvnc.ico");
    println!("cargo:rerun-if-changed=../../packaging/assets/rustvnc-icon-64.png");

    let target_os = std::env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    let target_env = std::env::var("CARGO_CFG_TARGET_ENV").unwrap_or_default();

    if target_os != "windows" || target_env != "msvc" {
        return;
    }

    let manifest_dir =
        PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").unwrap_or_else(|_| ".".to_owned()));
    let win_pkg_dir = manifest_dir
        .join("..")
        .join("..")
        .join("packaging")
        .join("windows");

    // 1. Embed DPI-aware / asInvoker Windows application manifest.
    let manifest_path = win_pkg_dir.join("rustvnc.exe.manifest");
    if let Ok(canonical) = std::fs::canonicalize(&manifest_path) {
        let clean = strip_verbatim_prefix(&canonical);
        println!("cargo:rustc-link-arg-bin=rustvnc=/MANIFEST:EMBED");
        println!("cargo:rustc-link-arg-bin=rustvnc=/MANIFESTINPUT:{clean}");
    }

    // 2. Compile and link Windows `.rc` resource (multi-size `.ico` + dynamic `VS_VERSION_INFO`).
    let ico_path = win_pkg_dir.join("rustvnc.ico");
    if ico_path.exists()
        && let Ok(out_dir) = std::env::var("OUT_DIR")
    {
        let out_dir_path = PathBuf::from(&out_dir);
        let gen_rc_path = out_dir_path.join("rustvnc_generated.rc");
        let res_path = out_dir_path.join("rustvnc.res");
        let _ = std::fs::write(&gen_rc_path, render_windows_rc_source());
        let target_arch = std::env::var("CARGO_CFG_TARGET_ARCH").unwrap_or_default();
        if let Some(rc_exe) = find_windows_rc(&target_arch) {
            let mut cmd = Command::new(&rc_exe);
            cmd.current_dir(&win_pkg_dir)
                .arg("/nologo")
                .arg("/c")
                .arg("65001");
            if let Some(inc_dir) = find_windows_sdk_um_include(&rc_exe) {
                cmd.arg("/I").arg(inc_dir);
            }
            if let Some(shared_dir) = find_windows_sdk_shared_include(&rc_exe) {
                cmd.arg("/I").arg(shared_dir);
            }
            // `rc.exe` requires `/fo <out>` and all flags before the input `.rc` file.
            cmd.arg("/fo").arg(&res_path).arg(&gen_rc_path);
            match cmd.output() {
                Ok(output) if output.status.success() => {
                    let clean_res = strip_verbatim_prefix(&res_path);
                    println!("cargo:rustc-link-arg-bin=rustvnc={clean_res}");
                }
                Ok(output) => {
                    let stderr = String::from_utf8_lossy(&output.stderr);
                    let stdout = String::from_utf8_lossy(&output.stdout);
                    println!(
                        "cargo:warning=rc.exe exited with {}: {} {}",
                        output.status,
                        stdout.trim(),
                        stderr.trim()
                    );
                }
                Err(err) => {
                    println!(
                        "cargo:warning=failed to run rc.exe ({err}); rustvnc.exe icon resource was not embedded"
                    );
                }
            }
        } else {
            println!(
                "cargo:warning=Windows SDK rc.exe not found; rustvnc.exe icon resource was not embedded"
            );
        }
    }
}

fn render_windows_rc_source() -> String {
    let pkg_ver = std::env::var("CARGO_PKG_VERSION").unwrap_or_else(|_| "0.1.0".to_owned());
    let major = std::env::var("CARGO_PKG_VERSION_MAJOR").unwrap_or_else(|_| "0".to_owned());
    let minor = std::env::var("CARGO_PKG_VERSION_MINOR").unwrap_or_else(|_| "1".to_owned());
    let patch = std::env::var("CARGO_PKG_VERSION_PATCH").unwrap_or_else(|_| "0".to_owned());
    format!(
        r#"1 ICON "rustvnc.ico"

1 VERSIONINFO
FILEVERSION     {major},{minor},{patch},0
PRODUCTVERSION  {major},{minor},{patch},0
FILEFLAGSMASK   0x3FL
FILEFLAGS       0x0L
FILEOS          0x40004L
FILETYPE        0x1L
FILESUBTYPE     0x0L
BEGIN
    BLOCK "StringFileInfo"
    BEGIN
        BLOCK "040904B0"
        BEGIN
            VALUE "CompanyName",      "RustVNC Contributors\0"
            VALUE "FileDescription",  "RustVNC Viewer - Pure-Rust VNC Client\0"
            VALUE "FileVersion",      "{major}.{minor}.{patch}.0\0"
            VALUE "InternalName",     "rustvnc\0"
            VALUE "LegalCopyright",   "MIT OR Apache-2.0\0"
            VALUE "OriginalFilename", "rustvnc.exe\0"
            VALUE "ProductName",      "RustVNC Viewer\0"
            VALUE "ProductVersion",   "{pkg_ver}\0"
        END
    END
    BLOCK "VarFileInfo"
    BEGIN
        VALUE "Translation", 0x0409, 1200
    END
END
"#
    )
}

fn strip_verbatim_prefix(path: &Path) -> String {
    let text = path.to_string_lossy();
    text.strip_prefix(r"\\?\").unwrap_or(&text).to_owned()
}

fn find_windows_rc(target_arch: &str) -> Option<PathBuf> {
    let arch_dir = match target_arch {
        "aarch64" => "arm64",
        "x86" => "x86",
        _ => "x64",
    };

    // Check Windows 10/11 SDK kits first (pick highest `10.*` version directory).
    let kits_root = PathBuf::from(r"C:\Program Files (x86)\Windows Kits\10\bin");
    if let Ok(entries) = std::fs::read_dir(&kits_root) {
        let mut versions: Vec<(Vec<u32>, PathBuf)> = entries
            .filter_map(Result::ok)
            .map(|e| e.path())
            .filter(|p| p.is_dir())
            .filter_map(|p| {
                let name = p.file_name()?.to_str()?;
                if !name.starts_with("10.") {
                    return None;
                }
                let parsed: Vec<u32> = name.split('.').filter_map(|n| n.parse().ok()).collect();
                Some((parsed, p))
            })
            .collect();
        versions.sort_by(|a, b| a.0.cmp(&b.0));
        for (_, ver) in versions.into_iter().rev() {
            let candidate = ver.join(arch_dir).join("rc.exe");
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }

    // Fall back to `rc.exe` on PATH (e.g. Developer Command Prompt / CI).
    if Command::new("rc.exe").arg("/?").output().is_ok() {
        return Some(PathBuf::from("rc.exe"));
    }
    None
}

fn find_windows_sdk_um_include(rc_exe: &Path) -> Option<PathBuf> {
    let ver_name = rc_exe.parent()?.parent()?.file_name()?;
    let kits_root = rc_exe.parent()?.parent()?.parent()?.parent()?;
    let inc = kits_root.join("Include").join(ver_name).join("um");
    inc.is_dir().then_some(inc)
}

fn find_windows_sdk_shared_include(rc_exe: &Path) -> Option<PathBuf> {
    let ver_name = rc_exe.parent()?.parent()?.file_name()?;
    let kits_root = rc_exe.parent()?.parent()?.parent()?.parent()?;
    let inc = kits_root.join("Include").join(ver_name).join("shared");
    inc.is_dir().then_some(inc)
}
