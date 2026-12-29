//! Linux process hardening (`PR_SET_DUMPABLE`, `PR_SET_NO_NEW_PRIVS`, Landlock LSM,
//! and a conservative `seccomp-bpf` denylist).

use std::fs::{File, OpenOptions};
use std::mem::size_of;
use std::os::fd::AsRawFd;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

use crate::{HardeningConfig, PolicyOutcome, PolicyStatus};

const LANDLOCK_CREATE_RULESET_VERSION: u32 = 1 << 0;
const LANDLOCK_RULE_PATH_BENEATH: u32 = 1;

// Landlock ABI v1 filesystem access rights.
const LANDLOCK_ACCESS_FS_EXECUTE: u64 = 1 << 0;
const LANDLOCK_ACCESS_FS_WRITE_FILE: u64 = 1 << 1;
const LANDLOCK_ACCESS_FS_READ_FILE: u64 = 1 << 2;
const LANDLOCK_ACCESS_FS_READ_DIR: u64 = 1 << 3;
const LANDLOCK_ACCESS_FS_REMOVE_DIR: u64 = 1 << 4;
const LANDLOCK_ACCESS_FS_REMOVE_FILE: u64 = 1 << 5;
const LANDLOCK_ACCESS_FS_MAKE_CHAR: u64 = 1 << 6;
const LANDLOCK_ACCESS_FS_MAKE_DIR: u64 = 1 << 7;
const LANDLOCK_ACCESS_FS_MAKE_REG: u64 = 1 << 8;
const LANDLOCK_ACCESS_FS_MAKE_SOCK: u64 = 1 << 9;
const LANDLOCK_ACCESS_FS_MAKE_FIFO: u64 = 1 << 10;
const LANDLOCK_ACCESS_FS_MAKE_BLOCK: u64 = 1 << 11;
const LANDLOCK_ACCESS_FS_MAKE_SYM: u64 = 1 << 12;

const LANDLOCK_FS_READ: u64 =
    LANDLOCK_ACCESS_FS_EXECUTE | LANDLOCK_ACCESS_FS_READ_FILE | LANDLOCK_ACCESS_FS_READ_DIR;
const LANDLOCK_FS_READ_WRITE: u64 = LANDLOCK_FS_READ
    | LANDLOCK_ACCESS_FS_WRITE_FILE
    | LANDLOCK_ACCESS_FS_REMOVE_DIR
    | LANDLOCK_ACCESS_FS_REMOVE_FILE
    | LANDLOCK_ACCESS_FS_MAKE_DIR
    | LANDLOCK_ACCESS_FS_MAKE_REG
    | LANDLOCK_ACCESS_FS_MAKE_SOCK
    | LANDLOCK_ACCESS_FS_MAKE_FIFO
    | LANDLOCK_ACCESS_FS_MAKE_SYM;
/// The only rights the kernel accepts in a rule for something that is not a directory.
const LANDLOCK_FS_FILE: u64 =
    LANDLOCK_ACCESS_FS_EXECUTE | LANDLOCK_ACCESS_FS_WRITE_FILE | LANDLOCK_ACCESS_FS_READ_FILE;
const LANDLOCK_FS_ALL_V1: u64 =
    LANDLOCK_FS_READ_WRITE | LANDLOCK_ACCESS_FS_MAKE_CHAR | LANDLOCK_ACCESS_FS_MAKE_BLOCK;

#[repr(C)]
struct LandlockRulesetAttr {
    handled_access_fs: u64,
}

#[repr(C, packed)]
struct LandlockPathBeneathAttr {
    allowed_access: u64,
    parent_fd: i32,
}

pub fn apply(config: &HardeningConfig) -> Vec<PolicyOutcome> {
    vec![
        disable_dumpable(),
        enable_no_new_privs(),
        apply_landlock(config),
        apply_seccomp_denylist(),
    ]
}

#[allow(unsafe_code)]
fn disable_dumpable() -> PolicyOutcome {
    // SAFETY: `prctl(PR_SET_DUMPABLE, 0, ...)` is a standard Linux syscall with scalar arguments.
    let rc = unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) };
    if rc == 0 {
        PolicyOutcome {
            name: "linux.non_dumpable".to_owned(),
            status: PolicyStatus::Applied,
            detail: "PR_SET_DUMPABLE=0 (blocks core dumps and unprivileged ptrace)".to_owned(),
        }
    } else {
        PolicyOutcome {
            name: "linux.non_dumpable".to_owned(),
            status: PolicyStatus::Failed,
            detail: format!(
                "prctl(PR_SET_DUMPABLE) failed: {}",
                std::io::Error::last_os_error()
            ),
        }
    }
}

#[allow(unsafe_code)]
fn enable_no_new_privs() -> PolicyOutcome {
    // SAFETY: `prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0)` takes only integer arguments.
    let rc = unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) };
    if rc == 0 {
        PolicyOutcome {
            name: "linux.no_new_privs".to_owned(),
            status: PolicyStatus::Applied,
            detail: "PR_SET_NO_NEW_PRIVS=1".to_owned(),
        }
    } else {
        PolicyOutcome {
            name: "linux.no_new_privs".to_owned(),
            status: PolicyStatus::Failed,
            detail: format!(
                "prctl(PR_SET_NO_NEW_PRIVS) failed: {}",
                std::io::Error::last_os_error()
            ),
        }
    }
}

#[allow(unsafe_code)]
fn apply_landlock(config: &HardeningConfig) -> PolicyOutcome {
    if config.allowed_write_paths.is_empty() {
        return PolicyOutcome {
            name: "linux.landlock".to_owned(),
            status: PolicyStatus::Skipped,
            detail: "Skipped (filesystem sandbox not enabled)".to_owned(),
        };
    }

    // The restriction cannot be undone, and a rule can only refer to a directory that exists.
    // Without its own directories the application could not work at all.
    let mut write_rules = Vec::new();
    for path in &config.allowed_write_paths {
        match open_path(path) {
            Ok(dir) => write_rules.push(dir),
            Err(err) => {
                return PolicyOutcome {
                    name: "linux.landlock".to_owned(),
                    status: PolicyStatus::Failed,
                    detail: format!("not enabled: cannot open '{}': {err}", path.display()),
                };
            }
        }
    }

    // Query Landlock ABI version (kernel >= 5.13 with LSM enabled).
    // SAFETY: `landlock_create_ruleset(NULL, 0, VERSION)` is the documented ABI probe.
    let abi = unsafe {
        libc::syscall(
            libc::SYS_landlock_create_ruleset,
            std::ptr::null::<LandlockRulesetAttr>(),
            0usize,
            LANDLOCK_CREATE_RULESET_VERSION,
        )
    };
    if abi < 1 {
        return PolicyOutcome {
            name: "linux.landlock".to_owned(),
            status: PolicyStatus::Unsupported,
            detail: format!(
                "Landlock LSM unavailable ({})",
                std::io::Error::last_os_error()
            ),
        };
    }

    let attr = LandlockRulesetAttr {
        handled_access_fs: LANDLOCK_FS_ALL_V1,
    };
    // SAFETY: `attr` is initialized and matches `size_of::<LandlockRulesetAttr>()`.
    let ruleset_fd = unsafe {
        libc::syscall(
            libc::SYS_landlock_create_ruleset,
            std::ptr::from_ref(&attr),
            size_of::<LandlockRulesetAttr>(),
            0u32,
        )
    };
    if ruleset_fd < 0 {
        return PolicyOutcome {
            name: "linux.landlock".to_owned(),
            status: PolicyStatus::Failed,
            detail: format!(
                "landlock_create_ruleset failed: {}",
                std::io::Error::last_os_error()
            ),
        };
    }

    let ruleset_fd_i32 = i32::try_from(ruleset_fd).unwrap_or(-1);

    add_landlock_rules(ruleset_fd_i32, config, &write_rules);

    // SAFETY: `ruleset_fd_i32` is a valid open Landlock ruleset fd and `PR_SET_NO_NEW_PRIVS` was set.
    let restrict_rc =
        unsafe { libc::syscall(libc::SYS_landlock_restrict_self, ruleset_fd_i32, 0u32) };
    // SAFETY: Close the temporary ruleset fd regardless of result.
    unsafe {
        libc::close(ruleset_fd_i32);
    }

    if restrict_rc == 0 {
        PolicyOutcome {
            name: "linux.landlock".to_owned(),
            status: PolicyStatus::Applied,
            detail: format!("Landlock ABI v{abi} filesystem sandbox active"),
        }
    } else {
        PolicyOutcome {
            name: "linux.landlock".to_owned(),
            status: PolicyStatus::Failed,
            detail: format!(
                "landlock_restrict_self failed: {}",
                std::io::Error::last_os_error()
            ),
        }
    }
}

fn add_landlock_rules(ruleset_fd: i32, config: &HardeningConfig, write_rules: &[File]) {
    // Not every distribution has all of these, so a missing one is not an error.
    let add_optional = |path: &Path, access| {
        if let Ok(target) = open_path(path) {
            add_landlock_path_rule(ruleset_fd, &target, access);
        }
    };
    // System libraries, fonts, GPU drivers and Wayland/X11 sockets.
    for p in [
        "/usr", "/lib", "/lib64", "/bin", "/etc", "/opt", "/nix", "/var", "/proc", "/sys", "/run",
    ] {
        add_optional(Path::new(p), LANDLOCK_FS_READ);
    }
    // GPU and sound devices and `/dev/null` are opened for writing.
    add_optional(
        Path::new("/dev"),
        LANDLOCK_FS_READ | LANDLOCK_ACCESS_FS_WRITE_FILE,
    );
    for p in session_read_paths()
        .iter()
        .chain(&config.allowed_read_paths)
    {
        add_optional(p, LANDLOCK_FS_READ);
    }
    for p in ["/tmp", "/dev/shm", "/run/user"] {
        add_optional(Path::new(p), LANDLOCK_FS_READ_WRITE);
    }
    if let Some(runtime_dir) = std::env::var_os("XDG_RUNTIME_DIR") {
        add_optional(Path::new(&runtime_dir), LANDLOCK_FS_READ_WRITE);
    }
    for dir in write_rules {
        add_landlock_path_rule(ruleset_fd, dir, LANDLOCK_FS_READ_WRITE);
    }
}

/// Files outside the system directories that a desktop session needs: the program itself, the X11
/// cookie, and the user's fonts and cursor themes.
fn session_read_paths() -> Vec<PathBuf> {
    let mut paths = Vec::new();
    paths.extend(std::env::current_exe());
    paths.extend(std::env::var_os("XAUTHORITY").map(PathBuf::from));
    if let Some(home) = std::env::home_dir() {
        for name in [
            ".Xauthority",
            ".fonts",
            ".icons",
            ".config/fontconfig",
            ".local/share/fonts",
            ".local/share/icons",
        ] {
            paths.push(home.join(name));
        }
    }
    paths
}

/// Opens `path` only as a reference for a Landlock rule.
fn open_path(path: &Path) -> std::io::Result<File> {
    OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_PATH)
        .open(path)
}

#[allow(unsafe_code)]
fn add_landlock_path_rule(ruleset_fd: i32, target: &File, access: u64) {
    let is_dir = target.metadata().is_ok_and(|meta| meta.is_dir());
    let rule = LandlockPathBeneathAttr {
        allowed_access: if is_dir {
            access
        } else {
            access & LANDLOCK_FS_FILE
        },
        parent_fd: target.as_raw_fd(),
    };
    // SAFETY: `rule` is initialized and both descriptors stay open for the whole call.
    let rc = unsafe {
        libc::syscall(
            libc::SYS_landlock_add_rule,
            ruleset_fd,
            LANDLOCK_RULE_PATH_BENEATH,
            std::ptr::from_ref(&rule),
            0u32,
        )
    };
    if rc != 0 {
        tracing::warn!(
            target: "Hardening",
            err = %std::io::Error::last_os_error(),
            "landlock_add_rule failed"
        );
    }
}

// Privileged and kernel-attack syscalls. All normal GUI, GPU, socket and thread syscalls stay allowed.
const BLOCKED_SYSCALLS: &[i64] = &[
    libc::SYS_ptrace,
    libc::SYS_kexec_load,
    libc::SYS_mount,
    libc::SYS_umount2,
    libc::SYS_init_module,
    libc::SYS_finit_module,
    libc::SYS_delete_module,
    libc::SYS_reboot,
    libc::SYS_swapon,
    libc::SYS_swapoff,
    libc::SYS_bpf,
];

// Validate `seccomp_data.arch` (offset 4) so 32-bit compatibility syscalls (e.g. x86 int 0x80
// on x86_64) cannot bypass the syscall number denylist.
#[cfg(target_arch = "x86_64")]
const EXPECTED_AUDIT_ARCH: Option<u32> = Some(0xC000_003E);
#[cfg(target_arch = "aarch64")]
const EXPECTED_AUDIT_ARCH: Option<u32> = Some(0xC000_00B7);
#[cfg(target_arch = "x86")]
const EXPECTED_AUDIT_ARCH: Option<u32> = Some(0x4000_0003);
#[cfg(target_arch = "arm")]
const EXPECTED_AUDIT_ARCH: Option<u32> = Some(0x4000_0028);
#[cfg(target_arch = "riscv64")]
const EXPECTED_AUDIT_ARCH: Option<u32> = Some(0xC000_00F3);
#[cfg(not(any(
    target_arch = "x86_64",
    target_arch = "aarch64",
    target_arch = "x86",
    target_arch = "arm",
    target_arch = "riscv64"
)))]
const EXPECTED_AUDIT_ARCH: Option<u32> = None;

#[repr(C)]
#[derive(Clone, Copy)]
struct SockFilter {
    code: u16,
    jt: u8,
    jf: u8,
    k: u32,
}

/// Classic BPF program: every blocked syscall and every foreign-architecture syscall returns EPERM.
fn seccomp_program(expected_arch: u32) -> Vec<SockFilter> {
    const BPF_LD: u16 = 0x00;
    const BPF_W: u16 = 0x00;
    const BPF_ABS: u16 = 0x20;
    const BPF_JMP: u16 = 0x05;
    const BPF_JEQ: u16 = 0x10;
    const BPF_K: u16 = 0x00;
    const BPF_RET: u16 = 0x06;
    const SECCOMP_RET_ALLOW: u32 = 0x7fff_0000;
    const SECCOMP_RET_ERRNO_EPERM: u32 = 0x0005_0000 | (libc::EPERM as u32);

    let mut prog = Vec::with_capacity(BLOCKED_SYSCALLS.len() + 6);
    // Load `seccomp_data.arch` (offset 4).
    prog.push(SockFilter {
        code: BPF_LD | BPF_W | BPF_ABS,
        jt: 0,
        jf: 0,
        k: 4,
    });
    // If arch matches native target, jump over the foreign-arch EPERM return.
    prog.push(SockFilter {
        code: BPF_JMP | BPF_JEQ | BPF_K,
        jt: 1,
        jf: 0,
        k: expected_arch,
    });
    prog.push(SockFilter {
        code: BPF_RET | BPF_K,
        jt: 0,
        jf: 0,
        k: SECCOMP_RET_ERRNO_EPERM,
    });
    // Load `seccomp_data.nr` (offset 0).
    prog.push(SockFilter {
        code: BPF_LD | BPF_W | BPF_ABS,
        jt: 0,
        jf: 0,
        k: 0,
    });
    for (idx, &nr) in BLOCKED_SYSCALLS.iter().enumerate() {
        let Ok(nr_u32) = u32::try_from(nr) else {
            continue;
        };
        let remaining = BLOCKED_SYSCALLS.len().saturating_sub(idx + 1);
        // If matched, jump past remaining checks + ALLOW to the ERRNO return instruction.
        let jt = u8::try_from(remaining + 1).unwrap_or(0);
        prog.push(SockFilter {
            code: BPF_JMP | BPF_JEQ | BPF_K,
            jt,
            jf: 0,
            k: nr_u32,
        });
    }
    // Default: ALLOW.
    prog.push(SockFilter {
        code: BPF_RET | BPF_K,
        jt: 0,
        jf: 0,
        k: SECCOMP_RET_ALLOW,
    });
    // Blocked match target: return EPERM.
    prog.push(SockFilter {
        code: BPF_RET | BPF_K,
        jt: 0,
        jf: 0,
        k: SECCOMP_RET_ERRNO_EPERM,
    });
    prog
}

#[allow(unsafe_code)]
fn apply_seccomp_denylist() -> PolicyOutcome {
    #[repr(C)]
    struct SockFprog {
        len: u16,
        filter: *const SockFilter,
    }

    const SECCOMP_MODE_FILTER: libc::c_ulong = 2;

    let Some(expected_arch) = EXPECTED_AUDIT_ARCH else {
        return PolicyOutcome {
            name: "linux.seccomp_bpf".to_owned(),
            status: PolicyStatus::Unsupported,
            detail: format!(
                "Seccomp-BPF audit arch constant not defined for {}",
                std::env::consts::ARCH
            ),
        };
    };

    let prog = seccomp_program(expected_arch);
    let fprog = SockFprog {
        len: u16::try_from(prog.len()).unwrap_or(0),
        filter: prog.as_ptr(),
    };

    // SAFETY: `fprog` references our valid stack-owned BPF program slice; `PR_SET_NO_NEW_PRIVS`
    // has already been set, and `prctl` copies the filter into kernel memory synchronously.
    let rc = unsafe {
        libc::prctl(
            libc::PR_SET_SECCOMP,
            SECCOMP_MODE_FILTER,
            std::ptr::from_ref(&fprog),
            0,
            0,
        )
    };
    if rc == 0 {
        PolicyOutcome {
            name: "linux.seccomp_bpf".to_owned(),
            status: PolicyStatus::Applied,
            detail: format!(
                "Seccomp-BPF denylist active ({} privileged syscalls blocked)",
                BLOCKED_SYSCALLS.len()
            ),
        }
    } else {
        PolicyOutcome {
            name: "linux.seccomp_bpf".to_owned(),
            status: PolicyStatus::Unsupported,
            detail: format!(
                "prctl(PR_SET_SECCOMP) declined: {}",
                std::io::Error::last_os_error()
            ),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::fs;

    use super::*;

    /// Landlock only binds the calling thread, so each case gets its own.
    fn sandboxed<T: Send>(allowed: &Path, check: impl FnOnce() -> T + Send) -> (PolicyOutcome, T) {
        let config = HardeningConfig {
            allowed_write_paths: vec![allowed.to_path_buf()],
            ..HardeningConfig::default()
        };
        std::thread::scope(|scope| {
            let run = move || {
                enable_no_new_privs();
                (apply_landlock(&config), check())
            };
            match scope.spawn(run).join() {
                Ok(result) => result,
                Err(panic) => std::panic::resume_unwind(panic),
            }
        })
    }

    #[test]
    fn landlock_keeps_app_directories_and_devices_usable() -> std::io::Result<()> {
        // `/tmp` is always writable in the sandbox, so work next to the test binary instead.
        let exe = std::env::current_exe()?;
        let root = exe.with_file_name(format!("landlock-test-{}", std::process::id()));
        let (app, other) = (root.join("app"), root.join("other"));
        fs::create_dir_all(&other)?;

        // A missing application directory must not lock the application out.
        let (outcome, write) = sandboxed(&app, || fs::write(other.join("a"), "a"));
        assert_ne!(outcome.status, PolicyStatus::Applied, "{outcome:?}");
        write?;

        fs::create_dir_all(&app)?;
        let (outcome, results) = sandboxed(&app, || {
            let own = fs::write(app.join("new.tmp"), "x")
                .and_then(|()| fs::rename(app.join("new.tmp"), app.join("config.toml")))
                .and_then(|()| fs::create_dir(app.join("sub")));
            let null = OpenOptions::new().write(true).open("/dev/null");
            let tmp = root.starts_with("/tmp");
            (own, null, tmp || fs::write(other.join("b"), "b").is_err())
        });
        fs::remove_dir_all(&root)?;
        let (own, null, outside_denied) = results;
        own?;
        null?;
        // Kernels without Landlock leave everything accessible.
        if outcome.status != PolicyStatus::Unsupported {
            assert_eq!(outcome.status, PolicyStatus::Applied, "{outcome:?}");
            assert!(outside_denied);
        }
        Ok(())
    }
}
