//! Linux process hardening (`PR_SET_DUMPABLE`, `PR_SET_NO_NEW_PRIVS`, Landlock LSM,
//! and a conservative `seccomp-bpf` denylist).

use std::ffi::CString;
use std::mem::size_of;
use std::os::unix::ffi::OsStrExt;
use std::path::Path;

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
    let mut out = Vec::with_capacity(4);
    out.push(disable_dumpable());
    out.push(enable_no_new_privs());
    out.push(apply_landlock(config));
    out.push(apply_seccomp_denylist());
    out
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
            detail: "Skipped (no explicit writable app directories configured)".to_owned(),
        };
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

    // Allow read-only access to standard system libraries, fonts, GPU/Wayland/X11 sockets, and caller paths.
    let system_ro = [
        "/usr", "/lib", "/lib64", "/bin", "/etc", "/proc", "/sys", "/dev", "/run",
    ];
    for p in system_ro {
        add_landlock_path_rule(ruleset_fd_i32, Path::new(p), LANDLOCK_FS_READ);
    }
    for p in &config.allowed_read_paths {
        add_landlock_path_rule(ruleset_fd_i32, p, LANDLOCK_FS_READ);
    }
    // Allow read/write to explicitly configured app directories + `/tmp` + `/dev/shm` + runtime sockets.
    for p in ["/tmp", "/dev/shm", "/run/user"] {
        add_landlock_path_rule(ruleset_fd_i32, Path::new(p), LANDLOCK_FS_READ_WRITE);
    }
    for p in &config.allowed_write_paths {
        add_landlock_path_rule(ruleset_fd_i32, p, LANDLOCK_FS_READ_WRITE);
    }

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

#[allow(unsafe_code)]
fn add_landlock_path_rule(ruleset_fd: i32, path: &Path, access: u64) {
    let Ok(cpath) = CString::new(path.as_os_str().as_bytes()) else {
        return;
    };
    // SAFETY: `cpath` is a valid NUL-terminated path string; `O_PATH | O_CLOEXEC` only opens a path handle.
    let fd = unsafe { libc::open(cpath.as_ptr(), libc::O_PATH | libc::O_CLOEXEC) };
    if fd < 0 {
        return;
    }
    let rule = LandlockPathBeneathAttr {
        allowed_access: access,
        parent_fd: fd,
    };
    // SAFETY: `rule` is initialized and `ruleset_fd` / `fd` are valid open descriptors.
    let _ = unsafe {
        libc::syscall(
            libc::SYS_landlock_add_rule,
            ruleset_fd,
            LANDLOCK_RULE_PATH_BENEATH,
            std::ptr::from_ref(&rule),
            0u32,
        )
    };
    // SAFETY: Closing our owned temporary `O_PATH` fd.
    unsafe {
        libc::close(fd);
    }
}

#[allow(unsafe_code)]
fn apply_seccomp_denylist() -> PolicyOutcome {
    // Minimal classic BPF filter blocking dangerous privileged/kernel-attack syscalls while
    // permitting all normal GUI, GPU, socket, and thread syscalls.
    #[repr(C)]
    #[derive(Clone, Copy)]
    struct SockFilter {
        code: u16,
        jt: u8,
        jf: u8,
        k: u32,
    }

    #[repr(C)]
    struct SockFprog {
        len: u16,
        filter: *const SockFilter,
    }

    const BPF_LD: u16 = 0x00;
    const BPF_W: u16 = 0x00;
    const BPF_ABS: u16 = 0x20;
    const BPF_JMP: u16 = 0x05;
    const BPF_JEQ: u16 = 0x10;
    const BPF_K: u16 = 0x00;
    const BPF_RET: u16 = 0x06;
    const SECCOMP_RET_ALLOW: u32 = 0x7fff_0000;
    const SECCOMP_RET_ERRNO_EPERM: u32 = 0x0005_0000 | (libc::EPERM as u32);
    const SECCOMP_MODE_FILTER: libc::c_ulong = 2;

    let blocked_syscalls: &[i64] = &[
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

    let mut prog = Vec::with_capacity(blocked_syscalls.len() + 3);
    // Load `seccomp_data.nr` (offset 0).
    prog.push(SockFilter {
        code: BPF_LD | BPF_W | BPF_ABS,
        jt: 0,
        jf: 0,
        k: 0,
    });
    for (idx, &nr) in blocked_syscalls.iter().enumerate() {
        let Ok(nr_u32) = u32::try_from(nr) else {
            continue;
        };
        let remaining = blocked_syscalls.len().saturating_sub(idx + 1);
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
                blocked_syscalls.len()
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
