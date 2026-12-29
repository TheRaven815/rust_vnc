//! Generic Unix (macOS / BSD) process hardening fallback.

use crate::{HardeningConfig, PolicyOutcome, PolicyStatus};

#[allow(unsafe_code)]
pub fn apply(_config: &HardeningConfig) -> Vec<PolicyOutcome> {
    let lim = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: `lim` is a valid initialized `libc::rlimit` struct for `RLIMIT_CORE`.
    let rc = unsafe { libc::setrlimit(libc::RLIMIT_CORE, &raw const lim) };
    let outcome = if rc == 0 {
        PolicyOutcome {
            name: "unix.disable_core_dumps".to_owned(),
            status: PolicyStatus::Applied,
            detail: "RLIMIT_CORE set to 0".to_owned(),
        }
    } else {
        PolicyOutcome {
            name: "unix.disable_core_dumps".to_owned(),
            status: PolicyStatus::Failed,
            detail: format!(
                "setrlimit(RLIMIT_CORE) failed: {}",
                std::io::Error::last_os_error()
            ),
        }
    };
    vec![outcome]
}
