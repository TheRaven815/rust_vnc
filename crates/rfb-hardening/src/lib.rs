//! Operating-system process hardening (`P7.2`):
//!
//! - **Windows:** `SetProcessMitigationPolicy` (`DEP`, `ASLR`, `ExtensionPointDisable`,
//!   `ImageLoadPolicy`, optional `DynamicCode`) with GPO / config / env opt-out (`RestrictedMode`).
//! - **Linux:** `PR_SET_DUMPABLE=0`, `PR_SET_NO_NEW_PRIVS`, a conservative `seccomp-bpf`
//!   syscall denylist, and an optional Landlock filesystem sandbox.
//! - **Other Unix (macOS/BSD):** disables core dumps (`RLIMIT_CORE = 0`).
//!
//! All OS FFI calls are isolated exclusively inside this crate so every other crate in the
//! workspace retains `#![forbid(unsafe_code)]`.

#![deny(unsafe_code)]

#[cfg(target_os = "linux")]
mod linux;
#[cfg(all(unix, not(target_os = "linux")))]
mod unix_other;
#[cfg(target_os = "windows")]
mod windows;
pub mod winhttp;

pub use winhttp::{SystemProxyResolution, SystemProxySource, resolve_windows_system_proxy};

use std::path::PathBuf;

use serde::{Deserialize, Serialize};

/// Environment variable that acts as an emergency opt-out for OS process mitigations
/// (equivalent to `RealVNC`'s `RestrictedMode=false` escape hatch for incompatible AV/EDR hooks).
pub const DISABLE_MITIGATIONS_ENV: &str = "RUSTVNC_DISABLE_MITIGATIONS";

/// Configuration controlling how OS process mitigations are applied at startup.
#[derive(Debug, Clone)]
pub struct HardeningConfig {
    /// Master switch (`RestrictedMode` config parameter). When `false`, mitigations are skipped.
    pub restricted_mode: bool,
    /// When `true`, skip `ProcessDynamicCodePolicy` so GPU drivers / Vulkan / DX12 shader JITs
    /// continue working normally in GUI sessions. Set `false` for strict headless processes.
    pub allow_dynamic_code_for_gpu: bool,
    /// Directories that Linux Landlock should allow read-only access to (in addition to standard
    /// system paths like `/usr`, `/lib`, `/etc`, `/proc`). Only used with `allowed_write_paths`.
    pub allowed_read_paths: Vec<PathBuf>,
    /// Existing directories that Linux Landlock should allow read+write access to (config, data,
    /// cache). The sandbox is only enabled when this is not empty; it also applies to every
    /// program started later and cannot be lifted.
    pub allowed_write_paths: Vec<PathBuf>,
}

impl Default for HardeningConfig {
    fn default() -> Self {
        Self {
            restricted_mode: true,
            allow_dynamic_code_for_gpu: true,
            allowed_read_paths: Vec::new(),
            allowed_write_paths: Vec::new(),
        }
    }
}

/// Outcome of a single OS mitigation policy attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum PolicyStatus {
    /// Policy was successfully enforced by the OS kernel.
    Applied,
    /// Policy was intentionally skipped (e.g. opt-out or GPU JIT compatibility).
    Skipped,
    /// Current OS / kernel version does not support this policy.
    Unsupported,
    /// OS rejected the policy (logged, non-fatal).
    Failed,
}

/// Per-policy audit record included in diagnostics bundles and `rustvnc info`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyOutcome {
    /// Short stable identifier (e.g., `windows.aslr`, `linux.landlock`).
    pub name: String,
    /// Enforcement outcome.
    pub status: PolicyStatus,
    /// Human-readable detail or OS error code.
    pub detail: String,
}

/// Summary report returned by [`apply_process_hardening`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HardeningReport {
    /// Target OS identifier (`std::env::consts::OS`).
    pub platform: String,
    /// Whether `RestrictedMode` was active.
    pub restricted_mode_enabled: bool,
    /// Reason mitigations were bypassed, if any.
    pub opt_out_reason: Option<String>,
    /// Individual policy results.
    pub policies: Vec<PolicyOutcome>,
}

impl HardeningReport {
    /// Counts how many policies were actively enforced.
    #[must_use]
    pub fn applied_count(&self) -> usize {
        self.policies
            .iter()
            .filter(|p| p.status == PolicyStatus::Applied)
            .count()
    }
}

/// Checks whether the emergency environment variable opt-out is set.
#[must_use]
pub fn env_opt_out_active() -> bool {
    std::env::var(DISABLE_MITIGATIONS_ENV).is_ok_and(|v| {
        let trimmed = v.trim();
        trimmed == "1"
            || trimmed.eq_ignore_ascii_case("true")
            || trimmed.eq_ignore_ascii_case("yes")
    })
}

/// Applies OS-specific process mitigations according to `config`.
///
/// This function is idempotent and non-fatal: if an individual kernel policy is unsupported
/// on the host OS (or declined by an enterprise EDR hook), the outcome is recorded in
/// [`HardeningReport`] and logged via `tracing` without aborting application startup.
#[must_use]
pub fn apply_process_hardening(config: &HardeningConfig) -> HardeningReport {
    let platform = std::env::consts::OS.to_owned();

    if !config.restricted_mode {
        tracing::info!(
            target: "Hardening",
            "OS process mitigations bypassed (RestrictedMode=false)"
        );
        return HardeningReport {
            platform,
            restricted_mode_enabled: false,
            opt_out_reason: Some("RestrictedMode=false in config/CLI".to_owned()),
            policies: vec![PolicyOutcome {
                name: "restricted_mode".to_owned(),
                status: PolicyStatus::Skipped,
                detail: "Disabled via RestrictedMode configuration or --no-mitigations".to_owned(),
            }],
        };
    }

    if env_opt_out_active() {
        tracing::warn!(
            target: "Hardening",
            env = DISABLE_MITIGATIONS_ENV,
            "OS process mitigations bypassed via environment variable"
        );
        return HardeningReport {
            platform,
            restricted_mode_enabled: false,
            opt_out_reason: Some(format!("{DISABLE_MITIGATIONS_ENV}=1")),
            policies: vec![PolicyOutcome {
                name: "restricted_mode".to_owned(),
                status: PolicyStatus::Skipped,
                detail: format!("Disabled via {DISABLE_MITIGATIONS_ENV}"),
            }],
        };
    }

    #[cfg(target_os = "windows")]
    let policies = windows::apply(config);

    #[cfg(target_os = "linux")]
    let policies = linux::apply(config);

    #[cfg(all(unix, not(target_os = "linux")))]
    let policies = unix_other::apply(config);

    #[cfg(not(any(target_os = "windows", unix)))]
    let policies = vec![PolicyOutcome {
        name: "platform".to_owned(),
        status: PolicyStatus::Unsupported,
        detail: "No OS-specific process mitigations available on this target".to_owned(),
    }];

    for outcome in &policies {
        tracing::info!(
            target: "Hardening",
            policy = %outcome.name,
            status = ?outcome.status,
            detail = %outcome.detail,
            "Process mitigation policy evaluated"
        );
    }

    HardeningReport {
        platform,
        restricted_mode_enabled: true,
        opt_out_reason: None,
        policies,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn restricted_mode_opt_out_skips_mitigations_cleanly() {
        let report = apply_process_hardening(&HardeningConfig {
            restricted_mode: false,
            ..HardeningConfig::default()
        });
        assert!(!report.restricted_mode_enabled);
        assert!(report.opt_out_reason.is_some());
        assert_eq!(report.applied_count(), 0);
        assert_eq!(report.policies.len(), 1);
        assert_eq!(report.policies[0].status, PolicyStatus::Skipped);
    }

    #[test]
    fn default_hardening_runs_without_panicking_and_produces_audit_report() {
        let report = apply_process_hardening(&HardeningConfig::default());
        assert_eq!(report.platform, std::env::consts::OS);
        assert_ne!(report.policies, []);
        // Report must serialize cleanly to JSON for diagnostics bundles.
        let json = serde_json::to_string(&report);
        assert!(json.is_ok());
    }
}
