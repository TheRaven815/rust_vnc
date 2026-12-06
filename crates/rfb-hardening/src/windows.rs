//! Windows process mitigation enforcement via `SetProcessMitigationPolicy`.

use std::mem::size_of;

use windows_sys::Win32::Foundation::{ERROR_ACCESS_DENIED, ERROR_NOT_SUPPORTED, GetLastError};
use windows_sys::Win32::System::Threading::{
    PROCESS_MITIGATION_POLICY, ProcessASLRPolicy, ProcessDEPPolicy, ProcessDynamicCodePolicy,
    ProcessExtensionPointDisablePolicy, ProcessImageLoadPolicy, SetProcessMitigationPolicy,
};

use crate::{HardeningConfig, PolicyOutcome, PolicyStatus};

/// Win32 `PROCESS_MITIGATION_DEP_POLICY` (`winnt.h`).
#[repr(C)]
struct DepPolicy {
    /// Bit 0: `Enable`, Bit 1: `DisableAtlThunkEmulation`.
    flags: u32,
    /// `BOOLEAN Permanent`.
    permanent: u8,
}

/// Win32 single-DWORD mitigation policy layout (`winnt.h`), shared by:
/// - `PROCESS_MITIGATION_ASLR_POLICY`
/// - `PROCESS_MITIGATION_EXTENSION_POINT_DISABLE_POLICY`
/// - `PROCESS_MITIGATION_IMAGE_LOAD_POLICY`
/// - `PROCESS_MITIGATION_DYNAMIC_CODE_POLICY`
#[repr(C)]
struct FlagsPolicy {
    flags: u32,
}

pub fn apply(config: &HardeningConfig) -> Vec<PolicyOutcome> {
    let mut out = Vec::with_capacity(5);

    // 1. DEP (permanent on 64-bit Windows already; SetProcessMitigationPolicy enforces it on 32-bit).
    let dep = DepPolicy {
        // Bit 0: Enable, Bit 1: DisableAtlThunkEmulation
        flags: 0b11,
        permanent: 1,
    };
    out.push(apply_dep_policy(&dep));

    // 2. ASLR hardening:
    //    Bit 0: EnableBottomUpRandomization
    //    Bit 1: EnableForceRelocateImages
    //    Bit 2: EnableHighEntropy
    //    Bit 3: DisallowStrippedImages
    let aslr = FlagsPolicy { flags: 0b1111 };
    out.push(apply_policy("windows.aslr", ProcessASLRPolicy, &aslr));

    // 3. Extension point disable (blocks AppInit_DLLs & legacy Win32 global hook injection):
    //    Bit 0: DisableExtensionPoints
    let ext = FlagsPolicy { flags: 0b1 };
    out.push(apply_policy(
        "windows.extension_point_disable",
        ProcessExtensionPointDisablePolicy,
        &ext,
    ));

    // 4. Image load policy (block DLLs from remote UNC shares and Low Mandatory Label dirs):
    //    Bit 0: NoRemoteImages
    //    Bit 1: NoLowMandatoryLabelImages
    let img = FlagsPolicy { flags: 0b11 };
    out.push(apply_policy(
        "windows.image_load",
        ProcessImageLoadPolicy,
        &img,
    ));

    // 5. Dynamic code policy (only when GPU shader JIT compatibility is not required):
    //    Bit 0: ProhibitDynamicCode
    if config.allow_dynamic_code_for_gpu {
        out.push(PolicyOutcome {
            name: "windows.dynamic_code".to_owned(),
            status: PolicyStatus::Skipped,
            detail: "Skipped in GUI mode for GPU driver/shader JIT compatibility".to_owned(),
        });
    } else {
        let dyn_code = FlagsPolicy { flags: 0b1 };
        out.push(apply_policy(
            "windows.dynamic_code",
            ProcessDynamicCodePolicy,
            &dyn_code,
        ));
    }

    out
}

fn apply_dep_policy(policy: &DepPolicy) -> PolicyOutcome {
    if cfg!(target_pointer_width = "64") {
        // On 64-bit Windows, hardware DEP is always permanently enabled by the OS kernel;
        // calling SetProcessMitigationPolicy(ProcessDEPPolicy) returns ERROR_NOT_SUPPORTED.
        return PolicyOutcome {
            name: "windows.dep".to_owned(),
            status: PolicyStatus::Applied,
            detail: "Permanently enforced by 64-bit Windows kernel".to_owned(),
        };
    }
    apply_policy("windows.dep", ProcessDEPPolicy, policy)
}

#[allow(unsafe_code)]
fn apply_policy<T>(name: &str, kind: PROCESS_MITIGATION_POLICY, value: &T) -> PolicyOutcome {
    let ptr: *const T = value;
    let len = size_of::<T>();
    // SAFETY: `ptr` points to a valid, properly aligned Win32 mitigation policy struct matching
    // `kind`, and `len` is its exact byte size as required by `SetProcessMitigationPolicy`.
    let ok = unsafe { SetProcessMitigationPolicy(kind, ptr.cast(), len) };
    if ok != 0 {
        return PolicyOutcome {
            name: name.to_owned(),
            status: PolicyStatus::Applied,
            detail: "Enforced via SetProcessMitigationPolicy".to_owned(),
        };
    }

    // SAFETY: `GetLastError` is thread-local and always safe to call after a Win32 failure.
    let err = unsafe { GetLastError() };
    let status = if err == ERROR_NOT_SUPPORTED || err == ERROR_ACCESS_DENIED {
        PolicyStatus::Unsupported
    } else {
        PolicyStatus::Failed
    };
    PolicyOutcome {
        name: name.to_owned(),
        status,
        detail: format!("SetProcessMitigationPolicy returned Win32 error {err}"),
    }
}
