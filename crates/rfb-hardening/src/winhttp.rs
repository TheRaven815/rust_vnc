//! Windows `WinHTTP` automatic proxy detection (`WPAD` / `PAC` scripts + IE manual proxy config).
//!
//! Mirrors `RealVNC` Connect's `WinHttpGetIEProxyConfigForCurrentUser` + `WinHttpGetProxyForUrl`
//! lookup while keeping all `unsafe` Win32 FFI isolated inside `rfb-hardening`.

/// Origin of a resolved Windows system proxy configuration.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SystemProxySource {
    /// Direct connection (no system proxy configured or target bypassed).
    Direct,
    /// Resolved dynamically via `WinHTTP` `WPAD` auto-detect or a `PAC` script URL.
    WinHttpAutoPac,
    /// Configured manually in Windows Internet Options / Settings.
    WinHttpManualIe,
}

/// Raw system proxy resolution returned by the host OS.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SystemProxyResolution {
    /// Raw WinHTTP/WinINET proxy string (e.g. `"proxy.corp:8080"` or `"https=a:8443;socks=b:1080"`).
    pub proxy_list: Option<String>,
    /// Optional semicolon-separated bypass rules (e.g. `"*.corp.local;<local>"`).
    pub bypass_list: Option<String>,
    /// Resolution mechanism that produced this result.
    pub source: SystemProxySource,
}

impl SystemProxyResolution {
    /// Returns a direct (no-proxy) resolution.
    #[must_use]
    pub const fn direct() -> Self {
        Self {
            proxy_list: None,
            bypass_list: None,
            source: SystemProxySource::Direct,
        }
    }
}

/// Queries the Windows `WinHTTP` stack for the effective system proxy for `target_url`
/// (evaluating WPAD auto-detect, PAC auto-config scripts, and manual Windows proxy settings).
///
/// On non-Windows platforms this always returns [`SystemProxyResolution::direct`].
#[must_use]
pub fn resolve_windows_system_proxy(target_url: &str) -> SystemProxyResolution {
    #[cfg(target_os = "windows")]
    {
        resolve_winhttp_impl(target_url)
    }
    #[cfg(not(target_os = "windows"))]
    {
        let _ = target_url;
        SystemProxyResolution::direct()
    }
}

#[cfg(target_os = "windows")]
#[allow(unsafe_code, clippy::too_many_lines)]
fn resolve_winhttp_impl(target_url: &str) -> SystemProxyResolution {
    use std::ffi::OsString;
    use std::os::windows::ffi::OsStringExt;
    use std::ptr;

    use windows_sys::Win32::Foundation::GlobalFree;
    use windows_sys::Win32::Networking::WinHttp::{
        WINHTTP_ACCESS_TYPE_NO_PROXY, WINHTTP_AUTO_DETECT_TYPE_DHCP,
        WINHTTP_AUTO_DETECT_TYPE_DNS_A, WINHTTP_AUTOPROXY_AUTO_DETECT,
        WINHTTP_AUTOPROXY_CONFIG_URL, WINHTTP_AUTOPROXY_OPTIONS,
        WINHTTP_CURRENT_USER_IE_PROXY_CONFIG, WINHTTP_PROXY_INFO, WinHttpCloseHandle,
        WinHttpGetIEProxyConfigForCurrentUser, WinHttpGetProxyForUrl, WinHttpOpen,
    };

    unsafe fn wide_ptr_to_string(ptr: *const u16) -> Option<String> {
        if ptr.is_null() {
            return None;
        }
        let mut len = 0usize;
        // SAFETY: Caller guarantees `ptr` is a valid NUL-terminated UTF-16 buffer from WinHTTP.
        unsafe {
            while *ptr.add(len) != 0 {
                len += 1;
            }
            if len == 0 {
                return None;
            }
            let slice = std::slice::from_raw_parts(ptr, len);
            Some(OsString::from_wide(slice).to_string_lossy().into_owned())
        }
    }

    let mut ie_cfg: WINHTTP_CURRENT_USER_IE_PROXY_CONFIG = unsafe { std::mem::zeroed() };
    // SAFETY: `ie_cfg` is a valid zero-initialized output struct.
    let ok = unsafe { WinHttpGetIEProxyConfigForCurrentUser(&raw mut ie_cfg) };
    if ok == 0 {
        return SystemProxyResolution::direct();
    }

    let auto_detect = ie_cfg.fAutoDetect != 0;
    let auto_config_url = unsafe { wide_ptr_to_string(ie_cfg.lpszAutoConfigUrl) };
    let manual_proxy = unsafe { wide_ptr_to_string(ie_cfg.lpszProxy) };
    let manual_bypass = unsafe { wide_ptr_to_string(ie_cfg.lpszProxyBypass) };

    // Free WinHTTP-allocated strings before returning or performing PAC queries.
    unsafe {
        if !ie_cfg.lpszAutoConfigUrl.is_null() {
            GlobalFree(ie_cfg.lpszAutoConfigUrl.cast());
        }
        if !ie_cfg.lpszProxy.is_null() {
            GlobalFree(ie_cfg.lpszProxy.cast());
        }
        if !ie_cfg.lpszProxyBypass.is_null() {
            GlobalFree(ie_cfg.lpszProxyBypass.cast());
        }
    }

    // 1. Try WPAD / PAC auto-proxy resolution when enabled in Windows Internet Settings.
    if auto_detect || auto_config_url.is_some() {
        let agent: Vec<u16> = "RustVNC/0.1\0".encode_utf16().collect();
        let session = unsafe {
            WinHttpOpen(
                agent.as_ptr(),
                WINHTTP_ACCESS_TYPE_NO_PROXY,
                ptr::null(),
                ptr::null(),
                0,
            )
        };
        if !session.is_null() {
            let pac_url_wide: Option<Vec<u16>> = auto_config_url
                .as_ref()
                .map(|u| u.encode_utf16().chain(std::iter::once(0)).collect());
            let target_wide: Vec<u16> = target_url
                .encode_utf16()
                .chain(std::iter::once(0))
                .collect();

            let mut flags = 0u32;
            let mut auto_detect_flags = 0u32;
            if auto_detect {
                flags |= WINHTTP_AUTOPROXY_AUTO_DETECT;
                auto_detect_flags = WINHTTP_AUTO_DETECT_TYPE_DHCP | WINHTTP_AUTO_DETECT_TYPE_DNS_A;
            }
            if pac_url_wide.is_some() {
                flags |= WINHTTP_AUTOPROXY_CONFIG_URL;
            }

            let mut opts = WINHTTP_AUTOPROXY_OPTIONS {
                dwFlags: flags,
                dwAutoDetectFlags: auto_detect_flags,
                lpszAutoConfigUrl: pac_url_wide.as_ref().map_or(ptr::null(), Vec::as_ptr),
                lpvReserved: ptr::null_mut(),
                dwReserved: 0,
                fAutoLogonIfChallenged: 1,
            };

            let mut proxy_info: WINHTTP_PROXY_INFO = unsafe { std::mem::zeroed() };
            let resolved = unsafe {
                WinHttpGetProxyForUrl(
                    session,
                    target_wide.as_ptr(),
                    &raw mut opts,
                    &raw mut proxy_info,
                )
            };
            unsafe {
                WinHttpCloseHandle(session);
            }

            if resolved != 0 {
                let pac_proxy = unsafe { wide_ptr_to_string(proxy_info.lpszProxy) };
                let pac_bypass = unsafe { wide_ptr_to_string(proxy_info.lpszProxyBypass) };
                unsafe {
                    if !proxy_info.lpszProxy.is_null() {
                        GlobalFree(proxy_info.lpszProxy.cast());
                    }
                    if !proxy_info.lpszProxyBypass.is_null() {
                        GlobalFree(proxy_info.lpszProxyBypass.cast());
                    }
                }
                if pac_proxy.is_some() {
                    return SystemProxyResolution {
                        proxy_list: pac_proxy,
                        bypass_list: pac_bypass,
                        source: SystemProxySource::WinHttpAutoPac,
                    };
                }
            }
        }
    }

    // 2. Fallback to manual Windows Internet Options proxy configuration.
    if manual_proxy.is_some() {
        return SystemProxyResolution {
            proxy_list: manual_proxy,
            bypass_list: manual_bypass,
            source: SystemProxySource::WinHttpManualIe,
        };
    }

    SystemProxyResolution::direct()
}
