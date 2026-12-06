//! Role-Based Access Control (`VncAuthUser`), fine-grained per-client permissions,
//! and interactive `AllowConnection` approval workflow (`P6.5`).

use std::fmt;
use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;
use tokio::sync::{mpsc, oneshot};
use zeroize::Zeroizing;

/// `RealVNC`-style server user role (`Admin`, `Standard`, `ViewOnly`, `InputOnly`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
pub enum Role {
    /// Full administrative control (input, clipboard, file transfer, chat, privacy/blanking, local lock).
    Admin,
    /// Interactive desktop user (input, clipboard, chat; no local input lock or screen blanking by default).
    #[default]
    Standard,
    /// Observe remote screen only; all keyboard/pointer/clipboard/file inputs are blocked.
    ViewOnly,
    /// Inject keyboard/pointer events without receiving remote screen framebuffer pixels.
    InputOnly,
}

impl Role {
    /// Parses a case-insensitive role name (`admin`, `standard`, `viewonly`, `inputonly`).
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "admin" | "administrator" => Some(Self::Admin),
            "standard" | "user" => Some(Self::Standard),
            "viewonly" | "view_only" | "view-only" | "observer" => Some(Self::ViewOnly),
            "inputonly" | "input_only" | "input-only" => Some(Self::InputOnly),
            _ => None,
        }
    }

    /// Returns the default [`ClientPermissions`] associated with this role.
    #[must_use]
    pub const fn default_permissions(self) -> ClientPermissions {
        match self {
            Self::Admin => ClientPermissions {
                view_screen: true,
                keyevents: true,
                pointerevents: true,
                clipboard: true,
                file_transfer: true,
                chat: true,
                recording: true,
                local_input_lock: true,
                screen_blanking: true,
            },
            Self::Standard => ClientPermissions {
                view_screen: true,
                keyevents: true,
                pointerevents: true,
                clipboard: true,
                file_transfer: true,
                chat: true,
                recording: true,
                local_input_lock: false,
                screen_blanking: false,
            },
            Self::ViewOnly => ClientPermissions {
                view_screen: true,
                keyevents: false,
                pointerevents: false,
                clipboard: false,
                file_transfer: false,
                chat: true,
                recording: false,
                local_input_lock: false,
                screen_blanking: false,
            },
            Self::InputOnly => ClientPermissions {
                view_screen: false,
                keyevents: true,
                pointerevents: true,
                clipboard: false,
                file_transfer: false,
                chat: true,
                recording: false,
                local_input_lock: false,
                screen_blanking: false,
            },
        }
    }
}

/// Fine-grained per-client capability permissions enforced by `SConnection` (`P6.5`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[allow(clippy::struct_excessive_bools)]
pub struct ClientPermissions {
    /// Receive framebuffer pixel updates (`false` for `InputOnly`).
    pub view_screen: bool,
    /// Inject remote keyboard events (`KeyEvent` / `QemuExtendedKeyEvent`).
    pub keyevents: bool,
    /// Inject remote pointer / mouse / scroll events (`PointerEvent`).
    pub pointerevents: bool,
    /// Synchronize clipboard (`ClientCutText` / `ServerCutText` / `Extended Clipboard`).
    pub clipboard: bool,
    /// Transfer files (`FileTransfer (7)`).
    pub file_transfer: bool,
    /// Exchange text chat messages (`TextChat (11)`).
    pub chat: bool,
    /// Allowed to record session video.
    pub recording: bool,
    /// Allowed to engage host local keyboard/mouse lock (`Privacy Mode`).
    pub local_input_lock: bool,
    /// Allowed to engage host physical monitor blanking (`Privacy Mode`).
    pub screen_blanking: bool,
}

impl Default for ClientPermissions {
    fn default() -> Self {
        Role::Standard.default_permissions()
    }
}

/// Server-side user account record (`VncAuthUser` model).
#[derive(Clone)]
pub struct UserAccount {
    /// Login username (matched case-insensitively on Windows-style logins, exact UTF-8 otherwise).
    pub username: String,
    /// Zeroized plaintext or secret password compared in constant time.
    pub password: Zeroizing<String>,
    /// Assigned high-level role.
    pub role: Role,
    /// Optional fine-grained permission override; defaults to `role.default_permissions()`.
    pub permissions: ClientPermissions,
}

impl fmt::Debug for UserAccount {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UserAccount")
            .field("username", &self.username)
            .field("password", &"[REDACTED]")
            .field("role", &self.role)
            .field("permissions", &self.permissions)
            .finish()
    }
}

impl UserAccount {
    /// Creates a new user account with the default permissions for `role`.
    #[must_use]
    pub fn new(username: impl Into<String>, password: impl Into<String>, role: Role) -> Self {
        Self {
            username: username.into(),
            password: Zeroizing::new(password.into()),
            role,
            permissions: role.default_permissions(),
        }
    }

    /// Overrides the fine-grained permissions on this account.
    #[must_use]
    pub const fn with_permissions(mut self, permissions: ClientPermissions) -> Self {
        self.permissions = permissions;
        self
    }

    /// Constant-time password verification.
    #[must_use]
    pub fn verify_password(&self, candidate: &str) -> bool {
        let expected = self.password.as_bytes();
        let given = candidate.as_bytes();
        if expected.len() != given.len() {
            return false;
        }
        bool::from(expected.ct_eq(given))
    }
}

/// Authenticated viewer principal attached to an active `SConnection`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthenticatedPrincipal {
    /// Authenticated username (or `"vnc-password"` / `"anonymous"`).
    pub username: String,
    /// Effective role.
    pub role: Role,
    /// Effective fine-grained permissions (may be narrowed by approval dialog).
    pub permissions: ClientPermissions,
}

/// Details presented to the host user in an interactive `AllowConnection` approval prompt.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApprovalRequest {
    /// Unique viewer connection ID.
    pub connection_id: u64,
    /// Remote peer IP/port (if TCP) or `"cloud-relay"`.
    pub peer_display: String,
    /// Authenticated username.
    pub username: String,
    /// Negotiated security detail (e.g. `"VeNCrypt / X509Plain (TLS 1.3)"`).
    pub security_detail: String,
    /// Requested role.
    pub role: Role,
    /// Requested permissions.
    pub permissions: ClientPermissions,
}

impl ApprovalRequest {
    /// Helper to format a TCP `SocketAddr` into `peer_display`.
    #[must_use]
    pub fn peer_str(addr: Option<SocketAddr>) -> String {
        addr.map_or_else(|| "tunnel".to_owned(), |a| a.to_string())
    }
}

/// Outcome of an `AllowConnection` host approval check.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ApprovalDecision {
    /// Allow the viewer with its full negotiated permissions.
    Allow,
    /// Allow the viewer, but downgrade it to view-only mode.
    AllowViewOnly,
    /// Reject the incoming connection.
    Deny,
}

/// Asynchronous host approval policy / interactive popup hook (`AllowConnection`).
pub trait ConnectionApprover: Send + Sync + fmt::Debug {
    /// Evaluates whether `req` should be permitted before sending `ServerInit`.
    fn approve<'a>(
        &'a self,
        req: &'a ApprovalRequest,
    ) -> Pin<Box<dyn Future<Output = ApprovalDecision> + Send + 'a>>;
}

/// Policy approver that immediately returns a fixed [`ApprovalDecision`].
#[derive(Debug, Clone, Copy)]
pub struct StaticApprover {
    /// Fixed decision returned for every connection.
    pub decision: ApprovalDecision,
}

impl StaticApprover {
    /// Always allow incoming authenticated connections.
    #[must_use]
    pub const fn allow() -> Self {
        Self {
            decision: ApprovalDecision::Allow,
        }
    }

    /// Always reject incoming connections.
    #[must_use]
    pub const fn deny() -> Self {
        Self {
            decision: ApprovalDecision::Deny,
        }
    }
}

impl ConnectionApprover for StaticApprover {
    fn approve<'a>(
        &'a self,
        _req: &'a ApprovalRequest,
    ) -> Pin<Box<dyn Future<Output = ApprovalDecision> + Send + 'a>> {
        let decision = self.decision;
        Box::pin(async move { decision })
    }
}

/// Pending approval item sent over [`ChannelApprover`] to a tray UI, broker, or test harness.
#[derive(Debug)]
pub struct PendingApproval {
    /// Connection metadata shown to the local user.
    pub request: ApprovalRequest,
    /// One-shot channel to return the user's decision.
    pub respond: oneshot::Sender<ApprovalDecision>,
}

/// Timeout-aware async channel approver bridging `SConnection` to a GUI/Tray/Broker prompt.
#[derive(Debug)]
pub struct ChannelApprover {
    tx: mpsc::Sender<PendingApproval>,
    timeout: Duration,
    on_timeout: ApprovalDecision,
}

impl ChannelApprover {
    /// Creates a new `(ChannelApprover, Receiver<PendingApproval>)` pair.
    #[must_use]
    pub fn new(
        timeout: Duration,
        on_timeout: ApprovalDecision,
    ) -> (Arc<Self>, mpsc::Receiver<PendingApproval>) {
        let (tx, rx) = mpsc::channel(16);
        (
            Arc::new(Self {
                tx,
                timeout,
                on_timeout,
            }),
            rx,
        )
    }
}

impl ConnectionApprover for ChannelApprover {
    fn approve<'a>(
        &'a self,
        req: &'a ApprovalRequest,
    ) -> Pin<Box<dyn Future<Output = ApprovalDecision> + Send + 'a>> {
        Box::pin(async move {
            let (resp_tx, resp_rx) = oneshot::channel();
            if self
                .tx
                .send(PendingApproval {
                    request: req.clone(),
                    respond: resp_tx,
                })
                .await
                .is_err()
            {
                return self.on_timeout;
            }
            tokio::time::timeout(self.timeout, resp_rx)
                .await
                .ok()
                .and_then(Result::ok)
                .unwrap_or(self.on_timeout)
        })
    }
}

/// Native OS interactive confirmation dialog approver (Windows `MessageBoxW` / timeout wrapper).
#[derive(Debug, Clone, Copy)]
pub struct NativePromptApprover {
    /// Maximum time to wait for a local user click before applying `on_timeout`.
    pub timeout: Duration,
    /// Decision applied if the user does not respond before `timeout`.
    pub on_timeout: ApprovalDecision,
}

impl Default for NativePromptApprover {
    fn default() -> Self {
        Self {
            timeout: Duration::from_secs(30),
            on_timeout: ApprovalDecision::Deny,
        }
    }
}

impl ConnectionApprover for NativePromptApprover {
    fn approve<'a>(
        &'a self,
        req: &'a ApprovalRequest,
    ) -> Pin<Box<dyn Future<Output = ApprovalDecision> + Send + 'a>> {
        let req_clone = req.clone();
        let timeout = self.timeout;
        let on_timeout = self.on_timeout;
        Box::pin(async move {
            let fut = tokio::task::spawn_blocking(move || show_native_approval_dialog(&req_clone));
            tokio::time::timeout(timeout, fut)
                .await
                .ok()
                .and_then(Result::ok)
                .unwrap_or(on_timeout)
        })
    }
}

#[cfg(windows)]
#[allow(unsafe_code)]
fn show_native_approval_dialog(req: &ApprovalRequest) -> ApprovalDecision {
    use windows::Win32::UI::WindowsAndMessaging::{
        IDYES, MB_ICONQUESTION, MB_SYSTEMMODAL, MB_TOPMOST, MB_YESNO, MessageBoxW,
    };
    use windows::core::PCWSTR;

    let title = "RustVNC Server — Incoming Connection";
    let body = format!(
        "Allow incoming VNC connection?\n\nPeer: {}\nUser: {}\nRole: {:?}\nSecurity: {}",
        req.peer_display, req.username, req.role, req.security_detail
    );
    let title_w: Vec<u16> = title.encode_utf16().chain(std::iter::once(0)).collect();
    let body_w: Vec<u16> = body.encode_utf16().chain(std::iter::once(0)).collect();

    // SAFETY: Both `body_w` and `title_w` are NUL-terminated UTF-16 slices alive for the duration of `MessageBoxW`.
    let res = unsafe {
        MessageBoxW(
            None,
            PCWSTR(body_w.as_ptr()),
            PCWSTR(title_w.as_ptr()),
            MB_YESNO | MB_ICONQUESTION | MB_TOPMOST | MB_SYSTEMMODAL,
        )
    };
    if res == IDYES {
        ApprovalDecision::Allow
    } else {
        ApprovalDecision::Deny
    }
}

#[cfg(not(windows))]
fn show_native_approval_dialog(_req: &ApprovalRequest) -> ApprovalDecision {
    // Non-Windows headless default; desktop sessions should inject `ChannelApprover` wired to a tray/portal dialog.
    ApprovalDecision::Deny
}

/// Applies an [`ApprovalDecision`] to an [`AuthenticatedPrincipal`], returning `None` if denied.
#[must_use]
pub fn apply_approval(
    mut principal: AuthenticatedPrincipal,
    decision: ApprovalDecision,
) -> Option<AuthenticatedPrincipal> {
    match decision {
        ApprovalDecision::Allow => Some(principal),
        ApprovalDecision::AllowViewOnly => {
            principal.role = Role::ViewOnly;
            principal.permissions = Role::ViewOnly.default_permissions();
            Some(principal)
        }
        ApprovalDecision::Deny => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roles_map_to_expected_permissions() {
        let admin = Role::Admin.default_permissions();
        assert!(
            admin.view_screen && admin.keyevents && admin.screen_blanking && admin.local_input_lock
        );

        let view_only = Role::ViewOnly.default_permissions();
        assert!(view_only.view_screen && !view_only.keyevents && !view_only.pointerevents);

        let input_only = Role::InputOnly.default_permissions();
        assert!(!input_only.view_screen && input_only.keyevents && input_only.pointerevents);
    }

    #[tokio::test]
    async fn channel_approver_enforces_decision_and_timeout() {
        let (approver, mut rx) =
            ChannelApprover::new(Duration::from_millis(80), ApprovalDecision::Deny);
        let req = ApprovalRequest {
            connection_id: 1,
            peer_display: "127.0.0.1:50000".to_owned(),
            username: "alice".to_owned(),
            security_detail: "VeNCrypt / X509Plain".to_owned(),
            role: Role::Admin,
            permissions: Role::Admin.default_permissions(),
        };

        let responder = tokio::spawn(async move {
            if let Some(pending) = rx.recv().await {
                let _ = pending.respond.send(ApprovalDecision::AllowViewOnly);
            }
        });
        assert_eq!(
            approver.approve(&req).await,
            ApprovalDecision::AllowViewOnly
        );
        let _ = responder.await;

        // Second request times out and falls back to `Deny`.
        assert_eq!(approver.approve(&req).await, ApprovalDecision::Deny);
    }
}
