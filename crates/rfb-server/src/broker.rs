//! Session 0 Service <-> Interactive User Desktop **Named Pipe Broker IPC** (`P6.7`,
//! `RealVNC` `AbComms` model).
//!
//! - **Windows:** Uses native async Named Pipes (`\\.\pipe\RustVnc.<Session>.Broker`) via
//!   `tokio::net::windows::named_pipe` (100% safe Rust!).
//! - **Unix (Linux/macOS):** Uses Unix Domain Sockets (`/tmp/rustvnc-session-<Session>.sock`).
//! - Every message is length-prefixed (`u32 BE` + JSON payload, bounded to 1 MiB) and authenticated
//!   with a constant-time per-session shared token (`auth_token`).

use std::fmt;

use rand::RngCore;
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use zeroize::Zeroizing;

use crate::error::ServerError;
use crate::privacy::PrivacyStatus;
use crate::rbac::{ApprovalDecision, ApprovalRequest};

/// Maximum IPC frame payload length (1 MiB, prevents memory exhaustion).
const MAX_BROKER_FRAME_BYTES: usize = 1024 * 1024;

/// Formats the canonical Session Broker IPC endpoint path for `session_id`.
///
/// - Windows: `\\.\pipe\RustVnc.<session_id>.Broker`
/// - Unix: `<temp_dir>/rustvnc.<session_id>.broker.sock`
#[must_use]
pub fn broker_endpoint_name(session_id: u32) -> String {
    #[cfg(windows)]
    {
        format!(r"\\.\pipe\RustVnc.{session_id}.Broker")
    }
    #[cfg(not(windows))]
    {
        std::env::temp_dir()
            .join(format!("rustvnc.{session_id}.broker.sock"))
            .display()
            .to_string()
    }
}

/// Generates a cryptographically random 32-byte hex-encoded broker IPC authentication token.
#[must_use]
pub fn generate_broker_token() -> Zeroizing<String> {
    let mut raw = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut raw);
    Zeroizing::new(hex::encode(raw))
}

/// Authenticated request sent from the Session 0 Service to the User-Session Desktop Broker.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BrokerEnvelope<T> {
    /// Per-session authentication token verified in constant time by the broker.
    pub auth_token: String,
    /// Structured command or reply payload.
    pub payload: T,
}

/// RPC commands supported across the Session 0 <-> Interactive Desktop Broker bridge (`P6.7`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum BrokerRequest {
    /// Liveness check returning desktop name and active Windows session ID.
    Heartbeat,
    /// Query active desktop state (e.g. `"Default"`, `"Winlogon"`, screen dimensions).
    GetDesktopState,
    /// Display an interactive `AllowConnection` approval popup in the user session.
    ShowApprovalDialog(ApprovalRequest),
    /// Toggle physical screen blanking / local input lock in the interactive session.
    SetPrivacyMode {
        /// Blank physical monitors.
        blank_screen: bool,
        /// Lock local mouse/keyboard (`Ctrl+Alt+Del` preserved).
        lock_local_input: bool,
    },
    /// Inject a pointer event into the interactive desktop.
    InjectPointer {
        /// RFB button bitmask.
        button_mask: u8,
        /// Extended mouse buttons bitmask.
        ext_buttons: u8,
        /// X coordinate.
        x: u16,
        /// Y coordinate.
        y: u16,
        /// Framebuffer width.
        fb_width: u16,
        /// Framebuffer height.
        fb_height: u16,
    },
    /// Inject a keyboard event into the interactive desktop.
    InjectKey {
        /// Key press (`true`) or release (`false`).
        down: bool,
        /// X11 `KeySym`.
        keysym: u32,
        /// Optional XT Set 1 scancode.
        xt_scancode: Option<u32>,
    },
    /// Trigger Secure Attention Sequence (`Ctrl+Alt+Del`).
    InjectSas,
}

/// Structured reply returned by the Desktop Broker to the Session 0 Service.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum BrokerResponse {
    /// Heartbeat acknowledgement.
    Pong {
        /// Active OS session identifier.
        session_id: u32,
        /// Active desktop name (`"Default"`, `"Winlogon"`, `"Screen-saver"`).
        desktop_name: String,
    },
    /// Active desktop geometry and monitor count.
    DesktopState {
        /// Active OS session identifier.
        session_id: u32,
        /// Active desktop name.
        desktop_name: String,
        /// Framebuffer width.
        width: u16,
        /// Framebuffer height.
        height: u16,
        /// Attached monitor count.
        monitor_count: usize,
    },
    /// User decision from interactive `AllowConnection` popup.
    ApprovalResult(ApprovalDecision),
    /// Resulting Privacy Mode state.
    PrivacyUpdated(PrivacyStatus),
    /// Generic success acknowledgement.
    Ok,
    /// Rejected or failed command with reason.
    Error(String),
}

/// Handler implemented by the interactive desktop broker agent to service Session 0 requests.
pub trait BrokerHandler: Send + Sync + fmt::Debug {
    /// Processes an authenticated [`BrokerRequest`] and produces a [`BrokerResponse`].
    fn handle(&self, req: BrokerRequest) -> BrokerResponse;
}

/// Writes one length-prefixed JSON frame to `stream`.
pub async fn write_broker_frame<W, T>(stream: &mut W, msg: &T) -> Result<(), ServerError>
where
    W: AsyncWrite + Unpin,
    T: Serialize,
{
    let json = serde_json::to_vec(msg)
        .map_err(|e| ServerError::Broker(format!("failed to serialize broker message: {e}")))?;
    if json.len() > MAX_BROKER_FRAME_BYTES {
        return Err(ServerError::Broker(format!(
            "broker frame {} bytes exceeds limit {MAX_BROKER_FRAME_BYTES}",
            json.len()
        )));
    }
    let len_u32 = u32::try_from(json.len()).unwrap_or(0);
    stream.write_all(&len_u32.to_be_bytes()).await?;
    stream.write_all(&json).await?;
    stream.flush().await?;
    Ok(())
}

/// Reads one length-prefixed JSON frame from `stream`.
pub async fn read_broker_frame<R, T>(stream: &mut R) -> Result<T, ServerError>
where
    R: AsyncRead + Unpin,
    T: for<'de> Deserialize<'de>,
{
    let mut len_buf = [0u8; 4];
    stream.read_exact(&mut len_buf).await?;
    let len = usize::try_from(u32::from_be_bytes(len_buf)).unwrap_or(usize::MAX);
    if len > MAX_BROKER_FRAME_BYTES {
        return Err(ServerError::Broker(format!(
            "incoming broker frame {len} bytes exceeds limit {MAX_BROKER_FRAME_BYTES}"
        )));
    }
    let mut body = vec![0u8; len];
    stream.read_exact(&mut body).await?;
    serde_json::from_slice(&body)
        .map_err(|e| ServerError::Broker(format!("failed to parse broker frame: {e}")))
}

/// Serves a single authenticated broker IPC connection on `stream`.
pub async fn serve_broker_connection<S>(
    mut stream: S,
    expected_token: &str,
    handler: &dyn BrokerHandler,
) -> Result<(), ServerError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    loop {
        let env: BrokerEnvelope<BrokerRequest> = match read_broker_frame(&mut stream).await {
            Ok(e) => e,
            Err(ServerError::Io(ref e))
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::UnexpectedEof
                        | std::io::ErrorKind::BrokenPipe
                        | std::io::ErrorKind::ConnectionReset
                ) =>
            {
                return Ok(());
            }
            Err(err) => return Err(err),
        };

        let authed = env.auth_token.len() == expected_token.len()
            && bool::from(env.auth_token.as_bytes().ct_eq(expected_token.as_bytes()));
        let resp = if authed {
            handler.handle(env.payload)
        } else {
            BrokerResponse::Error("unauthorized broker token".to_owned())
        };
        write_broker_frame(&mut stream, &resp).await?;
    }
}

/// Sends one authenticated [`BrokerRequest`] to an active Windows Named Pipe / Unix Socket Broker.
pub async fn send_broker_request(
    endpoint: &str,
    auth_token: &str,
    request: BrokerRequest,
) -> Result<BrokerResponse, ServerError> {
    #[cfg(windows)]
    {
        use tokio::net::windows::named_pipe::ClientOptions;
        let mut client = ClientOptions::new().open(endpoint).map_err(|e| {
            ServerError::Broker(format!("failed to open named pipe '{endpoint}': {e}"))
        })?;
        let env = BrokerEnvelope {
            auth_token: auth_token.to_owned(),
            payload: request,
        };
        write_broker_frame(&mut client, &env).await?;
        read_broker_frame(&mut client).await
    }
    #[cfg(unix)]
    {
        use tokio::net::UnixStream;
        let mut client = UnixStream::connect(endpoint).await.map_err(|e| {
            ServerError::Broker(format!("failed to connect socket '{endpoint}': {e}"))
        })?;
        let env = BrokerEnvelope {
            auth_token: auth_token.to_owned(),
            payload: request,
        };
        write_broker_frame(&mut client, &env).await?;
        read_broker_frame(&mut client).await
    }
}

/// Runs the Named Pipe (Windows) / Unix Domain Socket (Unix) Broker listener loop until `cancel` fires.
pub async fn run_broker_server(
    endpoint: String,
    auth_token: Zeroizing<String>,
    handler: std::sync::Arc<dyn BrokerHandler>,
    cancel: tokio_util::sync::CancellationToken,
) -> Result<(), ServerError> {
    #[cfg(windows)]
    {
        use tokio::net::windows::named_pipe::ServerOptions;
        let mut server = ServerOptions::new()
            .first_pipe_instance(true)
            .create(&endpoint)
            .map_err(|e| {
                ServerError::Broker(format!("failed to create named pipe '{endpoint}': {e}"))
            })?;

        loop {
            tokio::select! {
                () = cancel.cancelled() => return Ok(()),
                res = server.connect() => {
                    res.map_err(|e| ServerError::Broker(format!("named pipe connect error: {e}")))?;
                    let connected = server;
                    // Immediately create the next listening pipe instance before handling the current client.
                    server = ServerOptions::new()
                        .create(&endpoint)
                        .map_err(|e| ServerError::Broker(format!("failed to recreate named pipe '{endpoint}': {e}")))?;
                    let tok = auth_token.clone();
                    let h = std::sync::Arc::clone(&handler);
                    tokio::spawn(async move {
                        let _ = serve_broker_connection(connected, &tok, h.as_ref()).await;
                    });
                }
            }
        }
    }
    #[cfg(unix)]
    {
        use tokio::net::UnixListener;
        let _ = std::fs::remove_file(&endpoint);
        let listener = UnixListener::bind(&endpoint)
            .map_err(|e| ServerError::Broker(format!("failed to bind socket '{endpoint}': {e}")))?;
        loop {
            tokio::select! {
                () = cancel.cancelled() => {
                    let _ = std::fs::remove_file(&endpoint);
                    return Ok(());
                }
                res = listener.accept() => {
                    let (stream, _) = res?;
                    let tok = auth_token.clone();
                    let h = std::sync::Arc::clone(&handler);
                    tokio::spawn(async move {
                        let _ = serve_broker_connection(stream, &tok, h.as_ref()).await;
                    });
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use tokio_util::sync::CancellationToken;

    #[derive(Debug)]
    struct MockBrokerHandler;
    impl BrokerHandler for MockBrokerHandler {
        fn handle(&self, req: BrokerRequest) -> BrokerResponse {
            match req {
                BrokerRequest::Heartbeat => BrokerResponse::Pong {
                    session_id: 1,
                    desktop_name: "Default".to_owned(),
                },
                BrokerRequest::GetDesktopState => BrokerResponse::DesktopState {
                    session_id: 1,
                    desktop_name: "Default".to_owned(),
                    width: 1920,
                    height: 1080,
                    monitor_count: 1,
                },
                BrokerRequest::SetPrivacyMode {
                    blank_screen,
                    lock_local_input,
                } => BrokerResponse::PrivacyUpdated(PrivacyStatus {
                    screen_blanked: blank_screen,
                    local_input_locked: lock_local_input,
                    os_input_lock_active: false,
                }),
                _ => BrokerResponse::Ok,
            }
        }
    }

    #[tokio::test]
    async fn named_pipe_broker_authenticates_and_serves_requests() -> Result<(), ServerError> {
        let session_id = 9000 + (std::process::id() % 10_000);
        let endpoint = broker_endpoint_name(session_id);
        let token = generate_broker_token();
        let cancel = CancellationToken::new();

        let srv_ep = endpoint.clone();
        let srv_tok = token.clone();
        let srv_cancel = cancel.clone();
        let srv_task = tokio::spawn(async move {
            run_broker_server(srv_ep, srv_tok, Arc::new(MockBrokerHandler), srv_cancel).await
        });

        // Give the pipe listener a tiny window to bind.
        tokio::time::sleep(std::time::Duration::from_millis(40)).await;

        // 1. Valid token succeeds
        let resp = send_broker_request(&endpoint, &token, BrokerRequest::Heartbeat).await?;
        assert_eq!(
            resp,
            BrokerResponse::Pong {
                session_id: 1,
                desktop_name: "Default".to_owned(),
            }
        );

        // 2. Wrong token is rejected
        let bad = send_broker_request(&endpoint, "wrong-token", BrokerRequest::Heartbeat).await?;
        assert!(matches!(bad, BrokerResponse::Error(_)));

        cancel.cancel();
        let _ = srv_task.await;
        Ok(())
    }
}
