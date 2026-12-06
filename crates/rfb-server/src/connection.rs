//! Per-client RFB 3.3 / 3.7 / 3.8 server connection engine (`SConnection` / `SProto` — `P6.1`).

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use bytes::{BufMut, BytesMut};
use rfb_core::protocol::{
    MAX_CHAT_TEXT_LEN, MAX_CUT_TEXT_LEN, MAX_EXTENDED_DESKTOP_SCREENS, MAX_FENCE_PAYLOAD_LEN,
    MAX_FILE_TRANSFER_LEN,
};
use rfb_core::{
    ClientInit, ClientMessage, FileTransferOp, PixelFormat, Rect, RfbError, ServerInit,
    ServerMessage, TextChatPayload, XvpCode, fence_flags, pointer_buttons,
};
use rfb_transport::{BoxedStream, BufferedStream};
use tokio::sync::{broadcast, watch};
use tokio_util::sync::CancellationToken;

use crate::auth::{AuthConfig, ServerIdentity, perform_server_handshake};
use crate::capture::CapturedFrame;
use crate::encoder::ClientEncoderState;
use crate::error::ServerError;
use crate::input::InputInjector;
use crate::rbac::{
    ApprovalRequest, AuthenticatedPrincipal, ConnectionApprover, Role, apply_approval,
};

/// Server-to-viewer broadcast sideband events (clipboard, chat, bell, forced disconnect).
#[derive(Debug, Clone)]
pub enum SidebandEvent {
    /// Broadcast clipboard text from host or another viewer (`origin_id` avoids echo).
    Clipboard {
        /// Originating connection ID (`0` for host).
        origin_id: u64,
        /// UTF-8 clipboard text.
        text: String,
    },
    /// Broadcast `TextChat (11)` message.
    Chat {
        /// Originating connection ID (`0` for host).
        origin_id: u64,
        /// Chat payload.
        payload: TextChatPayload,
    },
    /// Disconnect all other viewers when a non-shared viewer (`shared=false`) takes over.
    ExclusiveTakeover {
        /// Connection ID that requested exclusive access.
        owner_id: u64,
    },
}

/// Lifecycle events emitted by [`crate::RfbServer`] for logging, tray UI, or tests.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ServerEvent {
    /// A viewer completed authentication and host approval.
    ViewerConnected {
        /// Unique connection ID.
        connection_id: u64,
        /// Peer display string.
        peer: String,
        /// Authenticated username.
        username: String,
        /// Effective role.
        role: Role,
        /// Security/cipher detail.
        security_detail: String,
    },
    /// A viewer disconnected.
    ViewerDisconnected {
        /// Unique connection ID.
        connection_id: u64,
        /// Reason string.
        reason: String,
    },
    /// Incoming viewer rejected (auth, viewer limit, or approval dialog).
    ViewerRejected {
        /// Peer display string.
        peer: String,
        /// Rejection reason.
        reason: String,
    },
}

/// Shared context injected into each [`SConnection`] task.
pub struct ConnectionContext {
    /// Unique connection identifier.
    pub connection_id: u64,
    /// Remote peer address if TCP, or `None` for relayed/duplex streams.
    pub peer_addr: Option<SocketAddr>,
    /// Desktop title announced in `ServerInit`.
    pub desktop_name: String,
    /// Server authentication policy.
    pub auth: Arc<AuthConfig>,
    /// Pre-generated X.509 TLS + RSA-2048 identity.
    pub identity: Arc<ServerIdentity>,
    /// Host `AllowConnection` approver.
    pub approver: Arc<dyn ConnectionApprover>,
    /// Shared input injector mutex.
    pub injector: Arc<Mutex<Box<dyn InputInjector>>>,
    /// Latest captured desktop frame broadcast via `tokio::sync::watch`.
    pub frame_rx: watch::Receiver<Arc<CapturedFrame>>,
    /// Broadcast sideband events (clipboard/chat/exclusive takeover).
    pub sideband_tx: broadcast::Sender<SidebandEvent>,
    /// Allow `ClientInit.shared == false` to disconnect other viewers (`AlwaysShared` if `false`).
    pub disconnect_others_on_non_shared: bool,
    /// Server shutdown token.
    pub server_cancel: CancellationToken,
}

impl std::fmt::Debug for ConnectionContext {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ConnectionContext")
            .field("connection_id", &self.connection_id)
            .field("peer_addr", &self.peer_addr)
            .field("desktop_name", &self.desktop_name)
            .finish_non_exhaustive()
    }
}

/// Runs a complete RFB 3.3 / 3.7 / 3.8 server connection lifecycle on `raw_stream` (`SConnection`).
#[allow(clippy::too_many_lines)]
pub async fn run_server_connection(
    raw_stream: BoxedStream,
    mut ctx: ConnectionContext,
    on_authenticated: impl FnOnce(&AuthenticatedPrincipal, &str) + Send,
) -> Result<(), ServerError> {
    let buffered = BufferedStream::new(raw_stream);
    let auth_out = perform_server_handshake(buffered, &ctx.auth, &ctx.identity).await?;
    let mut stream = auth_out.stream;

    // 1. Interactive / policy `AllowConnection` approval before `ServerInit` (`P6.5`).
    let approval_req = ApprovalRequest {
        connection_id: ctx.connection_id,
        peer_display: ApprovalRequest::peer_str(ctx.peer_addr),
        username: auth_out.principal.username.clone(),
        security_detail: auth_out.security_detail.clone(),
        role: auth_out.principal.role,
        permissions: auth_out.principal.permissions,
    };
    let decision = ctx.approver.approve(&approval_req).await;
    let Some(principal) = apply_approval(auth_out.principal, decision) else {
        return Err(ServerError::Rejected(
            "connection denied by host approval policy".to_owned(),
        ));
    };

    // 2. Read `ClientInit` (`shared_flag`).
    let shared_byte = stream.read_u8().await?;
    let client_init = ClientInit::decode(&mut &[shared_byte][..])?;
    if !client_init.shared && ctx.disconnect_others_on_non_shared {
        let _ = ctx.sideband_tx.send(SidebandEvent::ExclusiveTakeover {
            owner_id: ctx.connection_id,
        });
    }

    // 3. Send `ServerInit` matching the capturer's native pixel format & dimensions.
    let initial_frame = ctx.frame_rx.borrow().clone();
    let native_pf = initial_frame.order.native_rfb_format();
    let server_init = ServerInit {
        framebuffer_width: initial_frame.width,
        framebuffer_height: initial_frame.height,
        pixel_format: native_pf,
        desktop_name: ctx.desktop_name.clone(),
    };
    let mut out_buf = BytesMut::with_capacity(64 * 1024);
    server_init.encode(&mut out_buf)?;
    stream.write_and_flush(&out_buf).await?;

    on_authenticated(&principal, &auth_out.security_detail);

    // 4. Main `SProto` per-client loop.
    let mut encoder = ClientEncoderState::new(native_pf);
    let mut sideband_rx = ctx.sideband_tx.subscribe();
    let mut pending_fbur: Option<(bool, Rect)> = None;
    let mut last_sent_frame_addr = Arc::as_ptr(&initial_frame) as usize;
    let mut first_frame_sent = false;
    let mut xvp_announced = false;

    loop {
        // Flush a framebuffer update immediately if:
        // - viewer has `view_screen` permission AND
        // - either a `FramebufferUpdateRequest` is pending OR `ContinuousUpdates` is enabled, AND
        // - either it's a non-incremental request, the first frame hasn't been sent yet, or a newer
        //   captured frame arrived.
        let latest_frame = ctx.frame_rx.borrow().clone();
        let latest_addr = Arc::as_ptr(&latest_frame) as usize;
        let has_new_frame = latest_addr != last_sent_frame_addr;

        if principal.permissions.view_screen {
            let should_send = match pending_fbur {
                Some((false, _)) => true, // explicit full refresh
                Some((true, _)) => !first_frame_sent || has_new_frame,
                None => encoder.continuous_updates_enabled && (!first_frame_sent || has_new_frame),
            };
            if should_send {
                let force_full = matches!(pending_fbur, Some((false, _))) || !first_frame_sent;
                pending_fbur = None;
                let dirty_storage;
                let (moves, dirties): (&[_], &[_]) = if force_full {
                    dirty_storage = [Rect::new(0, 0, latest_frame.width, latest_frame.height)];
                    (&[], &dirty_storage)
                } else {
                    (&latest_frame.move_rects, &latest_frame.dirty_rects)
                };

                out_buf.clear();
                let sent_rects = encoder.encode_framebuffer_update(
                    latest_frame.width,
                    latest_frame.height,
                    latest_frame.order,
                    &latest_frame.pixels,
                    moves,
                    dirties,
                    &mut out_buf,
                )?;
                if sent_rects > 0 {
                    stream.write_and_flush(&out_buf).await?;
                    last_sent_frame_addr = latest_addr;
                    first_frame_sent = true;
                }
            }
        }

        // Send XVP Init once if the viewer advertised Xvp and has Admin role.
        if !xvp_announced && encoder.supports_xvp && principal.role == Role::Admin {
            xvp_announced = true;
            out_buf.clear();
            ServerMessage::Xvp {
                version: 1,
                code: XvpCode::Init,
            }
            .encode(&mut out_buf)?;
            stream.write_and_flush(&out_buf).await?;
        }

        tokio::select! {
            biased;
            () = ctx.server_cancel.cancelled() => {
                break;
            }
            sb = sideband_rx.recv() => {
                match sb {
                    Ok(SidebandEvent::ExclusiveTakeover { owner_id }) if owner_id != ctx.connection_id => {
                        tracing::info!(target: "RfbServer", conn_id = ctx.connection_id, owner_id, "Disconnected due to exclusive non-shared viewer");
                        break;
                    }
                    Ok(SidebandEvent::Clipboard { origin_id, text }) if origin_id != ctx.connection_id && principal.permissions.clipboard => {
                        out_buf.clear();
                        let latin1: Vec<u8> = text.chars().map(|c| u8::try_from(c as u32).unwrap_or(b'?')).collect();
                        ServerMessage::ServerCutText(latin1).encode(&mut out_buf)?;
                        stream.write_and_flush(&out_buf).await?;
                    }
                    Ok(SidebandEvent::Chat { origin_id, payload }) if origin_id != ctx.connection_id && principal.permissions.chat => {
                        out_buf.clear();
                        ServerMessage::TextChat(payload).encode(&mut out_buf)?;
                        stream.write_and_flush(&out_buf).await?;
                    }
                    _ => {}
                }
            }
            changed = ctx.frame_rx.changed(), if principal.permissions.view_screen && (pending_fbur.is_some() || encoder.continuous_updates_enabled) => {
                if changed.is_err() {
                    break;
                }
            }
            msg_res = read_client_message(&mut stream) => {
                match msg_res {
                    Ok(msg) => {
                        handle_client_msg(
                            msg,
                            &ctx,
                            &principal,
                            &mut encoder,
                            &mut pending_fbur,
                            &mut out_buf,
                            &mut stream,
                        )
                        .await?;
                    }
                    Err(ServerError::Rfb(RfbError::Io(ref e)))
                        if matches!(
                            e.kind(),
                            std::io::ErrorKind::UnexpectedEof
                                | std::io::ErrorKind::ConnectionReset
                                | std::io::ErrorKind::BrokenPipe
                        ) =>
                    {
                        break;
                    }
                    Err(err) => return Err(err),
                }
            }
        }
    }

    let _ = stream.shutdown().await;
    Ok(())
}

#[allow(clippy::too_many_lines)]
async fn handle_client_msg(
    msg: ClientMessage,
    ctx: &ConnectionContext,
    principal: &AuthenticatedPrincipal,
    encoder: &mut ClientEncoderState,
    pending_fbur: &mut Option<(bool, Rect)>,
    out_buf: &mut BytesMut,
    stream: &mut BufferedStream,
) -> Result<(), ServerError> {
    match msg {
        ClientMessage::SetPixelFormat(pf) => {
            encoder.pixel_format = pf;
        }
        ClientMessage::SetEncodings(list) => {
            encoder.apply_set_encodings(&list);
        }
        ClientMessage::FramebufferUpdateRequest { incremental, rect } => {
            // Preserve a non-incremental request if already queued.
            let next_inc = match *pending_fbur {
                Some((false, _)) => false,
                _ => incremental,
            };
            *pending_fbur = Some((next_inc, rect));
        }
        ClientMessage::KeyEvent { down, key } => {
            if principal.permissions.keyevents {
                if let Ok(mut inj) = ctx.injector.lock() {
                    let _ = inj.inject_key(down, key, None);
                }
            }
        }
        ClientMessage::QemuExtendedKeyEvent {
            down,
            keysym,
            keycode,
        } => {
            if principal.permissions.keyevents {
                if let Ok(mut inj) = ctx.injector.lock() {
                    let _ = inj.inject_key(down, keysym, Some(keycode));
                }
            }
        }
        ClientMessage::PointerEvent { button_mask, x, y } => {
            if principal.permissions.pointerevents {
                let frame = ctx.frame_rx.borrow();
                if let Ok(mut inj) = ctx.injector.lock() {
                    let _ = inj.inject_pointer(button_mask, 0, x, y, frame.width, frame.height);
                }
            }
        }
        ClientMessage::ExtendedPointerEvent {
            button_mask,
            extended_buttons,
            x,
            y,
        } => {
            if principal.permissions.pointerevents {
                let frame = ctx.frame_rx.borrow();
                if let Ok(mut inj) = ctx.injector.lock() {
                    let _ = inj.inject_pointer(
                        button_mask,
                        extended_buttons,
                        x,
                        y,
                        frame.width,
                        frame.height,
                    );
                }
            }
        }
        ClientMessage::ClientCutText(bytes) => {
            if principal.permissions.clipboard {
                let text: String = bytes.iter().map(|&b| char::from(b)).collect();
                let _ = ctx.sideband_tx.send(SidebandEvent::Clipboard {
                    origin_id: ctx.connection_id,
                    text,
                });
            }
        }
        ClientMessage::TextChat(payload) => {
            if principal.permissions.chat {
                let _ = ctx.sideband_tx.send(SidebandEvent::Chat {
                    origin_id: ctx.connection_id,
                    payload,
                });
            }
        }
        ClientMessage::FileTransfer { op, flags, payload } => {
            if principal.permissions.file_transfer {
                if matches!(
                    op,
                    FileTransferOp::ListDirRequest | FileTransferOp::DownloadRequest
                ) {
                    out_buf.clear();
                    ServerMessage::FileTransfer {
                        op: FileTransferOp::StatusReply,
                        flags,
                        payload: Vec::new(),
                    }
                    .encode(out_buf)?;
                    stream.write_and_flush(out_buf).await?;
                }
                let _ = payload;
            }
        }
        ClientMessage::EnableContinuousUpdates { enable, .. } => {
            encoder.continuous_updates_enabled = enable;
            if !enable {
                out_buf.clear();
                ServerMessage::EndOfContinuousUpdates.encode(out_buf)?;
                stream.write_and_flush(out_buf).await?;
            }
        }
        ClientMessage::ClientFence { flags, payload } => {
            if (flags & fence_flags::REQUEST) != 0 {
                let reply_flags = flags & (fence_flags::BLOCK_BEFORE | fence_flags::BLOCK_AFTER);
                out_buf.clear();
                ServerMessage::ServerFence {
                    flags: reply_flags,
                    payload,
                }
                .encode(out_buf)?;
                stream.write_and_flush(out_buf).await?;
            }
        }
        ClientMessage::Xvp { code, .. } => {
            // Only Admins may trigger XVP power actions; non-admins receive `XvpCode::Fail`.
            out_buf.clear();
            let reply = if principal.role == Role::Admin {
                tracing::warn!(target: "RfbServer", conn_id = ctx.connection_id, ?code, "Admin XVP power request received");
                XvpCode::Init
            } else {
                XvpCode::Fail
            };
            ServerMessage::Xvp {
                version: 1,
                code: reply,
            }
            .encode(out_buf)?;
            stream.write_and_flush(out_buf).await?;
        }
        ClientMessage::ExtendedCutText(_)
        | ClientMessage::SetDesktopSize { .. }
        | ClientMessage::QemuAudioEnable { .. }
        | ClientMessage::QemuAudioSetFormat { .. } => {}
    }
    Ok(())
}

/// Reads and decodes a single RFB [`ClientMessage`] from `stream`.
#[allow(clippy::too_many_lines)]
async fn read_client_message(stream: &mut BufferedStream) -> Result<ClientMessage, ServerError> {
    let msg_type = stream.read_u8().await?;
    let mut raw = BytesMut::with_capacity(64);
    raw.put_u8(msg_type);

    match msg_type {
        // SetPixelFormat (0): 3 pad + 16 PixelFormat
        0 => {
            let mut rest = [0u8; 19];
            stream.read_exact(&mut rest).await?;
            raw.extend_from_slice(&rest);
        }
        // SetEncodings (2): 1 pad + u16 count + count * i32
        2 => {
            let mut hdr = [0u8; 3];
            stream.read_exact(&mut hdr).await?;
            raw.extend_from_slice(&hdr);
            let count = usize::from(u16::from_be_bytes([hdr[1], hdr[2]]));
            let body = stream
                .read_vec_bounded(count * 4, 4096 * 4, "SetEncodings.list")
                .await?;
            raw.extend_from_slice(&body);
        }
        // FramebufferUpdateRequest (3) / EnableContinuousUpdates (150): 9 bytes
        3 | 150 => {
            let mut rest = [0u8; 9];
            stream.read_exact(&mut rest).await?;
            raw.extend_from_slice(&rest);
        }
        // KeyEvent (4): 7 bytes
        4 => {
            let mut rest = [0u8; 7];
            stream.read_exact(&mut rest).await?;
            raw.extend_from_slice(&rest);
        }
        // PointerEvent (5): 5 bytes (+1 if ExtendedMouseButtons flag set)
        5 => {
            let mut rest = [0u8; 5];
            stream.read_exact(&mut rest).await?;
            raw.extend_from_slice(&rest);
            if (rest[0] & pointer_buttons::EXTENDED_FLAG) != 0 {
                let ext = stream.read_u8().await?;
                raw.put_u8(ext);
            }
        }
        // ClientCutText (6): 3 pad + i32 len + abs(len) body
        6 => {
            let mut hdr = [0u8; 7];
            stream.read_exact(&mut hdr).await?;
            raw.extend_from_slice(&hdr);
            let signed_len = i32::from_be_bytes([hdr[3], hdr[4], hdr[5], hdr[6]]);
            let body_len = usize::try_from(signed_len.unsigned_abs()).unwrap_or(usize::MAX);
            let body = stream
                .read_vec_bounded(body_len, MAX_CUT_TEXT_LEN, "ClientCutText")
                .await?;
            raw.extend_from_slice(&body);
        }
        // FileTransfer (7): op(1) + flags(2) + len(4) + payload
        7 => {
            let mut hdr = [0u8; 7];
            stream.read_exact(&mut hdr).await?;
            raw.extend_from_slice(&hdr);
            let len = usize::try_from(u32::from_be_bytes([hdr[3], hdr[4], hdr[5], hdr[6]]))
                .unwrap_or(usize::MAX);
            let body = stream
                .read_vec_bounded(len, MAX_FILE_TRANSFER_LEN, "FileTransfer")
                .await?;
            raw.extend_from_slice(&body);
        }
        // TextChat (11): 3 pad + u32 len + optional text
        11 => {
            let mut hdr = [0u8; 7];
            stream.read_exact(&mut hdr).await?;
            raw.extend_from_slice(&hdr);
            let len = u32::from_be_bytes([hdr[3], hdr[4], hdr[5], hdr[6]]);
            if len < 0xFFFF_FFFD {
                let u = usize::try_from(len).unwrap_or(usize::MAX);
                let body = stream
                    .read_vec_bounded(u, MAX_CHAT_TEXT_LEN, "TextChat")
                    .await?;
                raw.extend_from_slice(&body);
            }
        }
        // ClientFence (248): 3 pad + u32 flags + u8 len + payload
        248 => {
            let mut hdr = [0u8; 8];
            stream.read_exact(&mut hdr).await?;
            raw.extend_from_slice(&hdr);
            let plen = usize::from(hdr[7]);
            let body = stream
                .read_vec_bounded(plen, MAX_FENCE_PAYLOAD_LEN, "ClientFence")
                .await?;
            raw.extend_from_slice(&body);
        }
        // XVP (250): 3 bytes
        250 => {
            let mut rest = [0u8; 3];
            stream.read_exact(&mut rest).await?;
            raw.extend_from_slice(&rest);
        }
        // SetDesktopSize (251): 7 header + screens * 16
        251 => {
            let mut hdr = [0u8; 7];
            stream.read_exact(&mut hdr).await?;
            raw.extend_from_slice(&hdr);
            let screens = usize::from(hdr[5]);
            let body = stream
                .read_vec_bounded(
                    screens * 16,
                    MAX_EXTENDED_DESKTOP_SCREENS * 16,
                    "SetDesktopSize.screens",
                )
                .await?;
            raw.extend_from_slice(&body);
        }
        // QEMU Client Message (255)
        255 => {
            let sub = stream.read_u8().await?;
            raw.put_u8(sub);
            if sub == 0 {
                let mut rest = [0u8; 10];
                stream.read_exact(&mut rest).await?;
                raw.extend_from_slice(&rest);
            } else if sub == 1 {
                let mut op_b = [0u8; 2];
                stream.read_exact(&mut op_b).await?;
                raw.extend_from_slice(&op_b);
                if u16::from_be_bytes(op_b) == 2 {
                    let mut fmt = [0u8; 6];
                    stream.read_exact(&mut fmt).await?;
                    raw.extend_from_slice(&fmt);
                }
            }
        }
        other => {
            return Err(ServerError::Rfb(RfbError::ProtocolViolation(format!(
                "unsupported ClientMessage type {other}"
            ))));
        }
    }

    let frozen = raw.freeze();
    let mut slice: &[u8] = &frozen;
    let decoded = ClientMessage::decode(&mut slice)?;
    // Touch PixelFormat to keep import tidy.
    let _ = PixelFormat::WIRE_LEN;
    Ok(decoded)
}
