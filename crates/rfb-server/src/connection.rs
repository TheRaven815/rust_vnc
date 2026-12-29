//! Per-client RFB 3.3 / 3.7 / 3.8 server connection engine (`SConnection` / `SProto` — `P6.1`).

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::mpsc;

use bytes::{BufMut, BytesMut};
use rfb_core::clipboard::{
    ExtendedClipboardAction, decode_ext_clipboard, decode_legacy_cut_text, encode_ext_caps,
    encode_ext_notify_text, encode_ext_provide_text, encode_ext_request_text,
    encode_legacy_cut_text, to_crlf,
};
use rfb_core::protocol::{
    MAX_CHAT_TEXT_LEN, MAX_CUT_TEXT_LEN, MAX_EXTENDED_DESKTOP_SCREENS, MAX_FENCE_PAYLOAD_LEN,
    MAX_FILE_TRANSFER_LEN,
};
use rfb_core::{
    ClientInit, ClientMessage, EncodingId, PixelFormat, PseudoEncoding, Rect, RectHeader, RfbError,
    Screen, ServerInit, ServerMessage, TextChatPayload, XvpCode, extended_clipboard_flags,
    fence_flags, pointer_buttons,
};
use rfb_transport::{BoxedStream, BufferedStream};
use tokio::sync::{broadcast, watch};
use tokio_util::sync::CancellationToken;

use crate::auth::{AuthConfig, ServerIdentity, perform_server_handshake};
use crate::capture::{CapturedCursor, CapturedFrame};
use crate::encoder::ClientEncoderState;
use crate::error::ServerError;
use crate::file_transfer::ServerFileTransfer;
use crate::input::hub::{InputHub, ViewerInput};
use crate::limits::{AuthRateLimiter, ClientKey, HandshakeTimeouts, PendingHandshakeGuard};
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
        /// Role of the viewer requesting takeover (prevents lower-privilege roles from evicting
        /// higher-privilege viewers).
        owner_role: Role,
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
    /// Privacy Mode is switched on, but the computer refused part of it: people near it may
    /// still see the screen or use the keyboard and mouse.
    PrivacyIncomplete {
        /// What is missing.
        reason: String,
    },
}

/// A full snapshot with damage relative to the previous sequence number.
pub type FrameUpdate = (u64, Arc<CapturedFrame>);

/// A monotonically sequenced hardware cursor bitmap update.
pub type CursorUpdate = (u64, Arc<CapturedCursor>);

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
    /// Input shared by all viewers.
    pub input: Arc<InputHub>,
    /// Puts text from viewers on the host's clipboard, if that is shared.
    pub host_clipboard: Option<mpsc::Sender<String>>,
    /// Latest snapshot, or `None` while the source is suspended.
    pub frame_rx: watch::Receiver<Option<FrameUpdate>>,
    /// Latest hardware cursor bitmap, if the capture backend provides cursor shapes separately.
    pub cursor_rx: watch::Receiver<Option<CursorUpdate>>,
    /// Broadcast sideband events (clipboard/chat/exclusive takeover).
    pub sideband_tx: broadcast::Sender<SidebandEvent>,
    /// Allow `ClientInit.shared == false` to disconnect other viewers (`AlwaysShared` if `false`).
    pub disconnect_others_on_non_shared: bool,
    /// Server shutdown token.
    pub server_cancel: CancellationToken,
    /// Timeouts for the pre-authentication handshake (banner and overall).
    pub handshake_timeouts: HandshakeTimeouts,
    /// Shared per-source authentication failure rate-limiter.
    pub auth_limiter: Arc<AuthRateLimiter>,
    /// Optional RAII guard holding a pending-handshake slot until the viewer is admitted.
    pub pending_guard: Option<PendingHandshakeGuard>,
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

/// Largest clipboard text a viewer may send without being asked first.
const MAX_UNSOLICITED_CLIPBOARD: u32 = 1024 * 1024;

/// Clipboard exchange with one viewer.
#[derive(Debug, Default)]
struct ViewerClipboard {
    /// `Extended Clipboard` support was announced to the viewer.
    announced: bool,
    /// Largest text the viewer takes without asking for it.
    max_unsolicited: Option<usize>,
    /// Text the viewer was told about, for when it asks.
    offered: Option<String>,
}

impl ViewerClipboard {
    /// Returns the message that announces `Extended Clipboard`, once.
    fn announce(&mut self) -> Option<ServerMessage> {
        (!std::mem::replace(&mut self.announced, true))
            .then(|| ServerMessage::ExtendedCutText(encode_ext_caps(MAX_UNSOLICITED_CLIPBOARD)))
    }

    /// Returns the message that offers new `text` to the viewer.
    fn offer(&mut self, text: &str) -> Result<ServerMessage, RfbError> {
        if !self.announced {
            return Ok(ServerMessage::ServerCutText(encode_legacy_cut_text(
                text, false,
            )));
        }
        let text = to_crlf(text);
        // A viewer that never sent its limits accepts at least 20 MiB by definition.
        let message = if self.max_unsolicited.is_none_or(|max| text.len() <= max) {
            encode_ext_provide_text(&text)?
        } else {
            encode_ext_notify_text()
        };
        self.offered = Some(text);
        Ok(ServerMessage::ExtendedCutText(message))
    }

    /// Handles an `Extended Clipboard` payload. Returns text for the host and other viewers, and
    /// a reply to the viewer.
    fn receive(
        &mut self,
        payload: &[u8],
    ) -> Result<(Option<String>, Option<ServerMessage>), RfbError> {
        let has_text = |flags| (flags & extended_clipboard_flags::FORMAT_TEXT) != 0;
        let reply = match decode_ext_clipboard(payload)? {
            ExtendedClipboardAction::Caps {
                max_unsolicited_text,
                ..
            } => {
                let max = max_unsolicited_text.unwrap_or(0);
                self.max_unsolicited = Some(usize::try_from(max).unwrap_or(usize::MAX));
                None
            }
            ExtendedClipboardAction::Notify { flags } => {
                has_text(flags).then(encode_ext_request_text)
            }
            ExtendedClipboardAction::Request { flags } if has_text(flags) => self
                .offered
                .as_deref()
                .map(encode_ext_provide_text)
                .transpose()?,
            ExtendedClipboardAction::Peek { .. } => {
                self.offered.as_ref().map(|_| encode_ext_notify_text())
            }
            ExtendedClipboardAction::ProvideText(text) => {
                self.offered = None;
                return Ok((Some(text), None));
            }
            ExtendedClipboardAction::Request { .. } | ExtendedClipboardAction::Other { .. } => None,
        };
        Ok((None, reply.map(ServerMessage::ExtendedCutText)))
    }
}

/// Gives text copied by a viewer to the host and the other viewers.
fn share_clipboard(ctx: &ConnectionContext, text: String) {
    if let Some(host) = &ctx.host_clipboard {
        let _ = host.send(text.clone());
    }
    let _ = ctx.sideband_tx.send(SidebandEvent::Clipboard {
        origin_id: ctx.connection_id,
        text,
    });
}

async fn current_frame(
    rx: &mut watch::Receiver<Option<FrameUpdate>>,
) -> Result<FrameUpdate, ServerError> {
    if let Some(frame) = rx.borrow_and_update().clone() {
        return Ok(frame);
    }
    tokio::time::timeout(
        std::time::Duration::from_secs(12),
        rx.wait_for(Option::is_some),
    )
    .await
    .map_err(|_| ServerError::Capture("timed out resuming screen capture".into()))?
    .ok()
    .and_then(|frame| frame.clone())
    .ok_or_else(|| ServerError::Capture("capture ended during connection".into()))
}

/// Runs a complete RFB 3.3 / 3.7 / 3.8 server connection lifecycle on `raw_stream` (`SConnection`).
#[allow(clippy::too_many_lines)]
pub async fn run_server_connection(
    raw_stream: BoxedStream,
    mut ctx: ConnectionContext,
    on_authenticated: impl FnOnce(&AuthenticatedPrincipal, &str) -> Result<(), ServerError> + Send,
) -> Result<(), ServerError> {
    let buffered = BufferedStream::new(raw_stream);
    let client_key = ClientKey::from_peer(ctx.peer_addr);
    let auth_out = perform_server_handshake(
        buffered,
        &ctx.auth,
        &ctx.identity,
        ctx.handshake_timeouts,
        &ctx.auth_limiter,
        client_key,
    )
    .await?;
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
    let shared_byte = tokio::time::timeout(ctx.handshake_timeouts.banner, stream.read_u8())
        .await
        .map_err(|_| ServerError::Rejected("timed out waiting for ClientInit".to_owned()))??;
    let client_init = ClientInit::decode(&mut &[shared_byte][..])?;

    // 3. Atomically admit the viewer (enforcing `max_viewers` under parallel handshakes) before
    //    sending `ExclusiveTakeover` or `ServerInit`.
    on_authenticated(&principal, &auth_out.security_detail)?;
    // `max_viewers` counts this connection from here on. Until now it kept its pending slot,
    // because without a password anyone can get past authentication and then stay idle.
    drop(ctx.pending_guard.take());
    if !client_init.shared
        && ctx.disconnect_others_on_non_shared
        && can_request_exclusive(&principal)
    {
        let _ = ctx.sideband_tx.send(SidebandEvent::ExclusiveTakeover {
            owner_id: ctx.connection_id,
            owner_role: principal.role,
        });
    }

    // Authentication wakes suspended sources. Wait for current geometry and pixels
    // rather than disclosing the desktop as it appeared before the idle period.
    let mut sideband_rx = ctx.sideband_tx.subscribe();
    let (_, initial_frame) = current_frame(&mut ctx.frame_rx).await?;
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

    // 4. Main `SProto` per-client loop.
    let mut encoder = ClientEncoderState::new(native_pf);
    let mut pending_fbur: Option<(bool, Rect)> = None;
    let mut desktop_size = (initial_frame.width, initial_frame.height);
    drop(initial_frame);
    let mut last_sent = None;
    let mut last_cursor_sent = None;
    let mut clipboard = ViewerClipboard::default();
    let mut file_transfer = ServerFileTransfer::new(ctx.connection_id, None);
    // Releases the keys and buttons this viewer holds, however the connection ends.
    let input = ctx.input.viewer(ctx.connection_id);

    loop {
        // Flush a framebuffer update immediately if:
        // - viewer has `view_screen` permission AND
        // - either a `FramebufferUpdateRequest` is pending OR `ContinuousUpdates` is enabled, AND
        // - either it's a non-incremental request, the first frame hasn't been sent yet, or a newer
        //   captured frame arrived.
        let (sequence, latest_frame) = current_frame(&mut ctx.frame_rx).await?;
        let has_new_frame = last_sent != Some(sequence);

        if principal.permissions.view_screen {
            let should_send = match pending_fbur {
                Some((false, _)) => true, // explicit full refresh
                Some((true, _)) => has_new_frame,
                None => encoder.continuous_updates_enabled && has_new_frame,
            };
            if should_send {
                let size = (latest_frame.width, latest_frame.height);
                if size != desktop_size {
                    send_resize(&mut stream, &encoder, size).await?;
                    desktop_size = size;
                    last_sent = None;
                    pending_fbur = None;
                    continue;
                }
                // A watch channel skips intermediate frames under load. Deltas alone
                // cannot reconstruct damage from an update this viewer never received.
                let force_full = matches!(pending_fbur, Some((false, _)))
                    || last_sent != Some(sequence.wrapping_sub(1));
                let dirty_storage;
                let (moves, dirties): (&[_], &[_]) = if force_full {
                    dirty_storage = [Rect::new(0, 0, latest_frame.width, latest_frame.height)];
                    (&[], &dirty_storage)
                } else {
                    (&latest_frame.move_rects, &latest_frame.dirty_rects)
                };

                let latest_cursor = if encoder.supports_cursor_with_alpha || encoder.supports_cursor
                {
                    ctx.cursor_rx
                        .borrow_and_update()
                        .clone()
                        .filter(|(seq, _)| last_cursor_sent != Some(*seq))
                } else {
                    None
                };

                out_buf.clear();
                let sent_rects = encoder.encode_framebuffer_update_with_extras(
                    latest_frame.width,
                    latest_frame.height,
                    latest_frame.order,
                    &latest_frame.pixels,
                    moves,
                    dirties,
                    Some(&ctx.desktop_name),
                    latest_cursor.as_ref().map(|(_, c)| c.as_ref()),
                    &mut out_buf,
                )?;
                // An empty update is not sent, so the viewer's request stays open for it.
                if sent_rects > 0 {
                    stream.write_and_flush(&out_buf).await?;
                    pending_fbur = None;
                    if let Some((cursor_seq, _)) = latest_cursor {
                        last_cursor_sent = Some(cursor_seq);
                    }
                }
                last_sent = Some(sequence);
            }
        }

        // Send a solicited cursor-only update if the hardware cursor changed while no pixels
        // changed and the viewer has an open request (or continuous updates enabled).
        if principal.permissions.view_screen
            && (pending_fbur.is_some() || encoder.continuous_updates_enabled)
            && (encoder.supports_cursor_with_alpha || encoder.supports_cursor)
        {
            let latest_cursor = ctx.cursor_rx.borrow_and_update().clone();
            if let Some((cursor_seq, cursor)) = latest_cursor
                && last_cursor_sent != Some(cursor_seq)
            {
                out_buf.clear();
                if encoder.encode_cursor_update(&cursor, &mut out_buf) {
                    stream.write_and_flush(&out_buf).await?;
                    pending_fbur = None;
                }
                last_cursor_sent = Some(cursor_seq);
            }
        }

        // Send one file download chunk per loop turn so screen updates and input stay responsive.
        if principal.permissions.file_transfer
            && file_transfer.has_active_download()
            && let Some(ft_msg) = file_transfer.next_download_message()
        {
            out_buf.clear();
            ft_msg.encode(&mut out_buf)?;
            stream.write_and_flush(&out_buf).await?;
        }

        drop(latest_frame);
        tokio::select! {
            biased;
            () = ctx.server_cancel.cancelled() => {
                break;
            }
            sb = sideband_rx.recv() => {
                match sb {
                    Ok(SidebandEvent::ExclusiveTakeover { owner_id, owner_role })
                        if owner_id != ctx.connection_id
                            && exclusive_takeover_disconnects(owner_role, principal.role) =>
                    {
                        tracing::info!(target: "RfbServer", conn_id = ctx.connection_id, owner_id, "Disconnected due to exclusive non-shared viewer");
                        break;
                    }
                    Ok(SidebandEvent::Clipboard { origin_id, text }) if origin_id != ctx.connection_id && principal.permissions.clipboard => {
                        match clipboard.offer(&text) {
                            Ok(message) => {
                                out_buf.clear();
                                message.encode(&mut out_buf)?;
                                stream.write_and_flush(&out_buf).await?;
                            }
                            // Too long. Losing one copied text must not end the session.
                            Err(err) => tracing::debug!(target: "RfbServer", %err, "Clipboard text not sent"),
                        }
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
            changed = ctx.cursor_rx.changed(), if principal.permissions.view_screen && (encoder.supports_cursor_with_alpha || encoder.supports_cursor) => {
                if changed.is_err() {
                    break;
                }
            }
            // Only race the first byte with frame notifications. Dropping a partial
            // read of a multi-byte input event would desynchronize the RFB stream.
            first = stream.read_u8() => {
                let msg_res = match first {
                    Ok(kind) => {
                        read_client_message(
                            &mut stream,
                            kind,
                            encoder.extended_mouse_buttons_active(),
                        )
                        .await
                    }
                    Err(err) => Err(ServerError::Rfb(err)),
                };
                match msg_res {
                    Ok(msg) => {
                        handle_client_msg(
                            msg,
                            &ctx,
                            &principal,
                            &input,
                            desktop_size,
                            &mut encoder,
                            &mut clipboard,
                            &mut file_transfer,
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
            () = tokio::task::yield_now(), if principal.permissions.file_transfer && file_transfer.has_active_download() => {}
        }
    }

    let _ = stream.shutdown().await;
    Ok(())
}

async fn send_resize(
    stream: &mut BufferedStream,
    encoder: &ClientEncoderState,
    (width, height): (u16, u16),
) -> Result<(), ServerError> {
    let encoding = if encoder.supports_extended_desktop_size {
        PseudoEncoding::ExtendedDesktopSize
    } else if encoder.supports_desktop_size {
        PseudoEncoding::DesktopSize
    } else {
        return Err(ServerError::Capture(
            "display size changed; reconnect the viewer".into(),
        ));
    };
    let mut out = BytesMut::with_capacity(36);
    out.extend_from_slice(&[0, 0, 0, 1]);
    RectHeader {
        rect: Rect::new(0, 0, width, height),
        encoding: EncodingId::Pseudo(encoding),
    }
    .encode(&mut out);
    if encoder.supports_extended_desktop_size {
        out.extend_from_slice(&[1, 0, 0, 0]);
        Screen {
            id: 0,
            x: 0,
            y: 0,
            width,
            height,
            flags: 0,
        }
        .encode(&mut out);
    }
    stream.write_and_flush(&out).await?;
    Ok(())
}

// Individual OS events can fail transiently, e.g. when a protected window gains
// focus. Only a backend losing the session should cancel the entire connection.
fn report_input(result: Result<(), ServerError>) {
    if let Err(err) = result {
        tracing::debug!(%err, "Input event was not delivered");
    }
}

fn inject_pointer(
    ctx: &ConnectionContext,
    principal: &AuthenticatedPrincipal,
    input: &ViewerInput,
    (button_mask, ext_buttons): (u8, u8),
    (x, y): (u16, u16),
) {
    if !principal.permissions.pointerevents {
        return;
    }
    let area = ctx.frame_rx.borrow().as_ref().map(|(_, f)| f.area());
    if let Some(area) = area {
        report_input(input.pointer(button_mask, ext_buttons, x, y, area));
    }
}

async fn send_desktop_size_prohibited(
    stream: &mut BufferedStream,
    (width, height): (u16, u16),
) -> Result<(), ServerError> {
    // RFB ExtendedDesktopSize (-308): x = 1 (change initiated by this client),
    // y = 1 (administratively prohibited).
    let mut out = BytesMut::with_capacity(36);
    out.extend_from_slice(&[0, 0, 0, 1]);
    RectHeader {
        rect: Rect::new(1, 1, width, height),
        encoding: EncodingId::Pseudo(PseudoEncoding::ExtendedDesktopSize),
    }
    .encode(&mut out);
    out.extend_from_slice(&[1, 0, 0, 0]);
    Screen {
        id: 0,
        x: 0,
        y: 0,
        width,
        height,
        flags: 0,
    }
    .encode(&mut out);
    stream.write_and_flush(&out).await?;
    Ok(())
}

/// Only viewers with interactive control (not `ViewOnly`) may request exclusive takeover.
const fn can_request_exclusive(principal: &AuthenticatedPrincipal) -> bool {
    matches!(principal.role, Role::Admin)
        || (principal.permissions.keyevents && principal.permissions.pointerevents)
}

/// Prevents a lower-privilege viewer from kicking an `Admin` session on `shared=false`.
const fn exclusive_takeover_disconnects(owner_role: Role, existing_role: Role) -> bool {
    match owner_role {
        Role::Admin => true,
        Role::Standard | Role::InputOnly => !matches!(existing_role, Role::Admin),
        Role::ViewOnly => false,
    }
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
async fn handle_client_msg(
    msg: ClientMessage,
    ctx: &ConnectionContext,
    principal: &AuthenticatedPrincipal,
    input: &ViewerInput,
    desktop_size: (u16, u16),
    encoder: &mut ClientEncoderState,
    clipboard: &mut ViewerClipboard,
    file_transfer: &mut ServerFileTransfer,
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
            out_buf.clear();
            encoder.announce_extensions(out_buf)?;
            if encoder.supports_extended_clipboard
                && principal.permissions.clipboard
                && let Some(message) = clipboard.announce()
            {
                message.encode(out_buf)?;
            }
            if encoder.supports_file_transfer
                && principal.permissions.file_transfer
                && let Some(message) = file_transfer.announce(true)
            {
                message.encode(out_buf)?;
            }
            if !out_buf.is_empty() {
                stream.write_and_flush(out_buf).await?;
            }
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
                report_input(input.key(down, key, None));
            }
        }
        ClientMessage::QemuExtendedKeyEvent {
            down,
            keysym,
            keycode,
        } => {
            if principal.permissions.keyevents {
                report_input(input.key(down, keysym, Some(keycode)));
            }
        }
        ClientMessage::PointerEvent { button_mask, x, y } => {
            inject_pointer(ctx, principal, input, (button_mask, 0), (x, y));
        }
        ClientMessage::ExtendedPointerEvent {
            button_mask,
            extended_buttons,
            x,
            y,
        } => {
            inject_pointer(
                ctx,
                principal,
                input,
                (button_mask, extended_buttons),
                (x, y),
            );
        }
        ClientMessage::ClientCutText(bytes) => {
            if principal.permissions.clipboard {
                share_clipboard(ctx, decode_legacy_cut_text(&bytes, false));
            }
        }
        ClientMessage::ExtendedCutText(payload) => {
            if principal.permissions.clipboard {
                match clipboard.receive(&payload) {
                    Ok((text, reply)) => {
                        if let Some(text) = text {
                            share_clipboard(ctx, text);
                        }
                        if let Some(reply) = reply {
                            out_buf.clear();
                            reply.encode(out_buf)?;
                            stream.write_and_flush(out_buf).await?;
                        }
                    }
                    Err(err) => {
                        tracing::debug!(target: "RfbServer", %err, "Ignored a clipboard message");
                    }
                }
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
        ClientMessage::FileTransfer {
            op,
            param,
            size,
            payload,
        } => {
            if principal.permissions.file_transfer {
                for reply in file_transfer.handle_message(op, param, size, &payload) {
                    out_buf.clear();
                    reply.encode(out_buf)?;
                    stream.write_and_flush(out_buf).await?;
                }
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
            // Host power actions are not implemented; never claim success.
            tracing::debug!(
                target: "RfbServer",
                conn_id = ctx.connection_id,
                ?code,
                "Rejecting unsupported XVP power request"
            );
            out_buf.clear();
            ServerMessage::Xvp {
                version: 1,
                code: XvpCode::Fail,
            }
            .encode(out_buf)?;
            stream.write_and_flush(out_buf).await?;
        }
        ClientMessage::SetDesktopSize { .. } => {
            // Host display resize is not supported; reply with ExtendedDesktopSize status =
            // Prohibited (1) so the viewer knows why the resolution did not change.
            if encoder.supports_extended_desktop_size {
                send_desktop_size_prohibited(stream, desktop_size).await?;
            }
        }
        ClientMessage::QemuAudioEnable { .. } | ClientMessage::QemuAudioSetFormat { .. } => {}
    }
    Ok(())
}

/// Reads and decodes a single RFB [`ClientMessage`] from `stream`.
#[allow(clippy::too_many_lines)]
async fn read_client_message(
    stream: &mut BufferedStream,
    msg_type: u8,
    extended_mouse_buttons: bool,
) -> Result<ClientMessage, ServerError> {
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
        // PointerEvent (5): 5 bytes (+1 only when ExtendedMouseButtons was negotiated)
        5 => {
            let mut rest = [0u8; 5];
            stream.read_exact(&mut rest).await?;
            raw.extend_from_slice(&rest);
            if extended_mouse_buttons && (rest[0] & pointer_buttons::EXTENDED_FLAG) != 0 {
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
        // UltraVNC FileTransfer (7): op(1) + param(1) + pad(1) + size(4) + len(4) + payload
        7 => {
            let mut hdr = [0u8; 11];
            stream.read_exact(&mut hdr).await?;
            raw.extend_from_slice(&hdr);
            let len = usize::try_from(u32::from_be_bytes([hdr[7], hdr[8], hdr[9], hdr[10]]))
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
    let decoded = ClientMessage::decode_with_extended_pointer(&mut slice, extended_mouse_buttons)?;
    // Touch PixelFormat to keep import tidy.
    let _ = PixelFormat::WIRE_LEN;
    Ok(decoded)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{NoopInputInjector, ScreenCapturer, StaticApprover, SyntheticCapturer};
    use std::time::Duration;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[test]
    fn viewer_clipboard_keeps_turkish_text_and_respects_limits() -> Result<(), RfbError> {
        let action = |message| match message {
            Some(ServerMessage::ExtendedCutText(payload)) => decode_ext_clipboard(&payload),
            other => Err(RfbError::ProtocolViolation(format!("{other:?}"))),
        };
        let provided = |text: &str| ExtendedClipboardAction::ProvideText(text.to_owned());

        let mut clipboard = ViewerClipboard::default();
        assert_eq!(
            clipboard.offer("ç\r\nğ")?,
            ServerMessage::ServerCutText(b"\xE7\n?".to_vec()),
            "a viewer without the extension gets Latin-1"
        );
        assert!(clipboard.announce().is_some());
        assert!(clipboard.announce().is_none());
        assert_eq!(action(Some(clipboard.offer("ğ\nİ")?))?, provided("ğ\r\nİ"));

        // Longer than the viewer wants unasked: only announced, then sent on request.
        clipboard.receive(&encode_ext_caps(4))?;
        assert!(matches!(
            action(Some(clipboard.offer("uzun metin")?))?,
            ExtendedClipboardAction::Notify { .. }
        ));
        let (_, reply) = clipboard.receive(&encode_ext_request_text())?;
        assert_eq!(action(reply)?, provided("uzun metin"));

        let (_, reply) = clipboard.receive(&encode_ext_notify_text())?;
        assert!(matches!(
            action(reply)?,
            ExtendedClipboardAction::Request { .. }
        ));
        let (text, reply) = clipboard.receive(&encode_ext_provide_text("şifre")?)?;
        assert_eq!((text.as_deref(), reply), (Some("şifre"), None));
        assert!(clipboard.receive(&[1, 2]).is_err());
        Ok(())
    }

    #[tokio::test]
    async fn resumed_source_skipped_damage_and_resize() -> Result<(), Box<dyn std::error::Error>> {
        let auth = AuthConfig {
            allow_none: true,
            enable_vencrypt_tls: false,
            ..AuthConfig::default()
        };
        let (frames, frame_rx) = watch::channel(None);
        let (server, mut peer) = tokio::io::duplex(4096);
        let (ready, authenticated) = tokio::sync::oneshot::channel();
        let ctx = ConnectionContext {
            connection_id: 1,
            peer_addr: None,
            desktop_name: "test".into(),
            identity: Arc::new(ServerIdentity::generate(&auth.tls_subject_alt_names, 1024)?),
            auth: Arc::new(auth),
            approver: Arc::new(StaticApprover::allow()),
            input: Arc::new(InputHub::new(Box::new(NoopInputInjector))),
            host_clipboard: None,
            frame_rx,
            cursor_rx: watch::channel(None).1,
            sideband_tx: broadcast::channel(1).0,
            disconnect_others_on_non_shared: false,
            server_cancel: CancellationToken::new(),
            handshake_timeouts: HandshakeTimeouts::default(),
            auth_limiter: Arc::new(AuthRateLimiter::new(
                crate::limits::AuthRateLimiterConfig::default(),
            )),
            pending_guard: None,
        };
        let task = tokio::spawn(run_server_connection(
            BoxedStream::new(server, "test"),
            ctx,
            move |_, _| {
                let _ = ready.send(());
                Ok(())
            },
        ));
        tokio::time::timeout(Duration::from_secs(3), async {
            peer.write_all(b"RFB 003.008\n\x01\x01").await?;
            let mut handshake = [0; 18];
            peer.read_exact(&mut handshake).await?;
            authenticated.await?;
            let mut source = SyntheticCapturer::new(128, 1);
            frames.send(Some((
                1,
                Arc::new(source.capture_frame(true)?.ok_or("first")?),
            )))?;
            let mut init = [0; 28];
            peer.read_exact(&mut init).await?;
            assert_eq!(&init[..4], &[0, 128, 0, 1]);
            // Fence (-312) and ContinuousUpdates (-313) support is announced once, as messages.
            for _ in 0..2 {
                peer.write_all(&[2, 0, 0, 2, 255, 255, 254, 200, 255, 255, 254, 199])
                    .await?;
            }
            let mut announced = [0; 11];
            peer.read_exact(&mut announced).await?;
            assert_eq!(announced, [248, 0, 0, 0, 0x80, 0, 0, 0, 1, 0, 150]);
            // Raw and DesktopSize (-223).
            peer.write_all(&[2, 0, 0, 2, 0, 0, 0, 0, 255, 255, 255, 33])
                .await?;
            let request = [3, 1, 0, 0, 0, 0, 0, 128, 0, 1];
            peer.write_all(&request).await?;
            let mut update = [0; 16 + 128 * 4];
            peer.read_exact(&mut update).await?;
            // Two different tiles change while this viewer isn't requesting updates.
            for (seq, x) in [(2, 0), (3, 64)] {
                source.paint_rect(Rect::new(x, 0, 1, 1), [9, 8, 7, 255]);
                let frame = source.capture_frame(false)?.ok_or("delta")?;
                frames.send(Some((seq, Arc::new(frame))))?;
            }
            peer.write_all(&request).await?;
            peer.read_exact(&mut update).await?;
            assert_eq!(&update[16..19], &[9, 8, 7]);
            assert_eq!(&update[272..275], &[9, 8, 7]);
            let resized = SyntheticCapturer::new(2, 1)
                .capture_frame(true)?
                .ok_or("resize")?;
            frames.send(Some((4, Arc::new(resized))))?;
            peer.write_all(&request).await?;
            peer.read_exact(&mut update[..16]).await?;
            assert_eq!(&update[8..16], &[0, 2, 0, 1, 255, 255, 255, 33]);
            peer.write_all(&[3, 1, 0, 0, 0, 0, 0, 2, 0, 1]).await?;
            peer.read_exact(&mut update[..24]).await?;
            assert_eq!(&update[8..16], &[0, 2, 0, 1, 0, 0, 0, 0]);
            drop(peer);
            task.await??;
            Ok::<_, Box<dyn std::error::Error>>(())
        })
        .await?
    }
}
