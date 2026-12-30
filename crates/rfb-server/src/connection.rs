//! Per-client RFB 3.3 / 3.7 / 3.8 server connection engine (`SConnection` / `SProto`).

mod damage;
mod outbox;

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;
use std::time::{Duration, Instant};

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
    ClientInit, ClientMessage, EncodingId, PseudoEncoding, Rect, RectHeader, RfbError, Screen,
    ServerInit, ServerMessage, TextChatPayload, XvpCode, extended_clipboard_flags, fence_flags,
    pointer_buttons,
};
use rfb_transport::{BoxedStream, BufferedStream};
use tokio::io::{AsyncReadExt, BufReader, ReadHalf};
use tokio::sync::{broadcast, watch};
use tokio_util::sync::CancellationToken;

use crate::auth::{AuthConfig, ServerIdentity, perform_server_handshake};
use crate::capture::{CapturedCursor, CapturedFrame};
use crate::encoder::{ClientEncoderState, Motion, VideoEncoding};
use crate::error::ServerError;
use crate::file_transfer::{ServerFileTransfer, SharedFiles};
use crate::geometry::bounds;
use crate::input::hub::{InputHub, ViewerInput};
use crate::limits::{AuthRateLimiter, ClientKey, HandshakeTimeouts, PendingHandshakeGuard};
use crate::rbac::{
    ApprovalRequest, AuthenticatedPrincipal, ConnectionApprover, Role, apply_approval,
};
use damage::Damage;
use outbox::Outbox;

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
    /// The connection to a waiting viewer could not be opened.
    ReverseFailed {
        /// Address that was entered.
        target: String,
        /// What went wrong.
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
    /// Remote peer address.
    pub peer_addr: SocketAddr,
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
    /// Disconnects a viewer that does nothing for this long. Viewers that may only watch stay.
    pub idle_timeout: Option<Duration>,
    /// Which files the viewer can transfer.
    pub files: SharedFiles,
    /// Whether videos are sent as H.264.
    pub video: VideoEncoding,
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
    tokio::time::timeout(Duration::from_secs(12), rx.wait_for(Option::is_some))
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

    // 1. Interactive / policy `AllowConnection` approval before `ServerInit`.
    let approval_req = ApprovalRequest {
        connection_id: ctx.connection_id,
        peer_display: ctx.peer_addr.to_string(),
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
    let sideband_rx = ctx.sideband_tx.subscribe();
    let (_, initial_frame) = current_frame(&mut ctx.frame_rx).await?;
    let native_pf = initial_frame.order.native_rfb_format();
    let server_init = ServerInit {
        framebuffer_width: initial_frame.width,
        framebuffer_height: initial_frame.height,
        pixel_format: native_pf,
        desktop_name: ctx.desktop_name.clone(),
    };
    let mut hello = Vec::new();
    server_init.encode(&mut hello)?;
    stream.write_and_flush(&hello).await?;

    // 4. Main `SProto` per-client loop. Reading, writing and everything else take turns in this
    //    task, so a viewer that receives slowly can still use the keyboard and mouse.
    let (reader, writer) = tokio::io::split(stream.into_inner_flushed().await?);
    let (outbox, write) = outbox::channel(writer);
    let (messages_tx, messages) = tokio::sync::mpsc::channel(1);
    let extended_buttons = Arc::new(AtomicBool::new(false));
    let read = read_messages(
        MessageReader(BufReader::with_capacity(READ_BUFFER, reader)),
        messages_tx,
        Arc::clone(&extended_buttons),
    );
    let desktop_size = (initial_frame.width, initial_frame.height);
    let mut principal = principal;
    let shared_folder = match &ctx.files {
        SharedFiles::All => None,
        SharedFiles::Folder(folder) => Some(folder.clone()),
        SharedFiles::Off => {
            principal.permissions.file_transfer = false;
            None
        }
    };
    let session = ViewerSession {
        // Releases the keys and buttons this viewer holds, however the connection ends.
        input: ctx.input.viewer(ctx.connection_id),
        encoder: Some(Box::new(
            ClientEncoderState::new(native_pf).with_video(ctx.video),
        )),
        file_transfer: ServerFileTransfer::new(ctx.connection_id, shared_folder),
        ctx,
        principal,
        outbox,
        messages,
        sideband: sideband_rx,
        extended_buttons,
        job: None,
        wants_cursor: false,
        last_cursor_sent: None,
        clipboard: ViewerClipboard::default(),
        late_clipboard: None,
        desktop_size,
        screens: Arc::default(),
        idle_since: Instant::now(),
        damage: Damage::new(desktop_size.0, desktop_size.1),
        motion: Motion::default(),
        last_sequence: None,
        request: None,
        continuous_area: None,
    };
    drop(initial_frame);

    let mut write = std::pin::pin!(write);
    let result = tokio::select! {
        result = session.run() => result,
        result = &mut write => result.map_err(Into::into),
        () = async {
            read.await;
            std::future::pending::<()>().await;
        } => Ok(()),
    };
    match result {
        Ok(()) | Err(ServerError::Idle) => {
            let _ = tokio::time::timeout(CLOSE_TIMEOUT, write).await;
            result
        }
        Err(err) if is_disconnect(&err) => Ok(()),
        Err(err) => Err(err),
    }
}

/// Size of the buffer for data from the viewer.
const READ_BUFFER: usize = 16 * 1024;
/// Time for writing what is left when the server ends a connection.
const CLOSE_TIMEOUT: Duration = Duration::from_secs(2);
/// Nothing that causes more replies is accepted while this much is waiting to be written.
const MAX_QUEUED_MESSAGES: usize = 1024 * 1024;
/// File downloads and screen updates share the connection, so only a little is queued at once.
const MAX_QUEUED_DOWNLOAD: usize = 64 * 1024;

fn is_disconnect(err: &ServerError) -> bool {
    matches!(
        err,
        ServerError::Io(err) | ServerError::Rfb(RfbError::Io(err))
            if matches!(
                err.kind(),
                std::io::ErrorKind::UnexpectedEof
                    | std::io::ErrorKind::ConnectionReset
                    | std::io::ErrorKind::BrokenPipe
            )
    )
}

type EncodeOutput = (Box<ClientEncoderState>, Vec<u8>, Result<usize, RfbError>);

/// An update that is being compressed on another thread.
struct EncodeJob {
    task: tokio::task::JoinHandle<EncodeOutput>,
    /// The request it answers.
    request: Option<Rect>,
    /// Sequence number of the cursor shape it contains.
    cursor: Option<u64>,
}

/// State of one viewer after the handshake.
struct ViewerSession {
    ctx: ConnectionContext,
    principal: AuthenticatedPrincipal,
    input: ViewerInput,
    outbox: Outbox,
    messages: tokio::sync::mpsc::Receiver<Result<ClientMessage, ServerError>>,
    sideband: broadcast::Receiver<SidebandEvent>,
    /// The viewer may send `PointerEvent`s with a second button byte.
    extended_buttons: Arc<AtomicBool>,
    /// `None` while `job` uses it.
    encoder: Option<Box<ClientEncoderState>>,
    job: Option<EncodeJob>,
    wants_cursor: bool,
    last_cursor_sent: Option<u64>,
    clipboard: ViewerClipboard,
    /// Clipboard text waiting for a slow connection.
    late_clipboard: Option<String>,
    file_transfer: ServerFileTransfer,
    desktop_size: (u16, u16),
    /// Places of the monitors the viewer knows about.
    screens: Arc<[Rect]>,
    /// When the viewer last did something.
    idle_since: Instant,
    damage: Damage,
    motion: Motion,
    /// Sequence number of the last frame added to `damage`.
    last_sequence: Option<u64>,
    /// Area of the unanswered `FramebufferUpdateRequest`.
    request: Option<Rect>,
    /// Area of `ContinuousUpdates` while they are enabled.
    continuous_area: Option<Rect>,
}

impl ViewerSession {
    /// Runs until the viewer disconnects or has to go. Never waits for data to be written.
    async fn run(mut self) -> Result<(), ServerError> {
        let permissions = self.principal.permissions;
        let sees_screen = permissions.view_screen;
        let idle_timeout = self
            .ctx
            .idle_timeout
            .filter(|_| permissions.keyevents || permissions.pointerevents);
        loop {
            if sees_screen {
                self.start_update()?;
            }
            let queued = self.outbox.message_bytes();
            if queued < MAX_QUEUED_MESSAGES
                && let Some(text) = self.late_clipboard.take()
            {
                self.offer_clipboard(&text)?;
            }
            let downloading = self.principal.permissions.file_transfer
                && self.file_transfer.has_active_download()
                && queued < MAX_QUEUED_DOWNLOAD;
            if downloading && let Some(chunk) = self.file_transfer.next_download_message() {
                self.idle_since = Instant::now();
                self.outbox.send(&chunk)?;
            }
            // Otherwise more of the video may follow as soon as it can be sent.
            let can_send = !self.outbox.has_update()
                && (self.request.is_some() || self.continuous_area.is_some());
            let encoder = self.encoder.as_ref().filter(|_| can_send);
            let sharpen_at = encoder.and_then(|encoder| encoder.sharpen_at());

            tokio::select! {
                biased;
                () = self.ctx.server_cancel.cancelled() => return Ok(()),
                () = wait_until(idle_timeout.map(|timeout| self.idle_since + timeout)) => {
                    return Err(ServerError::Idle);
                }
                event = self.sideband.recv() => {
                    if let Ok(event) = event && !self.handle_sideband(event)? {
                        return Ok(());
                    }
                }
                output = job_output(&mut self.job) => self.finish_update(output)?,
                () = wait_until(sharpen_at) => {
                    if let Some(area) = self.encoder.as_mut().and_then(|encoder| encoder.sharpen()) {
                        self.motion.clear();
                        self.damage.add(&[area]);
                    }
                }
                () = self.outbox.written() => {}
                changed = self.ctx.frame_rx.changed(), if sees_screen => {
                    if changed.is_err() {
                        return Ok(());
                    }
                    self.observe_frame();
                }
                changed = self.ctx.cursor_rx.changed(), if sees_screen && self.wants_cursor => {
                    if changed.is_err() {
                        return Ok(());
                    }
                }
                message = self.messages.recv(), if queued < MAX_QUEUED_MESSAGES => {
                    match message {
                        Some(message) => self.handle_message(message?).await?,
                        None => return Ok(()),
                    }
                }
                () = tokio::task::yield_now(), if downloading => {}
            }
        }
    }

    /// Notes what a new frame changes and returns the latest one.
    fn observe_frame(&mut self) -> Option<Arc<CapturedFrame>> {
        let (sequence, frame) = self.ctx.frame_rx.borrow_and_update().clone()?;
        if self.last_sequence != Some(sequence) {
            // A watch channel skips frames if this task is busy for too long.
            let follows = self.last_sequence == Some(sequence.wrapping_sub(1));
            self.damage.add_frame(&frame, follows);
            self.motion.add_frame(Instant::now(), &frame);
            self.last_sequence = Some(sequence);
        }
        Some(frame)
    }

    /// Starts compressing the next update if the viewer wants one, the previous one has left and
    /// there is something new.
    fn start_update(&mut self) -> Result<(), ServerError> {
        if self.outbox.has_update() || self.outbox.message_bytes() >= MAX_QUEUED_MESSAGES {
            return Ok(());
        }
        let Some(area) = self.request.or(self.continuous_area) else {
            return Ok(());
        };
        if self.encoder.is_none() {
            return Ok(());
        }
        let Some(frame) = self.observe_frame() else {
            return Ok(());
        };
        let Some(mut encoder) = self.encoder.take() else {
            return Ok(());
        };

        let size = (frame.width, frame.height);
        if size == self.desktop_size {
            if encoder.supports_extended_desktop_size && frame.screens != self.screens {
                self.encoder = Some(encoder);
                self.outbox
                    .send_update(extended_desktop_size((0, 0), size, &frame.screens));
                self.screens = Arc::clone(&frame.screens);
                return Ok(());
            }
        } else {
            let resize = resize_message(&encoder, size, &frame.screens);
            self.encoder = Some(encoder);
            self.outbox.send_update(resize?);
            self.desktop_size = size;
            self.screens = Arc::clone(&frame.screens);
            // The viewer asks again for the new size. Continuous updates go on for all of it.
            self.request = None;
            if self.continuous_area.is_some() {
                self.continuous_area = Some(Rect::new(0, 0, size.0, size.1));
            }
            return Ok(());
        }

        let cursor = if self.wants_cursor {
            self.ctx
                .cursor_rx
                .borrow_and_update()
                .clone()
                .filter(|(sequence, _)| self.last_cursor_sent != Some(*sequence))
        } else {
            None
        };
        let screen = Rect::new(0, 0, size.0, size.1);
        let moving = self.motion.area(Instant::now());
        encoder.set_video_area(bounds(area, screen) == area, moving);
        let (moves, dirty) = self.damage.take(area);
        if moves.is_empty() && dirty.is_empty() && cursor.is_none() && !encoder.has_announcements()
        {
            self.encoder = Some(encoder);
            return Ok(());
        }

        let desktop_name = self.ctx.desktop_name.clone();
        let mut out = self.outbox.update_buffer();
        self.job = Some(EncodeJob {
            request: self.request.take(),
            cursor: cursor.as_ref().map(|(sequence, _)| *sequence),
            task: tokio::task::spawn_blocking(move || {
                let cursor = cursor.as_ref().map(|(_, cursor)| cursor.as_ref());
                let name = Some(desktop_name.as_str());
                let result = encoder.encode_update(&frame, &moves, &dirty, name, cursor, &mut out);
                (encoder, out, result)
            }),
        });
        Ok(())
    }

    fn finish_update(
        &mut self,
        output: Result<EncodeOutput, tokio::task::JoinError>,
    ) -> Result<(), ServerError> {
        let job = self.job.take();
        let (encoder, data, result) =
            output.map_err(|err| ServerError::Capture(format!("update not encoded: {err}")))?;
        // Set before the announcement is written, so that no event is read the old way.
        if encoder.extended_mouse_buttons_active() {
            self.extended_buttons.store(true, Ordering::Relaxed);
        }
        self.encoder = Some(encoder);
        let count = result?;
        if let Some(job) = job {
            self.last_cursor_sent = job.cursor.or(self.last_cursor_sent);
            if count == 0 {
                // An empty update is not sent, so the viewer's request stays open.
                self.request = self.request.or(job.request);
            }
        }
        if count > 0 {
            self.outbox.send_update(data);
        }
        Ok(())
    }

    /// Returns the encoder after a running update was queued. Everything that changes what
    /// updates look like, or that viewers use to tell old from new ones, has to wait for that.
    async fn idle_encoder(&mut self) -> Result<&mut ClientEncoderState, ServerError> {
        if self.job.is_some() {
            let output = job_output(&mut self.job).await;
            self.finish_update(output)?;
        }
        self.encoder
            .as_deref_mut()
            .ok_or_else(|| ServerError::Capture("encoder missing".to_owned()))
    }

    /// Handles an event from the host or another viewer. Returns `false` if this viewer has to
    /// leave.
    fn handle_sideband(&mut self, event: SidebandEvent) -> Result<bool, ServerError> {
        let id = self.ctx.connection_id;
        match event {
            SidebandEvent::ExclusiveTakeover {
                owner_id,
                owner_role,
            } if owner_id != id
                && exclusive_takeover_disconnects(owner_role, self.principal.role) =>
            {
                tracing::info!(target: "RfbServer", conn_id = id, owner_id, "Disconnected due to exclusive non-shared viewer");
                return Ok(false);
            }
            SidebandEvent::Clipboard { origin_id, text }
                if origin_id != id && self.principal.permissions.clipboard =>
            {
                self.late_clipboard = Some(text);
            }
            SidebandEvent::Chat { origin_id, payload }
                if origin_id != id
                    && self.principal.permissions.chat
                    && self.outbox.message_bytes() < MAX_QUEUED_MESSAGES =>
            {
                self.outbox.send(&ServerMessage::TextChat(payload))?;
            }
            _ => {}
        }
        Ok(true)
    }

    fn offer_clipboard(&mut self, text: &str) -> Result<(), ServerError> {
        match self.clipboard.offer(text) {
            Ok(message) => self.outbox.send(&message)?,
            // Too long. Losing one copied text must not end the session.
            Err(err) => {
                tracing::debug!(target: "RfbServer", %err, "Clipboard text not sent");
            }
        }
        Ok(())
    }

    #[allow(clippy::too_many_lines)]
    async fn handle_message(&mut self, msg: ClientMessage) -> Result<(), ServerError> {
        let permissions = self.principal.permissions;
        if is_activity(&msg) {
            self.idle_since = Instant::now();
        }
        match msg {
            ClientMessage::SetPixelFormat(pf) => {
                self.idle_encoder().await?.pixel_format = pf;
            }
            ClientMessage::SetEncodings(list) => {
                let mut reply = Vec::new();
                let encoder = self.idle_encoder().await?;
                encoder.apply_set_encodings(&list);
                encoder.announce_extensions(&mut reply)?;
                let wants_cursor = encoder.supports_cursor_with_alpha || encoder.supports_cursor;
                let extended_clipboard = encoder.supports_extended_clipboard;
                let file_transfer = encoder.supports_file_transfer;
                self.wants_cursor = wants_cursor;
                if extended_clipboard
                    && permissions.clipboard
                    && let Some(message) = self.clipboard.announce()
                {
                    message.encode(&mut reply)?;
                }
                if file_transfer
                    && permissions.file_transfer
                    && let Some(message) = self.file_transfer.announce(true)
                {
                    message.encode(&mut reply)?;
                }
                if !reply.is_empty() {
                    self.outbox.send_bytes(reply);
                }
            }
            ClientMessage::FramebufferUpdateRequest { incremental, rect } => {
                if !incremental {
                    self.damage.add(&[rect]);
                }
                // Continuous updates send this anyway. An open request would be answered after
                // the message that confirms their end, when the viewer expects new settings.
                if self
                    .continuous_area
                    .is_some_and(|area| incremental || bounds(area, rect) == area)
                {
                    return Ok(());
                }
                self.request = Some(match self.request {
                    Some(open) => bounds(open, rect),
                    None => rect,
                });
            }
            ClientMessage::KeyEvent { down, key } => {
                if permissions.keyevents {
                    report_input(self.input.key(down, key, None));
                }
            }
            ClientMessage::QemuExtendedKeyEvent {
                down,
                keysym,
                keycode,
            } => {
                if permissions.keyevents {
                    report_input(self.input.key(down, keysym, Some(keycode)));
                }
            }
            ClientMessage::PointerEvent { button_mask, x, y } => {
                self.inject_pointer((button_mask, 0), (x, y));
            }
            ClientMessage::ExtendedPointerEvent {
                button_mask,
                extended_buttons,
                x,
                y,
            } => {
                self.inject_pointer((button_mask, extended_buttons), (x, y));
            }
            ClientMessage::ClientCutText(bytes) => {
                if permissions.clipboard {
                    share_clipboard(&self.ctx, decode_legacy_cut_text(&bytes, false));
                }
            }
            ClientMessage::ExtendedCutText(payload) => {
                if permissions.clipboard {
                    match self.clipboard.receive(&payload) {
                        Ok((text, reply)) => {
                            if let Some(text) = text {
                                share_clipboard(&self.ctx, text);
                            }
                            if let Some(reply) = reply {
                                self.outbox.send(&reply)?;
                            }
                        }
                        Err(err) => {
                            tracing::debug!(target: "RfbServer", %err, "Ignored a clipboard message");
                        }
                    }
                }
            }
            ClientMessage::TextChat(payload) => {
                if permissions.chat {
                    let _ = self.ctx.sideband_tx.send(SidebandEvent::Chat {
                        origin_id: self.ctx.connection_id,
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
                if permissions.file_transfer {
                    for reply in self.file_transfer.handle_message(op, param, size, &payload) {
                        self.outbox.send(&reply)?;
                    }
                }
            }
            ClientMessage::EnableContinuousUpdates { enable, rect } => {
                // No update may follow the message that confirms their end.
                self.idle_encoder().await?;
                self.continuous_area = enable.then_some(rect);
                if !enable {
                    self.outbox.send(&ServerMessage::EndOfContinuousUpdates)?;
                }
            }
            ClientMessage::ClientFence { flags, payload } => {
                if (flags & fence_flags::REQUEST) != 0 {
                    self.idle_encoder().await?;
                    let flags = flags & (fence_flags::BLOCK_BEFORE | fence_flags::BLOCK_AFTER);
                    self.outbox
                        .send(&ServerMessage::ServerFence { flags, payload })?;
                }
            }
            ClientMessage::Xvp { code, .. } => {
                // Host power actions are not implemented; never claim success.
                tracing::debug!(
                    target: "RfbServer",
                    conn_id = self.ctx.connection_id,
                    ?code,
                    "Rejecting unsupported XVP power request"
                );
                self.outbox.send(&ServerMessage::Xvp {
                    version: 1,
                    code: XvpCode::Fail,
                })?;
            }
            ClientMessage::SetDesktopSize { .. } => {
                // The host's display is not resized. Reply that this client's change (1) is
                // administratively prohibited (1), so the viewer knows why nothing happened.
                if self.idle_encoder().await?.supports_extended_desktop_size {
                    let reply = extended_desktop_size((1, 1), self.desktop_size, &self.screens);
                    self.outbox.send_bytes(reply);
                }
            }
            ClientMessage::QemuAudioEnable { .. } | ClientMessage::QemuAudioSetFormat { .. } => {}
        }
        Ok(())
    }

    fn inject_pointer(&self, (button_mask, ext_buttons): (u8, u8), (x, y): (u16, u16)) {
        if !self.principal.permissions.pointerevents {
            return;
        }
        let area = self.ctx.frame_rx.borrow().as_ref().map(|(_, f)| f.area());
        if let Some(area) = area {
            report_input(self.input.pointer(button_mask, ext_buttons, x, y, area));
        }
    }
}

/// Waits for the running job, or forever without one.
async fn job_output(job: &mut Option<EncodeJob>) -> Result<EncodeOutput, tokio::task::JoinError> {
    match job {
        Some(job) => (&mut job.task).await,
        None => std::future::pending().await,
    }
}

/// Finishes when nothing happened for `timeout` since `start`, or never without a timeout.
async fn wait_until(time: Option<Instant>) {
    match time {
        Some(time) => tokio::time::sleep_until(time.into()).await,
        None => std::future::pending().await,
    }
}

/// Whether a person caused this message. Viewers send the others on their own.
const fn is_activity(msg: &ClientMessage) -> bool {
    matches!(
        msg,
        ClientMessage::KeyEvent { .. }
            | ClientMessage::QemuExtendedKeyEvent { .. }
            | ClientMessage::PointerEvent { .. }
            | ClientMessage::ExtendedPointerEvent { .. }
            | ClientMessage::ClientCutText(_)
            | ClientMessage::ExtendedCutText(_)
            | ClientMessage::TextChat(_)
            | ClientMessage::FileTransfer { .. }
    )
}

/// Tells the viewer about a new screen size, in the way it understands.
fn resize_message(
    encoder: &ClientEncoderState,
    (width, height): (u16, u16),
    screens: &[Rect],
) -> Result<Vec<u8>, ServerError> {
    if encoder.supports_extended_desktop_size {
        return Ok(extended_desktop_size((0, 0), (width, height), screens));
    }
    if !encoder.supports_desktop_size {
        return Err(ServerError::Capture(
            "display size changed; reconnect the viewer".into(),
        ));
    }
    let mut out = vec![0, 0, 0, 1];
    RectHeader {
        rect: Rect::new(0, 0, width, height),
        encoding: EncodingId::Pseudo(PseudoEncoding::DesktopSize),
    }
    .encode(&mut out);
    Ok(out)
}

/// A `FramebufferUpdate` with only an `ExtendedDesktopSize (-308)` rectangle. Without `screens`
/// there is one, as large as the desktop.
fn extended_desktop_size(
    (reason, status): (u16, u16),
    (width, height): (u16, u16),
    screens: &[Rect],
) -> Vec<u8> {
    let whole = [Rect::new(0, 0, width, height)];
    let screens = if screens.is_empty() { &whole } else { screens };
    // More monitors than viewers accept are left out; their part of the desktop stays visible.
    let count = u8::try_from(screens.len().min(MAX_EXTENDED_DESKTOP_SCREENS)).unwrap_or(u8::MAX);
    let mut out = vec![0, 0, 0, 1];
    RectHeader {
        rect: Rect::new(reason, status, width, height),
        encoding: EncodingId::Pseudo(PseudoEncoding::ExtendedDesktopSize),
    }
    .encode(&mut out);
    out.extend_from_slice(&[count, 0, 0, 0]);
    for (id, screen) in (0..u32::from(count)).zip(screens) {
        Screen {
            id,
            x: screen.x,
            y: screen.y,
            width: screen.width,
            height: screen.height,
            flags: 0,
        }
        .encode(&mut out);
    }
    out
}

// Individual OS events can fail transiently, e.g. when a protected window gains
// focus. Only a backend losing the session should cancel the entire connection.
fn report_input(result: Result<(), ServerError>) {
    if let Err(err) = result {
        tracing::debug!(%err, "Input event was not delivered");
    }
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

type ViewerReader = BufReader<ReadHalf<BoxedStream>>;

/// Reads messages from the viewer until it disconnects or sends something invalid.
async fn read_messages(
    mut stream: MessageReader,
    messages: tokio::sync::mpsc::Sender<Result<ClientMessage, ServerError>>,
    extended_buttons: Arc<AtomicBool>,
) {
    loop {
        let message = match stream.read_u8().await {
            Ok(kind) => {
                let extended = extended_buttons.load(Ordering::Relaxed);
                read_client_message(&mut stream, kind, extended).await
            }
            Err(err) => Err(err.into()),
        };
        let failed = message.is_err();
        if messages.send(message).await.is_err() || failed {
            return;
        }
    }
}

struct MessageReader(ViewerReader);

impl MessageReader {
    async fn read_exact(&mut self, buf: &mut [u8]) -> Result<(), RfbError> {
        self.0.read_exact(buf).await?;
        Ok(())
    }

    async fn read_u8(&mut self) -> Result<u8, RfbError> {
        Ok(self.0.read_u8().await?)
    }

    /// Reads `len` bytes unless that is more than `limit`.
    async fn read_vec_bounded(
        &mut self,
        len: usize,
        limit: usize,
        context: &'static str,
    ) -> Result<Vec<u8>, RfbError> {
        if len > limit {
            return Err(RfbError::LimitExceeded {
                context,
                actual: len,
                limit,
            });
        }
        let mut buf = vec![0; len];
        self.read_exact(&mut buf).await?;
        Ok(buf)
    }
}

/// Reads and decodes a single RFB [`ClientMessage`] from `stream`.
#[allow(clippy::too_many_lines)]
async fn read_client_message(
    stream: &mut MessageReader,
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
    Ok(decoded)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{NoopInputInjector, ScreenCapturer, StaticApprover, SyntheticCapturer};
    use tokio::io::AsyncWriteExt;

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

    type TestResult = Result<(), Box<dyn std::error::Error>>;
    type Session = tokio::task::JoinHandle<Result<(), ServerError>>;

    /// Starts a session without encryption. The peer still has to do its part of the handshake.
    fn start_session(
        frame_rx: watch::Receiver<Option<FrameUpdate>>,
        injector: Box<dyn crate::InputInjector>,
    ) -> Result<
        (
            tokio::io::DuplexStream,
            tokio::sync::oneshot::Receiver<()>,
            Session,
        ),
        ServerError,
    > {
        let auth = AuthConfig {
            allow_none: true,
            enable_vencrypt_tls: false,
            ..AuthConfig::default()
        };
        let (server, peer) = tokio::io::duplex(4096);
        let (ready, authenticated) = tokio::sync::oneshot::channel();
        let ctx = ConnectionContext {
            connection_id: 1,
            peer_addr: ([127, 0, 0, 1], 1).into(),
            desktop_name: "test".into(),
            identity: Arc::new(ServerIdentity::generate(&auth.tls_subject_alt_names, 1024)?),
            auth: Arc::new(auth),
            approver: Arc::new(StaticApprover::allow()),
            input: Arc::new(InputHub::new(injector)),
            host_clipboard: None,
            frame_rx,
            cursor_rx: watch::channel(None).1,
            sideband_tx: broadcast::channel(1).0,
            disconnect_others_on_non_shared: false,
            server_cancel: CancellationToken::new(),
            handshake_timeouts: HandshakeTimeouts::default(),
            idle_timeout: None,
            files: SharedFiles::All,
            video: VideoEncoding::Off,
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
        Ok((peer, authenticated, task))
    }

    const ANY_TIME: Duration = Duration::from_secs(5);

    #[tokio::test]
    async fn slow_viewers_can_still_use_the_keyboard() -> TestResult {
        let mut source = SyntheticCapturer::new(512, 512);
        let first = source.capture_frame(true)?.ok_or("first")?;
        let (_frames, frame_rx) = watch::channel(Some((1, Arc::new(first))));
        let injector = crate::RecordingInputInjector::new();
        let (mut peer, _, task) = start_session(frame_rx, Box::new(injector.clone()))?;
        tokio::time::timeout(ANY_TIME, async {
            peer.write_all(b"RFB 003.008\n\x01\x01").await?;
            peer.read_exact(&mut [0; 18 + 28]).await?;
            // 1 MiB of raw pixels does not fit the connection, and the viewer reads nothing.
            peer.write_all(&[3, 0, 0, 0, 0, 0, 2, 0, 2, 0]).await?;
            tokio::time::sleep(Duration::from_millis(100)).await;
            peer.write_all(&[4, 1, 0, 0, 0, 0, 0, 97]).await?;
            while injector.snapshot().is_empty() {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            // The update still arrives complete.
            let mut update = vec![0; 16 + 512 * 512 * 4];
            peer.read_exact(&mut update).await?;
            assert_eq!(update[..4], [0, 0, 0, 1]);
            drop(peer);
            task.await??;
            Ok(())
        })
        .await?
    }

    #[tokio::test]
    async fn no_update_follows_the_end_of_continuous_updates() -> TestResult {
        const AREA: [u8; 8] = [0, 0, 0, 0, 0, 128, 0, 64];
        let mut source = SyntheticCapturer::new(128, 64);
        let first = source.capture_frame(true)?.ok_or("first")?;
        let (_frames, frame_rx) = watch::channel(Some((1, Arc::new(first))));
        let (mut peer, _, task) = start_session(frame_rx, Box::new(NoopInputInjector))?;
        tokio::time::timeout(ANY_TIME, async {
            peer.write_all(b"RFB 003.008\n\x01\x01").await?;
            peer.read_exact(&mut [0; 18 + 28]).await?;
            // The first update does not fit the connection. A full refresh waits behind it.
            peer.write_all(&[&[150, 1][..], &AREA].concat()).await?;
            peer.write_all(&[&[3, 0][..], &AREA].concat()).await?;
            tokio::time::sleep(Duration::from_millis(100)).await;
            peer.write_all(&[&[3, 0][..], &AREA, &[150, 0], &AREA].concat())
                .await?;
            tokio::time::sleep(Duration::from_millis(100)).await;
            peer.read_exact(&mut vec![0; 16 + 128 * 64 * 4]).await?;
            assert_eq!(peer.read_u8().await?, 150);
            let more = tokio::time::timeout(Duration::from_millis(200), peer.read_u8()).await;
            assert!(more.is_err(), "sent in the old pixel format: {more:?}");
            // The refresh is not lost.
            peer.write_all(&[&[3, 1][..], &AREA].concat()).await?;
            peer.read_exact(&mut vec![0; 16 + 128 * 64 * 4]).await?;
            drop(peer);
            task.await??;
            Ok(())
        })
        .await?
    }

    #[tokio::test]
    async fn updates_stay_inside_the_requested_area() -> TestResult {
        async fn rect(peer: &mut tokio::io::DuplexStream) -> Result<Rect, std::io::Error> {
            let mut head = [0; 16];
            peer.read_exact(&mut head).await?;
            assert_eq!(head[..4], [0, 0, 0, 1], "one rectangle");
            let side = |at: usize| u16::from_be_bytes([head[at], head[at + 1]]);
            let rect = Rect::new(side(4), side(6), side(8), side(10));
            peer.read_exact(&mut vec![0; rect.pixel_count() * 4])
                .await?;
            Ok(rect)
        }
        let mut source = SyntheticCapturer::new(200, 100);
        let first = source.capture_frame(true)?.ok_or("first")?;
        let (frames, frame_rx) = watch::channel(Some((1, Arc::new(first))));
        let (mut peer, _, task) = start_session(frame_rx, Box::new(NoopInputInjector))?;
        tokio::time::timeout(ANY_TIME, async {
            peer.write_all(b"RFB 003.008\n\x01\x01").await?;
            peer.read_exact(&mut [0; 18 + 28]).await?;
            // Request of 30x20 pixels at (10, 5), then the same as continuous updates.
            peer.write_all(&[3, 1, 0, 10, 0, 5, 0, 30, 0, 20]).await?;
            assert_eq!(rect(&mut peer).await?, Rect::new(10, 5, 30, 20));
            peer.write_all(&[150, 1, 0, 10, 0, 5, 0, 30, 0, 20]).await?;
            // First a change outside the area, then one that is partly inside.
            for (sequence, x) in [(2, 130), (3, 20)] {
                source.paint_rect(Rect::new(x, 8, 4, 4), [1, 2, 3, 255]);
                let frame = source.capture_frame(false)?.ok_or("change")?;
                frames.send(Some((sequence, Arc::new(frame))))?;
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            assert_eq!(rect(&mut peer).await?, Rect::new(10, 5, 30, 20));
            // Nothing got lost: a request for the right half returns all of it.
            peer.write_all(&[150, 0, 0, 0, 0, 0, 0, 0, 0, 0]).await?;
            assert_eq!(peer.read_u8().await?, 150);
            peer.write_all(&[3, 1, 0, 100, 0, 0, 0, 100, 0, 100])
                .await?;
            assert_eq!(rect(&mut peer).await?, Rect::new(100, 0, 100, 100));
            drop(peer);
            task.await??;
            Ok(())
        })
        .await?
    }

    #[tokio::test]
    async fn resumed_source_skipped_damage_and_resize() -> TestResult {
        let (frames, frame_rx) = watch::channel(None);
        let (mut peer, authenticated, task) = start_session(frame_rx, Box::new(NoopInputInjector))?;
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
