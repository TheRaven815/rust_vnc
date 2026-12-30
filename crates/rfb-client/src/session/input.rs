//! Input of the user on the way to the server.

use std::time::{Duration, Instant};

use bytes::BytesMut;
use rfb_core::{ClientMessage, QemuAudioSampleFormat, RfbError, Screen, text_to_keystrokes};
use rfb_decode::{QualityProfile, offer_video};
use rfb_transport::BufferedStream;

use super::{SessionInput, SessionRuntimeState, default_pseudo_encodings};
use crate::queue::QueueReceiver;

/// Longest time a cancelled session may use to release keys and buttons on the server.
pub(super) const RELEASE_TIMEOUT: Duration = Duration::from_millis(150);

/// Sends the key and button events that were queued before the session was cancelled.
/// Anything else that is still queued no longer matters.
pub(super) async fn send_queued_releases(
    pending: Option<SessionInput>,
    input_rx: &mut QueueReceiver<SessionInput>,
    state: &mut SessionRuntimeState,
    out_buf: &mut BytesMut,
    stream: &mut BufferedStream,
) -> Result<(), RfbError> {
    let mut next = pending;
    while let Some(input) = next.take().or_else(|| input_rx.try_recv().ok()) {
        match input {
            SessionInput::KeyEvent { down: false, .. }
            | SessionInput::ExtendedKeyEvent { down: false, .. } => {
                handle_non_pointer_input(input, state, out_buf, stream).await?;
            }
            SessionInput::PointerEvent {
                button_mask: 0,
                x,
                y,
            }
            | SessionInput::ExtendedPointerEvent {
                button_mask: 0,
                extended_buttons: 0,
                x,
                y,
            } if state.last_pointer_mask != (0, 0) && !state.view_only => {
                let x = x.min(state.fb_width.saturating_sub(1));
                let y = y.min(state.fb_height.saturating_sub(1));
                send_pointer_wire(0, 0, x, y, state, out_buf, stream).await?;
            }
            SessionInput::Disconnect => break,
            _ => {}
        }
    }
    Ok(())
}

/// Drains consecutive queued move-only `PointerEvent`s / `ExtendedPointerEvent`s that share
/// the already-active button mask so rapid mouse motion never builds up queue lag, while
/// preserving every click, release, scroll pulse, keyboard, and clipboard event at its exact
/// coordinates and in exact order.
pub(super) fn coalesce_pointer_moves(
    first: SessionInput,
    last_pointer_mask: (u8, u8),
    input_rx: &mut QueueReceiver<SessionInput>,
) -> (SessionInput, Option<SessionInput>) {
    const WHEEL_BITS: u8 = rfb_core::pointer_buttons::WHEEL_UP
        | rfb_core::pointer_buttons::WHEEL_DOWN
        | rfb_core::pointer_buttons::WHEEL_LEFT
        | rfb_core::pointer_buttons::WHEEL_RIGHT;

    let (button_mask, ext_buttons, mut x, mut y, is_extended) = match first {
        SessionInput::PointerEvent { button_mask, x, y } => (button_mask, 0u8, x, y, false),
        SessionInput::ExtendedPointerEvent {
            button_mask,
            extended_buttons,
            x,
            y,
        } => (button_mask, extended_buttons, x, y, true),
        other => return (other, None),
    };

    // Never coalesce a button state transition (click / release) or scroll pulse with later
    // drag moves — doing so would shift the click position to the later move's coordinates.
    if (button_mask, ext_buttons) != last_pointer_mask || (button_mask & WHEEL_BITS) != 0 {
        return (
            build_pointer_input(button_mask, ext_buttons, x, y, is_extended),
            None,
        );
    }

    loop {
        match input_rx.try_recv() {
            Ok(SessionInput::PointerEvent {
                button_mask: next_mask,
                x: nx,
                y: ny,
            }) if !is_extended && next_mask == button_mask => {
                x = nx;
                y = ny;
            }
            Ok(SessionInput::ExtendedPointerEvent {
                button_mask: next_mask,
                extended_buttons: next_ext,
                x: nx,
                y: ny,
            }) if next_mask == button_mask && next_ext == ext_buttons => {
                x = nx;
                y = ny;
            }
            Ok(other) => {
                let merged = build_pointer_input(button_mask, ext_buttons, x, y, is_extended);
                return (merged, Some(other));
            }
            Err(_) => {
                let merged = build_pointer_input(button_mask, ext_buttons, x, y, is_extended);
                return (merged, None);
            }
        }
    }
}

const fn build_pointer_input(
    button_mask: u8,
    ext_buttons: u8,
    x: u16,
    y: u16,
    is_extended: bool,
) -> SessionInput {
    if is_extended {
        SessionInput::ExtendedPointerEvent {
            button_mask,
            extended_buttons: ext_buttons,
            x,
            y,
        }
    } else {
        SessionInput::PointerEvent { button_mask, x, y }
    }
}

pub(super) async fn process_input_with_interval(
    input: SessionInput,
    state: &mut SessionRuntimeState,
    out_buf: &mut BytesMut,
    stream: &mut BufferedStream,
    pointer_sleep: std::pin::Pin<&mut tokio::time::Sleep>,
    pointer_timer_armed: &mut bool,
) -> Result<(), RfbError> {
    match input {
        SessionInput::PointerEvent { button_mask, x, y } => {
            handle_pointer_event_throttled(
                button_mask,
                0,
                x,
                y,
                state,
                out_buf,
                stream,
                pointer_sleep,
                pointer_timer_armed,
            )
            .await
        }
        SessionInput::ExtendedPointerEvent {
            button_mask,
            extended_buttons,
            x,
            y,
        } => {
            handle_pointer_event_throttled(
                button_mask,
                extended_buttons,
                x,
                y,
                state,
                out_buf,
                stream,
                pointer_sleep,
                pointer_timer_armed,
            )
            .await
        }
        other => {
            // Flush any deferred mouse position right before keyboard/click/clipboard commands
            // so the remote cursor is always up-to-date.
            if *pointer_timer_armed {
                *pointer_timer_armed = false;
                flush_deferred_pointer(state, out_buf, stream).await?;
            }
            handle_non_pointer_input(other, state, out_buf, stream).await
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn handle_pointer_event_throttled(
    button_mask: u8,
    ext_buttons: u8,
    x: u16,
    y: u16,
    state: &mut SessionRuntimeState,
    out_buf: &mut BytesMut,
    stream: &mut BufferedStream,
    pointer_sleep: std::pin::Pin<&mut tokio::time::Sleep>,
    pointer_timer_armed: &mut bool,
) -> Result<(), RfbError> {
    if state.view_only {
        return Ok(());
    }
    let clamped_x = x.min(state.fb_width.saturating_sub(1));
    let clamped_y = y.min(state.fb_height.saturating_sub(1));
    let mask_pair = (button_mask, ext_buttons);
    let is_move_only = mask_pair == state.last_pointer_mask;

    if is_move_only && !state.pointer_event_interval.is_zero() {
        let now = Instant::now();
        if let Some(last_sent) = state.last_pointer_move_sent {
            let elapsed = now.saturating_duration_since(last_sent);
            if elapsed < state.pointer_event_interval {
                state.deferred_move = Some((button_mask, ext_buttons, clamped_x, clamped_y));
                if !*pointer_timer_armed {
                    let remaining = state.pointer_event_interval.saturating_sub(elapsed);
                    pointer_sleep.reset(tokio::time::Instant::now() + remaining);
                    *pointer_timer_armed = true;
                }
                return Ok(());
            }
        }
    }

    // Immediate delivery for clicks, releases, scroll pulses, or moves past the interval.
    state.deferred_move = None;
    *pointer_timer_armed = false;
    send_pointer_wire(
        button_mask,
        ext_buttons,
        clamped_x,
        clamped_y,
        state,
        out_buf,
        stream,
    )
    .await
}

pub(super) async fn flush_deferred_pointer(
    state: &mut SessionRuntimeState,
    out_buf: &mut BytesMut,
    stream: &mut BufferedStream,
) -> Result<(), RfbError> {
    if let Some((mask, ext, x, y)) = state.deferred_move.take() {
        send_pointer_wire(mask, ext, x, y, state, out_buf, stream).await?;
    }
    Ok(())
}

async fn send_pointer_wire(
    button_mask: u8,
    ext_buttons: u8,
    x: u16,
    y: u16,
    state: &mut SessionRuntimeState,
    out_buf: &mut BytesMut,
    stream: &mut BufferedStream,
) -> Result<(), RfbError> {
    out_buf.clear();
    let msg = if state.caps.extended_mouse_buttons && ext_buttons != 0 {
        ClientMessage::ExtendedPointerEvent {
            button_mask,
            extended_buttons: ext_buttons,
            x,
            y,
        }
    } else {
        ClientMessage::PointerEvent { button_mask, x, y }
    };
    msg.encode(out_buf)?;
    stream.write_and_flush(out_buf).await?;
    state.last_pointer_mask = (button_mask, ext_buttons);
    state.last_pointer_move_sent = Some(Instant::now());
    Ok(())
}

#[allow(clippy::too_many_lines)]
async fn handle_non_pointer_input(
    input: SessionInput,
    state: &mut SessionRuntimeState,
    out_buf: &mut BytesMut,
    stream: &mut BufferedStream,
) -> Result<(), RfbError> {
    out_buf.clear();
    match input {
        SessionInput::KeyEvent { down, keysym } => {
            if state.view_only {
                return Ok(());
            }
            ClientMessage::KeyEvent { down, key: keysym }.encode(out_buf)?;
            stream.write_and_flush(out_buf).await
        }
        SessionInput::ExtendedKeyEvent {
            down,
            keysym,
            keycode,
        } => {
            if state.view_only {
                return Ok(());
            }
            if state.caps.qemu_extended_key_event
                && let Some(code) = keycode
            {
                ClientMessage::QemuExtendedKeyEvent {
                    down,
                    keysym,
                    keycode: code,
                }
                .encode(out_buf)?;
                return stream.write_and_flush(out_buf).await;
            }
            ClientMessage::KeyEvent { down, key: keysym }.encode(out_buf)?;
            stream.write_and_flush(out_buf).await
        }
        SessionInput::ClientCutText(bytes) => {
            if state.view_only {
                return Ok(());
            }
            ClientMessage::ClientCutText(bytes).encode(out_buf)?;
            stream.write_and_flush(out_buf).await
        }
        SessionInput::SetClipboardText(text) => {
            if state.view_only {
                return Ok(());
            }
            if let Some(msg) = state.clipboard.on_local_text(&text)? {
                msg.encode(out_buf)?;
                stream.write_and_flush(out_buf).await?;
            }
            Ok(())
        }
        SessionInput::SetClipboardConfig(cfg) => {
            state.clipboard.set_config(cfg);
            Ok(())
        }
        SessionInput::TypeText(text) => {
            if state.view_only {
                return Ok(());
            }
            let events = text_to_keystrokes(&text);
            for (down, key) in events {
                ClientMessage::KeyEvent { down, key }.encode(out_buf)?;
            }
            if !out_buf.is_empty() {
                stream.write_and_flush(out_buf).await?;
            }
            Ok(())
        }
        SessionInput::RequestDesktopSize { width, height } => {
            if !state.caps.extended_desktop_size || width == 0 || height == 0 {
                return Ok(());
            }
            let screen = state.caps.screens.first().copied().map_or(
                Screen {
                    id: 0,
                    x: 0,
                    y: 0,
                    width,
                    height,
                    flags: 0,
                },
                |mut s| {
                    s.x = 0;
                    s.y = 0;
                    s.width = width;
                    s.height = height;
                    s
                },
            );
            ClientMessage::SetDesktopSize {
                width,
                height,
                screens: vec![screen],
            }
            .encode(out_buf)?;
            stream.write_and_flush(out_buf).await
        }
        SessionInput::SetQualityMode(mode) => {
            if let Some(profile) = state.qual_selector.set_mode(mode) {
                apply_quality_profile(&profile, state, out_buf, stream).await?;
            }
            Ok(())
        }
        SessionInput::SetViewOnly(view_only) => {
            state.view_only = view_only;
            Ok(())
        }
        SessionInput::SendXvp(code) => {
            if state.view_only {
                return Ok(());
            }
            ClientMessage::Xvp { version: 1, code }.encode(out_buf)?;
            stream.write_and_flush(out_buf).await
        }
        SessionInput::SetAudio {
            enabled,
            channels,
            frequency,
        } => {
            state.audio_channels = channels.clamp(1, 2);
            state.audio_frequency = frequency.clamp(8_000, 96_000);
            state.audio_format = QemuAudioSampleFormat::S16;
            if enabled {
                ClientMessage::QemuAudioSetFormat {
                    sample_format: state.audio_format,
                    channels: state.audio_channels,
                    frequency: state.audio_frequency,
                }
                .encode(out_buf)?;
            }
            ClientMessage::QemuAudioEnable { enabled }.encode(out_buf)?;
            state.caps.audio_active = enabled;
            stream.write_and_flush(out_buf).await
        }
        SessionInput::SendChat(payload) => {
            ClientMessage::TextChat(payload).encode(out_buf)?;
            stream.write_and_flush(out_buf).await
        }
        SessionInput::SendFileTransfer {
            op,
            param,
            size,
            payload,
        } => {
            if !state.caps.file_transfer_supported {
                tracing::debug!(
                    target: "RfbClient",
                    ?op,
                    "Ignoring FileTransfer command because server did not advertise FileTransfer support"
                );
                return Ok(());
            }
            ClientMessage::FileTransfer {
                op,
                param,
                size,
                payload,
            }
            .encode(out_buf)?;
            stream.write_and_flush(out_buf).await
        }
        SessionInput::RequestFullRefresh => request_full_refresh(state, out_buf, stream).await,
        SessionInput::PointerEvent { .. }
        | SessionInput::ExtendedPointerEvent { .. }
        | SessionInput::Disconnect => Ok(()),
    }
}

/// Asks for the whole screen once the current updates have arrived.
async fn request_full_refresh(
    state: &mut SessionRuntimeState,
    out_buf: &mut BytesMut,
    stream: &mut BufferedStream,
) -> Result<(), RfbError> {
    state.pending_full_refresh = true;
    if state.caps.continuous_updates_active && !state.caps.continuous_updates_pausing {
        out_buf.clear();
        state.pause_streaming(out_buf)?;
        stream.write_and_flush(out_buf).await?;
    }
    Ok(())
}

/// Tells the server to stop using H.264, and to send again what could not be shown.
pub(super) async fn stop_video(
    state: &mut SessionRuntimeState,
    out_buf: &mut BytesMut,
    stream: &mut BufferedStream,
) -> Result<(), RfbError> {
    state.video = false;
    let profile = state.qual_selector.current_profile().clone();
    apply_quality_profile(&profile, state, out_buf, stream).await?;
    request_full_refresh(state, out_buf, stream).await
}

pub(super) async fn apply_quality_profile(
    profile: &QualityProfile,
    state: &mut SessionRuntimeState,
    out_buf: &mut BytesMut,
    stream: &mut BufferedStream,
) -> Result<(), RfbError> {
    out_buf.clear();
    let mut encodings = profile.to_set_encodings(&default_pseudo_encodings());
    if state.video {
        offer_video(&mut encodings);
    }
    ClientMessage::SetEncodings(encodings).encode(out_buf)?;

    // Schedule pixel format change safely through the stream barrier.
    // Keep the server's native 32-bit format for `ColorLevel::Full` to avoid server-side swizzling.
    let desired_pf = match profile.color_level {
        rfb_decode::ColorLevel::Full => state.full_color_pf,
        other => other.pixel_format(state.output_order),
    };
    if desired_pf != state.active_pf || state.pending_pf.is_some() {
        state.pending_pf = Some(desired_pf);
        if state.caps.continuous_updates_active {
            state.pause_streaming(out_buf)?;
        }
    }

    stream.write_and_flush(out_buf).await
}
