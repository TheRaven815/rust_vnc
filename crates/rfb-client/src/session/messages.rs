//! Messages of the server.

use std::time::Instant;

use bytes::BytesMut;
use rfb_core::protocol::{
    MAX_AUDIO_PACKET_LEN, MAX_CHAT_TEXT_LEN, MAX_COLOUR_MAP_ENTRIES, MAX_CUT_TEXT_LEN,
    MAX_DESKTOP_NAME_LEN, MAX_EXTENDED_DESKTOP_SCREENS, MAX_FENCE_PAYLOAD_LEN,
    MAX_FILE_TRANSFER_LEN,
};
use rfb_core::{
    ClientMessage, ColourMapEntry, EncodingId, FileTransferOp, PseudoEncoding, Rect, RectHeader,
    RfbError, Screen, ServerMessageType, TEXT_CHAT_CLOSE, TEXT_CHAT_FINISHED, TEXT_CHAT_OPEN,
    TextChatPayload, XvpCode, fence_flags,
};
use rfb_decode::read_rect_payload;
use rfb_transport::BufferedStream;

use super::{SessionEvent, SessionRuntimeState};
use crate::cursor::{decode_cursor_rect, decode_cursor_with_alpha_rect, decode_xcursor_rect};
use crate::pipeline::{DecodeJob, DecoderPipeline};
use crate::queue::QueueSender;

/// Rectangles of one update are handed to the decoder whenever this much has arrived.
const PARTIAL_UPDATE_BYTES: usize = 1024 * 1024;

#[allow(clippy::too_many_lines)]
async fn handle_framebuffer_update(
    stream: &mut BufferedStream,
    pipeline: &DecoderPipeline,
    state: &mut SessionRuntimeState,
    out_buf: &mut BytesMut,
    event_tx: &QueueSender<SessionEvent>,
) -> Result<(), RfbError> {
    let _pad = stream.read_u8().await?;
    let rect_count = usize::from(stream.read_u16_be().await?);
    let mut frame_rects: Vec<(RectHeader, Vec<u8>)> = Vec::with_capacity(rect_count.min(1024));
    let mut total_bytes_received = 4usize;
    let mut pending_bytes = 0usize;
    let mut request_full_refresh = false;
    let mut resized_this_update = false;

    for _ in 0..rect_count {
        let mut hdr_bytes = [0u8; RectHeader::WIRE_LEN];
        stream.read_exact(&mut hdr_bytes).await?;
        total_bytes_received += RectHeader::WIRE_LEN;
        let mut slice: &[u8] = &hdr_bytes;
        let header = RectHeader::decode(&mut slice)?;

        match header.encoding {
            EncodingId::Pseudo(PseudoEncoding::LastRect) => break,
            EncodingId::Pseudo(PseudoEncoding::DesktopSize) => {
                if !frame_rects.is_empty() {
                    pipeline
                        .send_rects(std::mem::take(&mut frame_rects), true)
                        .await?;
                }
                state.fb_width = header.rect.width;
                state.fb_height = header.rect.height;
                pipeline.send(DecodeJob::Resize {
                    width: header.rect.width,
                    height: header.rect.height,
                })?;
                request_full_refresh = true;
                resized_this_update = true;
                let _ = event_tx.send(SessionEvent::DesktopResized {
                    width: header.rect.width,
                    height: header.rect.height,
                });
            }
            EncodingId::Pseudo(PseudoEncoding::ExtendedDesktopSize) => {
                let screens = read_extended_desktop_screens(stream).await?;
                state.caps.extended_desktop_size = true;
                state.caps.screens.clone_from(&screens);
                if header.rect.width > 0
                    && header.rect.height > 0
                    && (header.rect.width != state.fb_width
                        || header.rect.height != state.fb_height)
                {
                    if !frame_rects.is_empty() {
                        pipeline
                            .send_rects(std::mem::take(&mut frame_rects), true)
                            .await?;
                    }
                    state.fb_width = header.rect.width;
                    state.fb_height = header.rect.height;
                    pipeline.send(DecodeJob::Resize {
                        width: header.rect.width,
                        height: header.rect.height,
                    })?;
                    request_full_refresh = true;
                    resized_this_update = true;
                    let _ = event_tx.send(SessionEvent::DesktopResized {
                        width: header.rect.width,
                        height: header.rect.height,
                    });
                }
                let _ = event_tx.send(SessionEvent::ExtendedDesktopResized {
                    width: header.rect.width,
                    height: header.rect.height,
                    reason: header.rect.x,
                    status: header.rect.y,
                    screens,
                });
            }
            EncodingId::Pseudo(PseudoEncoding::DesktopName) => {
                let raw_len = stream.read_u32_be().await?;
                let len = usize::try_from(raw_len).map_err(|_| RfbError::LimitExceeded {
                    context: "DesktopName.length",
                    actual: usize::MAX,
                    limit: MAX_DESKTOP_NAME_LEN,
                })?;
                let name_bytes = stream
                    .read_vec_bounded(len, MAX_DESKTOP_NAME_LEN, "DesktopName")
                    .await?;
                let new_name = String::from_utf8_lossy(&name_bytes).into_owned();
                let _ = event_tx.send(SessionEvent::DesktopNameChanged(new_name));
            }
            EncodingId::Pseudo(PseudoEncoding::Cursor) => {
                let shape =
                    decode_cursor_rect(header, stream, state.active_pf, &state.colour_map).await?;
                let _ = event_tx.send(SessionEvent::CursorShapeUpdated(shape));
            }
            EncodingId::Pseudo(PseudoEncoding::XCursor) => {
                let shape = decode_xcursor_rect(header, stream).await?;
                let _ = event_tx.send(SessionEvent::CursorShapeUpdated(shape));
            }
            EncodingId::Pseudo(PseudoEncoding::CursorWithAlpha) => {
                let shape = decode_cursor_with_alpha_rect(header, stream).await?;
                let _ = event_tx.send(SessionEvent::CursorShapeUpdated(shape));
            }
            EncodingId::Pseudo(PseudoEncoding::PointerPos) => {
                let _ = event_tx.send(SessionEvent::CursorPositionUpdated {
                    x: header.rect.x,
                    y: header.rect.y,
                });
            }
            // `RustVNC` servers up to 0.1.4 announce these two as pseudo-rectangles. The standard
            // uses `ServerFence` and `EndOfContinuousUpdates` messages instead.
            EncodingId::Pseudo(PseudoEncoding::Fence) => {
                state.caps.fence = true;
            }
            EncodingId::Pseudo(PseudoEncoding::ContinuousUpdates) => {
                state.caps.continuous_updates = true;
            }
            EncodingId::Pseudo(PseudoEncoding::QemuExtendedKeyEvent) => {
                state.caps.qemu_extended_key_event = true;
            }
            EncodingId::Pseudo(PseudoEncoding::QemuLedState) => {
                let leds = stream.read_u8().await?;
                state.caps.led_state = leds;
                let _ = event_tx.send(SessionEvent::LedStateChanged(leds));
            }
            EncodingId::Pseudo(PseudoEncoding::ExtendedMouseButtons) => {
                state.caps.extended_mouse_buttons = true;
            }
            EncodingId::Pseudo(PseudoEncoding::ClipboardAvailability) => {
                // Server acknowledges clipboard availability; no payload bytes follow.
            }
            EncodingId::Pseudo(PseudoEncoding::FileTransfer) => {
                state.caps.file_transfer_supported = true;
            }
            EncodingId::Pseudo(PseudoEncoding::ClientRedirect) => {
                let port = stream.read_u16_be().await?;
                let host_len = usize::try_from(stream.read_u32_be().await?).map_err(|_| {
                    RfbError::LimitExceeded {
                        context: "ClientRedirect.host",
                        actual: usize::MAX,
                        limit: MAX_DESKTOP_NAME_LEN,
                    }
                })?;
                let host_bytes = stream
                    .read_vec_bounded(host_len, MAX_DESKTOP_NAME_LEN, "ClientRedirect.host")
                    .await?;
                let subj_len = usize::try_from(stream.read_u32_be().await?).map_err(|_| {
                    RfbError::LimitExceeded {
                        context: "ClientRedirect.x509_subject",
                        actual: usize::MAX,
                        limit: MAX_DESKTOP_NAME_LEN,
                    }
                })?;
                let subj_bytes = stream
                    .read_vec_bounded(
                        subj_len,
                        MAX_DESKTOP_NAME_LEN,
                        "ClientRedirect.x509_subject",
                    )
                    .await?;
                let host = String::from_utf8_lossy(&host_bytes).into_owned();
                let x509_subject = String::from_utf8_lossy(&subj_bytes).into_owned();
                let _ = event_tx.send(SessionEvent::ServerRedirect {
                    host,
                    port,
                    x509_subject,
                });
            }
            _ => {
                if let EncodingId::Encoding(enc) = header.encoding {
                    state.last_encoding = Some(enc);
                }
                // Decode what has arrived while the rest is still on its way.
                if pending_bytes >= PARTIAL_UPDATE_BYTES {
                    pending_bytes = 0;
                    pipeline
                        .send_rects(std::mem::take(&mut frame_rects), false)
                        .await?;
                }
                let payload = read_rect_payload(
                    header,
                    stream,
                    state.active_pf,
                    state.fb_width,
                    state.fb_height,
                )
                .await?;
                total_bytes_received += payload.len();
                pending_bytes += payload.len();
                frame_rects.push((header, payload));
            }
        }
    }

    state
        .qual_selector
        .record_bytes_at(total_bytes_received, Instant::now());

    if !frame_rects.is_empty() {
        state.frames_since_tick = state.frames_since_tick.saturating_add(1);
        pipeline.send_rects(frame_rects, true).await?;
    }

    // Apply any pending pixel format switch cleanly at the frame boundary when not streaming
    // AND no earlier `FramebufferUpdateRequest` remains in flight on the wire.
    out_buf.clear();
    if !state.caps.continuous_updates_active {
        state.in_flight_fbur = state.in_flight_fbur.saturating_sub(1);
        state.pending_full_refresh |= request_full_refresh;
        if state.in_flight_fbur == 0 {
            state.ask_for_updates(pipeline, out_buf)?;
            stream.write_and_flush(out_buf).await?;
        }
    } else if resized_this_update && !state.caps.continuous_updates_pausing {
        // Re-announce continuous updates for the new virtual desktop bounds. After a pause they
        // start with the new size anyway.
        ClientMessage::EnableContinuousUpdates {
            enable: true,
            rect: Rect::new(0, 0, state.fb_width, state.fb_height),
        }
        .encode(out_buf)?;
        stream.write_and_flush(out_buf).await?;
    }

    Ok(())
}

async fn read_extended_desktop_screens(
    stream: &mut BufferedStream,
) -> Result<Vec<Screen>, RfbError> {
    let mut hdr = [0u8; 4];
    stream.read_exact(&mut hdr).await?;
    let count = usize::from(hdr[0]);
    if count > MAX_EXTENDED_DESKTOP_SCREENS {
        return Err(RfbError::LimitExceeded {
            context: "ExtendedDesktopSize.screens",
            actual: count,
            limit: MAX_EXTENDED_DESKTOP_SCREENS,
        });
    }
    let raw = stream
        .read_vec_bounded(
            count * Screen::WIRE_LEN,
            MAX_EXTENDED_DESKTOP_SCREENS * Screen::WIRE_LEN,
            "ExtendedDesktopSize.screens",
        )
        .await?;
    let mut screens = Vec::with_capacity(count);
    let mut slice = raw.as_slice();
    for _ in 0..count {
        screens.push(Screen::decode(&mut slice)?);
    }
    Ok(screens)
}

#[allow(clippy::too_many_lines)]
pub(super) async fn handle_server_message(
    msg_byte: u8,
    stream: &mut BufferedStream,
    pipeline: &DecoderPipeline,
    state: &mut SessionRuntimeState,
    out_buf: &mut BytesMut,
    event_tx: &QueueSender<SessionEvent>,
) -> Result<(), RfbError> {
    match ServerMessageType::from(msg_byte) {
        ServerMessageType::FramebufferUpdate => {
            handle_framebuffer_update(stream, pipeline, state, out_buf, event_tx).await
        }
        ServerMessageType::SetColourMapEntries => {
            let _pad = stream.read_u8().await?;
            let first_colour = stream.read_u16_be().await?;
            let count = usize::from(stream.read_u16_be().await?);
            if count > MAX_COLOUR_MAP_ENTRIES {
                return Err(RfbError::LimitExceeded {
                    context: "SetColourMapEntries.count",
                    actual: count,
                    limit: MAX_COLOUR_MAP_ENTRIES,
                });
            }
            let raw = stream
                .read_vec_bounded(count * 6, MAX_COLOUR_MAP_ENTRIES * 6, "SetColourMapEntries")
                .await?;
            let mut colours = Vec::with_capacity(count);
            for chunk in raw.as_chunks::<6>().0 {
                colours.push(ColourMapEntry {
                    red: u16::from_be_bytes([chunk[0], chunk[1]]),
                    green: u16::from_be_bytes([chunk[2], chunk[3]]),
                    blue: u16::from_be_bytes([chunk[4], chunk[5]]),
                });
            }
            state.colour_map.set_entries(first_colour, &colours);
            pipeline.send(DecodeJob::UpdateColourMap {
                first_colour,
                colours,
            })
        }
        ServerMessageType::Bell => {
            if state.accept_bell {
                event_tx.send_lossy(SessionEvent::Bell);
            }
            Ok(())
        }
        ServerMessageType::ServerCutText => {
            let mut pad = [0u8; 3];
            stream.read_exact(&mut pad).await?;
            let raw_len = i32::from_be_bytes(stream.read_u32_be().await?.to_be_bytes());
            if raw_len < 0 {
                let len = usize::try_from(raw_len.unsigned_abs()).map_err(|_| {
                    RfbError::LimitExceeded {
                        context: "ExtendedServerCutText.length",
                        actual: usize::MAX,
                        limit: MAX_CUT_TEXT_LEN,
                    }
                })?;
                let payload = stream
                    .read_vec_bounded(len, MAX_CUT_TEXT_LEN, "ExtendedServerCutText")
                    .await?;
                let (maybe_text, maybe_reply) = state.clipboard.on_server_extended(&payload)?;
                let resend = if state.view_only {
                    None
                } else {
                    state.clipboard.resend_after_caps()?
                };
                for reply in maybe_reply.into_iter().chain(resend) {
                    out_buf.clear();
                    reply.encode(out_buf)?;
                    stream.write_and_flush(out_buf).await?;
                }
                if let Some(text) = maybe_text {
                    let _ = event_tx.send(SessionEvent::ClipboardText(text));
                }
            } else {
                let len = usize::try_from(raw_len).map_err(|_| RfbError::LimitExceeded {
                    context: "ServerCutText.length",
                    actual: usize::MAX,
                    limit: MAX_CUT_TEXT_LEN,
                })?;
                let bytes = stream
                    .read_vec_bounded(len, MAX_CUT_TEXT_LEN, "ServerCutText")
                    .await?;
                if let Some(text) = state.clipboard.on_server_legacy(&bytes) {
                    let _ = event_tx.send(SessionEvent::ClipboardText(text));
                }
                let _ = event_tx.send(SessionEvent::ServerCutText(bytes));
            }
            Ok(())
        }
        ServerMessageType::EndOfContinuousUpdates => {
            // The first message only announces support. Streaming starts after the next update.
            state.caps.continuous_updates = true;
            if !state.caps.continuous_updates_active {
                return Ok(());
            }
            // The server stopped streaming: everything it sent before used the old pixel format.
            state.caps.continuous_updates_active = false;
            state.caps.continuous_updates_pausing = false;
            out_buf.clear();
            state.ask_for_updates(pipeline, out_buf)?;
            stream.write_and_flush(out_buf).await
        }
        ServerMessageType::ServerFence => {
            let mut pad = [0u8; 3];
            stream.read_exact(&mut pad).await?;
            let flags = stream.read_u32_be().await?;
            let len = usize::from(stream.read_u8().await?);
            if len > MAX_FENCE_PAYLOAD_LEN {
                return Err(RfbError::LimitExceeded {
                    context: "ServerFence.payload",
                    actual: len,
                    limit: MAX_FENCE_PAYLOAD_LEN,
                });
            }
            let payload = stream
                .read_vec_bounded(len, MAX_FENCE_PAYLOAD_LEN, "ServerFence.payload")
                .await?;
            // Any `ServerFence` means the server supports the extension.
            state.caps.fence = true;

            if (flags & fence_flags::REQUEST) != 0 {
                // Echo fence back with REQUEST bit cleared to complete synchronization.
                let reply_flags = flags & (fence_flags::BLOCK_BEFORE | fence_flags::BLOCK_AFTER);
                out_buf.clear();
                ClientMessage::ClientFence {
                    flags: reply_flags,
                    payload,
                }
                .encode(out_buf)?;
                stream.write_and_flush(out_buf).await?;
            } else if payload.len() == 8 {
                let seq = u64::from_be_bytes([
                    payload[0], payload[1], payload[2], payload[3], payload[4], payload[5],
                    payload[6], payload[7],
                ]);
                if let Some((expected_seq, sent_at)) = state.in_flight_fence
                    && seq == expected_seq
                {
                    state.in_flight_fence = None;
                    state.qual_selector.record_rtt(sent_at.elapsed());
                }
            }
            Ok(())
        }
        ServerMessageType::Xvp => {
            let _pad = stream.read_u8().await?;
            let _version = stream.read_u8().await?;
            let raw_code = stream.read_u8().await?;
            if let Some(code) = XvpCode::from_u8(raw_code) {
                if code == XvpCode::Init {
                    state.caps.xvp_supported = true;
                }
                let _ = event_tx.send(SessionEvent::XvpStatus(code));
            }
            Ok(())
        }
        ServerMessageType::QemuServerMessage => {
            handle_qemu_server_message(stream, state, event_tx).await
        }
        ServerMessageType::TextChat => handle_text_chat_server_message(stream, event_tx).await,
        ServerMessageType::FileTransfer => {
            handle_file_transfer_server_message(stream, state, event_tx).await
        }
        ServerMessageType::Unknown(_) => Err(RfbError::ProtocolViolation(format!(
            "unsupported ServerMessage type {msg_byte}"
        ))),
    }
}

async fn handle_qemu_server_message(
    stream: &mut BufferedStream,
    state: &mut SessionRuntimeState,
    event_tx: &QueueSender<SessionEvent>,
) -> Result<(), RfbError> {
    let submsg = stream.read_u8().await?;
    if submsg != 1 {
        return Err(RfbError::ProtocolViolation(format!(
            "unsupported QEMU server submessage {submsg}"
        )));
    }
    let op = stream.read_u16_be().await?;
    match op {
        0 => {
            state.caps.audio_active = false;
            let _ = event_tx.send(SessionEvent::AudioState { active: false });
            Ok(())
        }
        1 => {
            state.caps.audio_active = true;
            let _ = event_tx.send(SessionEvent::AudioState { active: true });
            Ok(())
        }
        2 => {
            let raw_len = stream.read_u32_be().await?;
            let len = usize::try_from(raw_len).map_err(|_| RfbError::LimitExceeded {
                context: "QemuAudioData.length",
                actual: usize::MAX,
                limit: MAX_AUDIO_PACKET_LEN,
            })?;
            let pcm = stream
                .read_vec_bounded(len, MAX_AUDIO_PACKET_LEN, "QemuAudioData")
                .await?;
            event_tx.send_lossy(SessionEvent::AudioData {
                sample_format: state.audio_format,
                channels: state.audio_channels,
                frequency: state.audio_frequency,
                pcm,
            });
            Ok(())
        }
        other => Err(RfbError::ProtocolViolation(format!(
            "unsupported QEMU audio server op {other}"
        ))),
    }
}

async fn handle_text_chat_server_message(
    stream: &mut BufferedStream,
    event_tx: &QueueSender<SessionEvent>,
) -> Result<(), RfbError> {
    let mut pad = [0u8; 3];
    stream.read_exact(&mut pad).await?;
    let raw_len = stream.read_u32_be().await?;
    let payload = match raw_len {
        TEXT_CHAT_OPEN => TextChatPayload::Open,
        TEXT_CHAT_CLOSE => TextChatPayload::Close,
        TEXT_CHAT_FINISHED => TextChatPayload::Finished,
        other => {
            let len = usize::try_from(other).map_err(|_| RfbError::LimitExceeded {
                context: "TextChat.length",
                actual: usize::MAX,
                limit: MAX_CHAT_TEXT_LEN,
            })?;
            let bytes = stream
                .read_vec_bounded(len, MAX_CHAT_TEXT_LEN, "TextChat")
                .await?;
            TextChatPayload::Text(String::from_utf8_lossy(&bytes).into_owned())
        }
    };
    let _ = event_tx.send(SessionEvent::ChatReceived(payload));
    Ok(())
}

async fn handle_file_transfer_server_message(
    stream: &mut BufferedStream,
    state: &mut SessionRuntimeState,
    event_tx: &QueueSender<SessionEvent>,
) -> Result<(), RfbError> {
    let raw_op = stream.read_u8().await?;
    let op = FileTransferOp::from_u8(raw_op)
        .ok_or_else(|| RfbError::ProtocolViolation(format!("invalid FileTransfer op {raw_op}")))?;
    let param = stream.read_u8().await?;
    let _pad = stream.read_u8().await?;
    let size = stream.read_u32_be().await?;
    let raw_len = stream.read_u32_be().await?;
    let len = usize::try_from(raw_len).map_err(|_| RfbError::LimitExceeded {
        context: "FileTransfer.payload",
        actual: usize::MAX,
        limit: MAX_FILE_TRANSFER_LEN,
    })?;
    let payload = stream
        .read_vec_bounded(len, MAX_FILE_TRANSFER_LEN, "FileTransfer")
        .await?;
    if op == FileTransferOp::FileTransferAccess {
        state.caps.file_transfer_supported = param != 0;
    } else {
        state.caps.file_transfer_supported = true;
    }
    let _ = event_tx.send(SessionEvent::FileTransferReceived {
        op,
        param,
        size,
        payload,
    });
    Ok(())
}
