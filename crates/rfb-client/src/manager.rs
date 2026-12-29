//! `rfb-ipc` UI <-> Core bridge translating [`UiCommand`]s into active RFB sessions and
//! projecting [`SessionEvent`]s into [`CoreEvent`]s on the shared [`EventBus`] (P4.1.1).

use rfb_core::{FileTransferOp, TextChatPayload, ft_param};
use rfb_decode::QualityMode;
use rfb_ipc::{CoreEvent, CoreStatsSnapshot, EventBus, UiCommand};

use crate::{SessionEvent, SessionInput};

/// Converts a high-level [`UiCommand`] targeting an active session into a [`SessionInput`].
///
/// Returns `None` for lifecycle/global commands (`Connect`, `Shutdown`, `OpenExternalTarget`)
/// handled directly by the session supervisor.
#[must_use]
pub fn ui_command_to_session_input(cmd: &UiCommand) -> Option<(u64, SessionInput)> {
    match cmd {
        UiCommand::Disconnect { session_id } => Some((*session_id, SessionInput::Disconnect)),
        UiCommand::RequestRefresh { session_id } => {
            Some((*session_id, SessionInput::RequestFullRefresh))
        }
        UiCommand::SetQualityMode { session_id, mode } => {
            let parsed = match mode.to_ascii_lowercase().as_str() {
                "high" => QualityMode::High,
                "medium" => QualityMode::Medium,
                "low" => QualityMode::Low,
                _ => QualityMode::Auto,
            };
            Some((*session_id, SessionInput::SetQualityMode(parsed)))
        }
        UiCommand::RequestResize {
            session_id,
            width,
            height,
        } => Some((
            *session_id,
            SessionInput::RequestDesktopSize {
                width: *width,
                height: *height,
            },
        )),
        UiCommand::SendXvp { session_id, code } => {
            Some((*session_id, SessionInput::SendXvp(*code)))
        }
        UiCommand::SendChat { session_id, text } => Some((
            *session_id,
            SessionInput::SendChat(TextChatPayload::Text(text.clone())),
        )),
        UiCommand::SetAudioEnabled {
            session_id,
            enabled,
        } => Some((
            *session_id,
            SessionInput::SetAudio {
                enabled: *enabled,
                channels: 2,
                frequency: 44_100,
            },
        )),
        UiCommand::ListRemoteDir { session_id, path } => Some((
            *session_id,
            SessionInput::SendFileTransfer {
                op: FileTransferOp::DirContentRequest,
                param: ft_param::R_DIR_CONTENT,
                size: 0,
                payload: path.as_bytes().to_vec(),
            },
        )),
        UiCommand::Connect(_)
        | UiCommand::ProvideCredentials { .. }
        | UiCommand::RespondHostVerify { .. }
        | UiCommand::OpenExternalTarget { .. }
        | UiCommand::Shutdown => None,
    }
}

/// Projects a [`SessionEvent`] for `session_id` onto the shared [`EventBus`] as a [`CoreEvent`].
pub fn emit_session_event_on_bus(bus: &EventBus, session_id: u64, event: &SessionEvent) {
    let maybe_core = match event {
        SessionEvent::Connected(info) => Some(CoreEvent::SessionConnected {
            session_id,
            desktop_name: info.desktop_name.clone(),
            width: info.width,
            height: info.height,
            security_detail: info.security_detail.clone(),
            encrypted: info.encrypted,
        }),
        SessionEvent::FrameUpdated { .. } => Some(CoreEvent::FrameUpdated { session_id }),
        SessionEvent::ExtendedDesktopResized { screens, .. } => Some(CoreEvent::ScreensUpdated {
            session_id,
            screens: screens.clone(),
        }),
        SessionEvent::StatsUpdated(s) => Some(CoreEvent::StatsUpdated {
            session_id,
            stats: CoreStatsSnapshot {
                fps: f32::from(s.fps_tenths) / 10.0,
                bandwidth_kbps: s.bandwidth_kbps,
                rtt_ms: s.rtt_ms,
                last_encoding: s.last_encoding,
                quality_tier: format!("{:?}", s.quality_tier),
            },
        }),
        SessionEvent::ChatReceived(TextChatPayload::Text(text)) => Some(CoreEvent::ChatReceived {
            session_id,
            text: text.clone(),
        }),
        SessionEvent::FileTransferReceived {
            op: FileTransferOp::DirPacket,
            param: ft_param::A_DIRECTORY,
            payload,
            ..
        } => rfb_core::file_transfer::decode_win32_find_data(payload).map(|entry| {
            CoreEvent::RemoteDirListed {
                session_id,
                path: String::new(),
                entries: vec![entry],
            }
        }),
        SessionEvent::ServerRedirect {
            host,
            port,
            x509_subject,
        } => Some(CoreEvent::ServerRedirect {
            session_id,
            host: host.clone(),
            port: *port,
            x509_subject: x509_subject.clone(),
        }),
        SessionEvent::Closed { reason, detail } => Some(CoreEvent::SessionClosed {
            session_id,
            reason: *reason,
            detail: detail.clone().unwrap_or_default(),
        }),
        _ => None,
    };

    if let Some(core_event) = maybe_core {
        let _ = bus.emit(core_event);
    }
}
