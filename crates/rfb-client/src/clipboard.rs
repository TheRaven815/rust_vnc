//! Bidirectional RFB clipboard engine (`ClientCutText`/`ServerCutText` ISO-8859-1 ↔ UTF-8,
//! `RealVNC` pre-4.1 UTF-8 option, `Extended Clipboard 0xC0A1E5CE` on-demand transfer,
//! permission controls, and echo-loop suppression).

pub use rfb_core::clipboard::{
    ExtendedClipboardAction, decode_ext_clipboard, decode_legacy_cut_text, encode_ext_caps,
    encode_ext_notify_text, encode_ext_provide_text, encode_ext_request_text,
    encode_legacy_cut_text,
};
use rfb_core::{ClientMessage, RfbError, extended_clipboard_flags as ext};

/// Default unsolicited Extended Clipboard UTF-8 text threshold (64 KiB).
/// Payloads larger than this use `NOTIFY` + on-demand `REQUEST` / `PROVIDE`.
pub const DEFAULT_MAX_UNSOLICITED_CLIPBOARD: usize = 64 * 1024;

/// Permission and encoding settings for session clipboard synchronization.
#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(clippy::struct_excessive_bools)]
pub struct ClipboardConfig {
    /// Allow sending local clipboard updates to the remote server (`SendClipboard`).
    pub send_clipboard: bool,
    /// Allow applying remote clipboard updates to the local OS clipboard (`AcceptClipboard`).
    pub accept_clipboard: bool,
    /// Force UTF-8 on legacy `ClientCutText`/`ServerCutText` (`RealVNC` pre-4.1 option).
    pub force_utf8_legacy: bool,
    /// Maximum text size pushed unsolicited via Extended Clipboard before switching to on-demand.
    pub max_unsolicited_bytes: usize,
}

impl Default for ClipboardConfig {
    fn default() -> Self {
        Self {
            send_clipboard: true,
            accept_clipboard: true,
            force_utf8_legacy: false,
            max_unsolicited_bytes: DEFAULT_MAX_UNSOLICITED_CLIPBOARD,
        }
    }
}

impl ClipboardConfig {
    /// Returns a configuration with clipboard completely disabled (`DisableClipboard`).
    #[must_use]
    pub fn disabled() -> Self {
        Self {
            send_clipboard: false,
            accept_clipboard: false,
            ..Self::default()
        }
    }
}

/// Stateful per-session clipboard manager handling Extended Clipboard negotiation,
/// on-demand transfers, permission gates, and echo-loop suppression.
#[derive(Debug)]
pub struct ClipboardManager {
    config: ClipboardConfig,
    server_supports_extended: bool,
    server_max_unsolicited_text: usize,
    last_local_text: Option<String>,
    last_remote_text: Option<String>,
    /// `last_local_text` went out as Latin-1 and lost characters.
    sent_lossy: bool,
}

impl ClipboardManager {
    /// Creates a new clipboard manager with the supplied [`ClipboardConfig`].
    #[must_use]
    pub const fn new(config: ClipboardConfig) -> Self {
        Self {
            config,
            server_supports_extended: false,
            server_max_unsolicited_text: 0,
            last_local_text: None,
            last_remote_text: None,
            sent_lossy: false,
        }
    }

    /// Updates clipboard permissions dynamically during a live session.
    pub fn set_config(&mut self, config: ClipboardConfig) {
        self.config = config;
    }

    /// Returns whether the remote server negotiated `Extended Clipboard (0xC0A1E5CE)`.
    #[must_use]
    pub const fn server_supports_extended(&self) -> bool {
        self.server_supports_extended
    }

    /// Handles a local OS clipboard change, producing the outbound RFB message to send
    /// (or `None` if sending is disabled or this text is an echo of the last remote update).
    pub fn on_local_text(&mut self, text: &str) -> Result<Option<ClientMessage>, RfbError> {
        if !self.config.send_clipboard {
            return Ok(None);
        }
        if self.last_remote_text.as_deref() == Some(text) {
            // Suppress echo loop back to server.
            return Ok(None);
        }
        if self.last_local_text.as_deref() == Some(text) {
            return Ok(None);
        }

        self.last_local_text = Some(text.to_owned());
        self.sent_lossy = !self.server_supports_extended
            && !self.config.force_utf8_legacy
            && text.chars().any(|ch| u32::from(ch) > 0xFF);

        if self.server_supports_extended {
            if self.server_max_unsolicited_text > 0
                && text.len() <= self.server_max_unsolicited_text
            {
                let payload = encode_ext_provide_text(text)?;
                Ok(Some(ClientMessage::ExtendedCutText(payload)))
            } else {
                // On-demand transfer: announce availability and wait for server REQUEST.
                Ok(Some(ClientMessage::ExtendedCutText(
                    encode_ext_notify_text(),
                )))
            }
        } else {
            let bytes = encode_legacy_cut_text(text, self.config.force_utf8_legacy);
            Ok(Some(ClientMessage::ClientCutText(bytes)))
        }
    }

    /// Returns the last local text again if it was sent as Latin-1, losing characters, before
    /// the server announced `Extended Clipboard`. Text sent right after connecting usually is.
    pub fn resend_after_caps(&mut self) -> Result<Option<ClientMessage>, RfbError> {
        if !self.server_supports_extended || !std::mem::take(&mut self.sent_lossy) {
            return Ok(None);
        }
        match self.last_local_text.take() {
            Some(text) => self.on_local_text(&text),
            None => Ok(None),
        }
    }

    /// Handles a legacy `ServerCutText (3)` payload, returning text to write to the local
    /// clipboard if accepted.
    pub fn on_server_legacy(&mut self, bytes: &[u8]) -> Option<String> {
        if !self.config.accept_clipboard {
            return None;
        }
        let text = decode_legacy_cut_text(bytes, self.config.force_utf8_legacy);
        if self.last_local_text.as_deref() == Some(text.as_str()) {
            return None;
        }
        self.last_remote_text = Some(text.clone());
        self.sent_lossy = false;
        Some(text)
    }

    /// Handles an Extended Clipboard `ServerCutText` payload (negative wire length).
    ///
    /// Returns `(optional_new_local_clipboard_text, optional_client_reply_message)`.
    pub fn on_server_extended(
        &mut self,
        payload: &[u8],
    ) -> Result<(Option<String>, Option<ClientMessage>), RfbError> {
        match decode_ext_clipboard(payload)? {
            ExtendedClipboardAction::Caps {
                max_unsolicited_text,
                ..
            } => {
                self.server_supports_extended = true;
                self.server_max_unsolicited_text = max_unsolicited_text
                    .and_then(|v| usize::try_from(v).ok())
                    .unwrap_or(0);
                let our_limit = if self.config.accept_clipboard {
                    u32::try_from(self.config.max_unsolicited_bytes).unwrap_or(65_536)
                } else {
                    0
                };
                Ok((
                    None,
                    Some(ClientMessage::ExtendedCutText(encode_ext_caps(our_limit))),
                ))
            }
            ExtendedClipboardAction::Notify { flags } => {
                if self.config.accept_clipboard && (flags & ext::FORMAT_TEXT) != 0 {
                    Ok((
                        None,
                        Some(ClientMessage::ExtendedCutText(encode_ext_request_text())),
                    ))
                } else {
                    Ok((None, None))
                }
            }
            ExtendedClipboardAction::Request { flags } => {
                if self.config.send_clipboard
                    && (flags & ext::FORMAT_TEXT) != 0
                    && let Some(text) = &self.last_local_text
                {
                    let provide = encode_ext_provide_text(text)?;
                    return Ok((None, Some(ClientMessage::ExtendedCutText(provide))));
                }
                Ok((None, None))
            }
            ExtendedClipboardAction::Peek { .. } => {
                if self.config.send_clipboard && self.last_local_text.is_some() {
                    Ok((
                        None,
                        Some(ClientMessage::ExtendedCutText(encode_ext_notify_text())),
                    ))
                } else {
                    Ok((None, None))
                }
            }
            ExtendedClipboardAction::ProvideText(text) => {
                if !self.config.accept_clipboard {
                    return Ok((None, None));
                }
                if self.last_local_text.as_deref() == Some(text.as_str()) {
                    return Ok((None, None));
                }
                self.last_remote_text = Some(text.clone());
                self.sent_lossy = false;
                Ok((Some(text), None))
            }
            ExtendedClipboardAction::Other { .. } => Ok((None, None)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn legacy_latin1_and_utf8_round_trip_and_echo_suppression() {
        let mut mgr = ClipboardManager::new(ClipboardConfig::default());
        // Latin-1 supports ç, ö, ü directly; Turkish ğ falls back to '?' in legacy mode.
        let encoded = encode_legacy_cut_text("Merhaba çöl\r\nğ", false);
        assert_eq!(decode_legacy_cut_text(&encoded, false), "Merhaba çöl\n?");

        let utf8 = encode_legacy_cut_text("Türkçe ğşİı", true);
        assert_eq!(decode_legacy_cut_text(&utf8, true), "Türkçe ğşİı");

        // Echo loop prevention: remote text applied locally must NOT be sent back.
        let received = mgr.on_server_legacy(b"from server");
        assert_eq!(received.as_deref(), Some("from server"));
        let echo = mgr.on_local_text("from server");
        assert_eq!(echo.ok(), Some(None));
    }

    #[test]
    fn text_sent_before_extended_caps_is_resent_without_losing_characters() -> Result<(), RfbError>
    {
        let mut mgr = ClipboardManager::new(ClipboardConfig::default());
        assert!(matches!(
            mgr.on_local_text("ğşİ")?,
            Some(ClientMessage::ClientCutText(_))
        ));
        assert!(mgr.resend_after_caps()?.is_none());

        let _ = mgr.on_server_extended(&encode_ext_caps(1024))?;
        let Some(ClientMessage::ExtendedCutText(bytes)) = mgr.resend_after_caps()? else {
            panic!("expected the text again");
        };
        assert_eq!(
            decode_ext_clipboard(&bytes)?,
            ExtendedClipboardAction::ProvideText("ğşİ".to_owned())
        );
        assert!(mgr.resend_after_caps()?.is_none());

        // Newer remote text wins, and Latin-1 text needs no second copy.
        for (local, remote) in [("ğ", Some(&b"remote"[..])), ("plain", None)] {
            let mut mgr = ClipboardManager::new(ClipboardConfig::default());
            let _ = mgr.on_local_text(local)?;
            if let Some(bytes) = remote {
                let _ = mgr.on_server_legacy(bytes);
            }
            let _ = mgr.on_server_extended(&encode_ext_caps(1024))?;
            assert!(mgr.resend_after_caps()?.is_none());
        }
        Ok(())
    }

    #[test]
    fn extended_clipboard_caps_notify_request_provide_flow() -> Result<(), RfbError> {
        let mut mgr = ClipboardManager::new(ClipboardConfig::default());

        // 1. Server sends CAPS with 16-byte unsolicited limit
        let caps = encode_ext_caps(16);
        let (text, reply) = mgr.on_server_extended(&caps)?;
        assert!(text.is_none());
        assert!(matches!(reply, Some(ClientMessage::ExtendedCutText(_))));
        assert!(mgr.server_supports_extended());

        // 2. Small local text -> sent immediately via PROVIDE
        let small = mgr.on_local_text("Merhaba!")?;
        assert!(matches!(small, Some(ClientMessage::ExtendedCutText(_))));

        // 3. Large local text (> 16 bytes) -> sent via NOTIFY (on-demand)
        let big_text = "Türkçe UTF-8 büyük pano metni — ğşİıöüç 1234567890".to_owned();
        let notify = mgr.on_local_text(&big_text)?;
        let Some(ClientMessage::ExtendedCutText(notify_bytes)) = notify else {
            panic!("expected ExtendedCutText NOTIFY");
        };
        assert!(matches!(
            decode_ext_clipboard(&notify_bytes)?,
            ExtendedClipboardAction::Notify { .. }
        ));

        // 4. Server sends REQUEST -> client replies with compressed PROVIDE
        let (_, provide_msg) = mgr.on_server_extended(&encode_ext_request_text())?;
        let Some(ClientMessage::ExtendedCutText(provide_bytes)) = provide_msg else {
            panic!("expected ExtendedCutText PROVIDE");
        };
        assert_eq!(
            decode_ext_clipboard(&provide_bytes)?,
            ExtendedClipboardAction::ProvideText(big_text)
        );

        // 5. Server sends NOTIFY -> client replies with REQUEST
        let (_, req_msg) = mgr.on_server_extended(&encode_ext_notify_text())?;
        assert!(matches!(req_msg, Some(ClientMessage::ExtendedCutText(_))));

        // 6. Server sends PROVIDE -> client emits UTF-8 text and suppresses echo
        let srv_provide = encode_ext_provide_text("Sunucudan Türkçe ğşİı")?;
        let (rx_text, _) = mgr.on_server_extended(&srv_provide)?;
        assert_eq!(rx_text.as_deref(), Some("Sunucudan Türkçe ğşİı"));
        assert_eq!(mgr.on_local_text("Sunucudan Türkçe ğşİı")?, None);
        Ok(())
    }
}
