//! X11 `KeySym` constants, Turkish/Unicode character mapping, and Windows `AltGr` helper.

/// Standard X11 `KeySym` numeric constants (RFC 6143 §7.5.4 + X11 `keysymdef.h`).
pub mod sym {
    // TTY function keys
    /// `BackSpace` (`0xFF08`).
    pub const BACK_SPACE: u32 = 0xFF08;
    /// Tab (`0xFF09`).
    pub const TAB: u32 = 0xFF09;
    /// Clear (`0xFF0B`).
    pub const CLEAR: u32 = 0xFF0B;
    /// Return / Enter (`0xFF0D`).
    pub const RETURN: u32 = 0xFF0D;
    /// Pause (`0xFF13`).
    pub const PAUSE: u32 = 0xFF13;
    /// Scroll Lock (`0xFF14`).
    pub const SCROLL_LOCK: u32 = 0xFF14;
    /// `SysReq` (`0xFF15`).
    pub const SYS_REQ: u32 = 0xFF15;
    /// Escape (`0xFF1B`).
    pub const ESCAPE: u32 = 0xFF1B;
    /// Delete (`0xFFFF`).
    pub const DELETE: u32 = 0xFFFF;

    // Cursor control & navigation
    /// Home (`0xFF50`).
    pub const HOME: u32 = 0xFF50;
    /// Left arrow (`0xFF51`).
    pub const LEFT: u32 = 0xFF51;
    /// Up arrow (`0xFF52`).
    pub const UP: u32 = 0xFF52;
    /// Right arrow (`0xFF53`).
    pub const RIGHT: u32 = 0xFF53;
    /// Down arrow (`0xFF54`).
    pub const DOWN: u32 = 0xFF54;
    /// Page Up (`0xFF55`).
    pub const PAGE_UP: u32 = 0xFF55;
    /// Page Down (`0xFF56`).
    pub const PAGE_DOWN: u32 = 0xFF56;
    /// End (`0xFF57`).
    pub const END: u32 = 0xFF57;

    // Misc functions
    /// Print Screen (`0xFF61`).
    pub const PRINT: u32 = 0xFF61;
    /// Insert (`0xFF63`).
    pub const INSERT: u32 = 0xFF63;
    /// Context Menu (`0xFF67`).
    pub const MENU: u32 = 0xFF67;
    /// Num Lock (`0xFF7F`).
    pub const NUM_LOCK: u32 = 0xFF7F;

    // Keypad
    /// Keypad Enter (`0xFF8D`).
    pub const KP_ENTER: u32 = 0xFF8D;
    /// Keypad Home (`0xFF95`).
    pub const KP_HOME: u32 = 0xFF95;
    /// Keypad Left (`0xFF96`).
    pub const KP_LEFT: u32 = 0xFF96;
    /// Keypad Up (`0xFF97`).
    pub const KP_UP: u32 = 0xFF97;
    /// Keypad Right (`0xFF98`).
    pub const KP_RIGHT: u32 = 0xFF98;
    /// Keypad Down (`0xFF99`).
    pub const KP_DOWN: u32 = 0xFF99;
    /// Keypad Page Up (`0xFF9A`).
    pub const KP_PAGE_UP: u32 = 0xFF9A;
    /// Keypad Page Down (`0xFF9B`).
    pub const KP_PAGE_DOWN: u32 = 0xFF9B;
    /// Keypad End (`0xFF9C`).
    pub const KP_END: u32 = 0xFF9C;
    /// Keypad Begin / Numpad 5 with `NumLock` off (`0xFF9D`).
    pub const KP_BEGIN: u32 = 0xFF9D;
    /// Keypad Insert (`0xFF9E`).
    pub const KP_INSERT: u32 = 0xFF9E;
    /// Keypad Delete (`0xFF9F`).
    pub const KP_DELETE: u32 = 0xFF9F;
    /// Keypad Multiply (`0xFFAA`).
    pub const KP_MULTIPLY: u32 = 0xFFAA;
    /// Keypad Add (`0xFFAB`).
    pub const KP_ADD: u32 = 0xFFAB;
    /// Keypad Subtract (`0xFFAD`).
    pub const KP_SUBTRACT: u32 = 0xFFAD;
    /// Keypad Decimal (`0xFFAE`).
    pub const KP_DECIMAL: u32 = 0xFFAE;
    /// Keypad Divide (`0xFFAF`).
    pub const KP_DIVIDE: u32 = 0xFFAF;
    /// Keypad 0 (`0xFFB0`).
    pub const KP_0: u32 = 0xFFB0;
    /// Keypad 1 (`0xFFB1`).
    pub const KP_1: u32 = 0xFFB1;
    /// Keypad 2 (`0xFFB2`).
    pub const KP_2: u32 = 0xFFB2;
    /// Keypad 3 (`0xFFB3`).
    pub const KP_3: u32 = 0xFFB3;
    /// Keypad 4 (`0xFFB4`).
    pub const KP_4: u32 = 0xFFB4;
    /// Keypad 5 (`0xFFB5`).
    pub const KP_5: u32 = 0xFFB5;
    /// Keypad 6 (`0xFFB6`).
    pub const KP_6: u32 = 0xFFB6;
    /// Keypad 7 (`0xFFB7`).
    pub const KP_7: u32 = 0xFFB7;
    /// Keypad 8 (`0xFFB8`).
    pub const KP_8: u32 = 0xFFB8;
    /// Keypad 9 (`0xFFB9`).
    pub const KP_9: u32 = 0xFFB9;

    // Function keys F1..F12
    /// F1 (`0xFFBE`).
    pub const F1: u32 = 0xFFBE;
    /// F2 (`0xFFBF`).
    pub const F2: u32 = 0xFFBF;
    /// F3 (`0xFFC0`).
    pub const F3: u32 = 0xFFC0;
    /// F4 (`0xFFC1`).
    pub const F4: u32 = 0xFFC1;
    /// F5 (`0xFFC2`).
    pub const F5: u32 = 0xFFC2;
    /// F6 (`0xFFC3`).
    pub const F6: u32 = 0xFFC3;
    /// F7 (`0xFFC4`).
    pub const F7: u32 = 0xFFC4;
    /// F8 (`0xFFC5`).
    pub const F8: u32 = 0xFFC5;
    /// F9 (`0xFFC6`).
    pub const F9: u32 = 0xFFC6;
    /// F10 (`0xFFC7`).
    pub const F10: u32 = 0xFFC7;
    /// F11 (`0xFFC8`).
    pub const F11: u32 = 0xFFC8;
    /// F12 (`0xFFC9`).
    pub const F12: u32 = 0xFFC9;
    /// F13 (`0xFFCA`).
    pub const F13: u32 = 0xFFCA;
    /// F24 (`0xFFD5`).
    pub const F24: u32 = 0xFFD5;

    // Japanese / CJK IME keys
    /// Kanji (`0xFF21`).
    pub const KANJI: u32 = 0xFF21;
    /// Muhenkan / `NonConvert` (`0xFF22`).
    pub const MUHENKAN: u32 = 0xFF22;
    /// Henkan / Convert (`0xFF23`).
    pub const HENKAN: u32 = 0xFF23;
    /// Hiragana/Katakana (`0xFF27`).
    pub const HIRAGANA_KATAKANA: u32 = 0xFF27;
    /// Zenkaku/Hankaku (`0xFF2A`).
    pub const ZENKAKU_HANKAKU: u32 = 0xFF2A;
    /// Kana Lock (`0xFF2D`).
    pub const KANA_LOCK: u32 = 0xFF2D;
    /// Eisu toggle (`0xFF30`).
    pub const EISU_TOGGLE: u32 = 0xFF30;

    // XF86 Media keys
    /// Volume Down (`0x1008FF11`).
    pub const XF86_AUDIO_LOWER_VOLUME: u32 = 0x1008_FF11;
    /// Volume Mute (`0x1008FF12`).
    pub const XF86_AUDIO_MUTE: u32 = 0x1008_FF12;
    /// Volume Up (`0x1008FF13`).
    pub const XF86_AUDIO_RAISE_VOLUME: u32 = 0x1008_FF13;
    /// Media Play/Pause (`0x1008FF14`).
    pub const XF86_AUDIO_PLAY: u32 = 0x1008_FF14;
    /// Media Stop (`0x1008FF15`).
    pub const XF86_AUDIO_STOP: u32 = 0x1008_FF15;
    /// Media Previous Track (`0x1008FF16`).
    pub const XF86_AUDIO_PREV: u32 = 0x1008_FF16;
    /// Media Next Track (`0x1008FF17`).
    pub const XF86_AUDIO_NEXT: u32 = 0x1008_FF17;
    /// Media Pause (`0x1008FF31`).
    pub const XF86_AUDIO_PAUSE: u32 = 0x1008_FF31;

    // Modifiers
    /// Left Shift (`0xFFE1`).
    pub const SHIFT_L: u32 = 0xFFE1;
    /// Right Shift (`0xFFE2`).
    pub const SHIFT_R: u32 = 0xFFE2;
    /// Left Control (`0xFFE3`).
    pub const CONTROL_L: u32 = 0xFFE3;
    /// Right Control (`0xFFE4`).
    pub const CONTROL_R: u32 = 0xFFE4;
    /// Caps Lock (`0xFFE5`).
    pub const CAPS_LOCK: u32 = 0xFFE5;
    /// Left Meta (`0xFFE7`).
    pub const META_L: u32 = 0xFFE7;
    /// Right Meta (`0xFFE8`).
    pub const META_R: u32 = 0xFFE8;
    /// Left Alt (`0xFFE9`).
    pub const ALT_L: u32 = 0xFFE9;
    /// Right Alt (`0xFFEA`).
    pub const ALT_R: u32 = 0xFFEA;
    /// Left Super / Windows (`0xFFEB`).
    pub const SUPER_L: u32 = 0xFFEB;
    /// Right Super / Windows (`0xFFEC`).
    pub const SUPER_R: u32 = 0xFFEC;
    /// ISO Level 3 Shift / `AltGr` (`0xFE03`).
    pub const ISO_LEVEL3_SHIFT: u32 = 0xFE03;

    /// Base offset for direct Unicode `KeySym` encoding (`0x0100_0000 | codepoint`).
    pub const UNICODE_OFFSET: u32 = 0x0100_0000;
}

/// Toolkit-independent named non-character keys.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum NamedKey {
    /// Backspace.
    Backspace,
    /// Tab.
    Tab,
    /// Enter / Return.
    Enter,
    /// Escape.
    Escape,
    /// Space bar.
    Space,
    /// Delete.
    Delete,
    /// Insert.
    Insert,
    /// Home.
    Home,
    /// End.
    End,
    /// Page Up.
    PageUp,
    /// Page Down.
    PageDown,
    /// Arrow Left.
    ArrowLeft,
    /// Arrow Up.
    ArrowUp,
    /// Arrow Right.
    ArrowRight,
    /// Arrow Down.
    ArrowDown,
    /// Print Screen.
    PrintScreen,
    /// Pause / Break.
    Pause,
    /// Context Menu.
    ContextMenu,
    /// Clear / Numpad 5 (`KP_Begin`).
    Clear,
    /// Caps Lock.
    CapsLock,
    /// Num Lock.
    NumLock,
    /// Scroll Lock.
    ScrollLock,
    /// Left Shift.
    ShiftLeft,
    /// Right Shift.
    ShiftRight,
    /// Left Control.
    ControlLeft,
    /// Right Control.
    ControlRight,
    /// Left Alt.
    AltLeft,
    /// Right Alt.
    AltRight,
    /// `AltGr` (`ISO_Level3_Shift`).
    AltGraph,
    /// Left Super / Windows / Command.
    SuperLeft,
    /// Right Super / Windows / Command.
    SuperRight,
    /// Function key `F1`..`F24`.
    Function(u8),
    /// Numpad Enter.
    NumpadEnter,
    /// Numpad digit `0`..`9`.
    NumpadDigit(u8),
    /// Numpad `+`.
    NumpadAdd,
    /// Numpad `-`.
    NumpadSubtract,
    /// Numpad `*`.
    NumpadMultiply,
    /// Numpad `/`.
    NumpadDivide,
    /// Numpad `.`.
    NumpadDecimal,
    /// Audio volume down.
    AudioVolumeDown,
    /// Audio volume up.
    AudioVolumeUp,
    /// Audio volume mute.
    AudioVolumeMute,
    /// Media play/pause.
    MediaPlayPause,
    /// Media pause.
    MediaPause,
    /// Media stop.
    MediaStop,
    /// Media previous track.
    MediaTrackPrevious,
    /// Media next track.
    MediaTrackNext,
    /// Japanese Henkan / Convert.
    Convert,
    /// Japanese Muhenkan / `NonConvert`.
    NonConvert,
    /// Japanese Kana mode / Hiragana-Katakana.
    KanaMode,
    /// Japanese Kanji mode.
    KanjiMode,
    /// Japanese Zenkaku/Hankaku.
    ZenkakuHankaku,
    /// Japanese Eisu.
    Eisu,
}

/// Converts a [`NamedKey`] into its corresponding X11 `KeySym`.
#[must_use]
pub const fn named_key_to_keysym(key: NamedKey) -> Option<u32> {
    match key {
        NamedKey::Backspace => Some(sym::BACK_SPACE),
        NamedKey::Tab => Some(sym::TAB),
        NamedKey::Enter => Some(sym::RETURN),
        NamedKey::Escape => Some(sym::ESCAPE),
        NamedKey::Space => Some(0x0020),
        NamedKey::Delete => Some(sym::DELETE),
        NamedKey::Insert => Some(sym::INSERT),
        NamedKey::Home => Some(sym::HOME),
        NamedKey::End => Some(sym::END),
        NamedKey::PageUp => Some(sym::PAGE_UP),
        NamedKey::PageDown => Some(sym::PAGE_DOWN),
        NamedKey::ArrowLeft => Some(sym::LEFT),
        NamedKey::ArrowUp => Some(sym::UP),
        NamedKey::ArrowRight => Some(sym::RIGHT),
        NamedKey::ArrowDown => Some(sym::DOWN),
        NamedKey::PrintScreen => Some(sym::PRINT),
        NamedKey::Pause => Some(sym::PAUSE),
        NamedKey::ContextMenu => Some(sym::MENU),
        NamedKey::Clear => Some(sym::KP_BEGIN),
        NamedKey::CapsLock => Some(sym::CAPS_LOCK),
        NamedKey::NumLock => Some(sym::NUM_LOCK),
        NamedKey::ScrollLock => Some(sym::SCROLL_LOCK),
        NamedKey::ShiftLeft => Some(sym::SHIFT_L),
        NamedKey::ShiftRight => Some(sym::SHIFT_R),
        NamedKey::ControlLeft => Some(sym::CONTROL_L),
        NamedKey::ControlRight => Some(sym::CONTROL_R),
        NamedKey::AltLeft => Some(sym::ALT_L),
        NamedKey::AltRight => Some(sym::ALT_R),
        NamedKey::AltGraph => Some(sym::ISO_LEVEL3_SHIFT),
        NamedKey::SuperLeft => Some(sym::SUPER_L),
        NamedKey::SuperRight => Some(sym::SUPER_R),
        NamedKey::Function(n) if n >= 1 && n <= 24 => Some(sym::F1 + (n as u32 - 1)),
        NamedKey::NumpadEnter => Some(sym::KP_ENTER),
        NamedKey::NumpadDigit(d) if d <= 9 => Some(sym::KP_0 + d as u32),
        NamedKey::Function(_) | NamedKey::NumpadDigit(_) => None,
        NamedKey::NumpadAdd => Some(sym::KP_ADD),
        NamedKey::NumpadSubtract => Some(sym::KP_SUBTRACT),
        NamedKey::NumpadMultiply => Some(sym::KP_MULTIPLY),
        NamedKey::NumpadDivide => Some(sym::KP_DIVIDE),
        NamedKey::NumpadDecimal => Some(sym::KP_DECIMAL),
        NamedKey::AudioVolumeDown => Some(sym::XF86_AUDIO_LOWER_VOLUME),
        NamedKey::AudioVolumeUp => Some(sym::XF86_AUDIO_RAISE_VOLUME),
        NamedKey::AudioVolumeMute => Some(sym::XF86_AUDIO_MUTE),
        NamedKey::MediaPlayPause => Some(sym::XF86_AUDIO_PLAY),
        NamedKey::MediaPause => Some(sym::XF86_AUDIO_PAUSE),
        NamedKey::MediaStop => Some(sym::XF86_AUDIO_STOP),
        NamedKey::MediaTrackPrevious => Some(sym::XF86_AUDIO_PREV),
        NamedKey::MediaTrackNext => Some(sym::XF86_AUDIO_NEXT),
        NamedKey::Convert => Some(sym::HENKAN),
        NamedKey::NonConvert => Some(sym::MUHENKAN),
        NamedKey::KanaMode => Some(sym::HIRAGANA_KATAKANA),
        NamedKey::KanjiMode => Some(sym::KANJI),
        NamedKey::ZenkakuHankaku => Some(sym::ZENKAKU_HANKAKU),
        NamedKey::Eisu => Some(sym::EISU_TOGGLE),
    }
}

/// Converts a Unicode character (ASCII, Latin-1, Turkish `ğ/Ğ/ş/Ş/ı/İ/ö/Ö/ü/Ü/ç/Ç`, etc.)
/// into its X11 `KeySym`.
///
/// Follows X11 `keysymdef.h` rules:
/// - Printable ASCII (`U+0020..=U+007E`) and Latin-1 (`U+00A0..=U+00FF`, which includes
///   `ç/Ç/ö/Ö/ü/Ü`) map directly to their Unicode scalar value.
/// - Higher Unicode code points (`>= U+0100`, including Turkish `ğ (U+011F)`, `Ğ (U+011E)`,
///   `ş (U+015F)`, `Ş (U+015E)`, `ı (U+0131)`, `İ (U+0130)`) map to `0x0100_0000 | codepoint`.
/// - Control characters (`\n`, `\r`, `\t`, `\x08`, `\x1B`, `\x7F`) map to their X11 function keysyms.
#[must_use]
pub const fn char_to_keysym(ch: char) -> Option<u32> {
    let cp = ch as u32;
    match ch {
        '\x08' => Some(sym::BACK_SPACE),
        '\t' => Some(sym::TAB),
        '\n' | '\r' => Some(sym::RETURN),
        '\x1B' => Some(sym::ESCAPE),
        '\x7F' => Some(sym::DELETE),
        ' '..='~' | '\u{00A0}'..='\u{00FF}' => Some(cp),
        _ if cp >= 0x0100 && cp <= 0x0010_FFFF => Some(sym::UNICODE_OFFSET | cp),
        _ => None,
    }
}

/// Converts a string (for example clipboard text or a password) into a sequence of
/// `(down, keysym)` RFB `KeyEvent` pairs (`SendClipboardKeystrokes` / `SendPasswordKeystrokes`).
///
/// Normalizes `\r\n` to a single `Return` press/release pair and skips unmappable control codes.
#[must_use]
pub fn text_to_keystrokes(text: &str) -> Vec<(bool, u32)> {
    let mut out = Vec::with_capacity(text.len().saturating_mul(2));
    let mut chars = text.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\r' && chars.peek() == Some(&'\n') {
            let _ = chars.next();
            out.push((true, sym::RETURN));
            out.push((false, sym::RETURN));
            continue;
        }
        if let Some(ks) = char_to_keysym(ch) {
            out.push((true, ks));
            out.push((false, ks));
        }
    }
    out
}

/// Tracks modifier state to synthesize clean `KeyEvent` sequences on Windows where `AltGr`
/// is reported as synthetic `LeftCtrl + RightAlt`.
///
/// When `AltGr` is active and a composed character (such as `@`, `€`, `{`, `}`, `\`, `|`, `~`)
/// is typed, releasing the spurious `Control_L` / `Alt_R` before sending the character keysym
/// prevents remote X11/Windows servers from misinterpreting it as `Ctrl+Alt+<char>`.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct AltGrTracker {
    ctrl_left_down: bool,
    alt_right_down: bool,
}

impl AltGrTracker {
    /// Creates a new tracker with all modifiers released.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            ctrl_left_down: false,
            alt_right_down: false,
        }
    }

    /// Updates tracked modifier state for `Control_L` and `Alt_R` / `ISO_Level3_Shift`.
    pub fn on_modifier(&mut self, keysym: u32, down: bool) {
        match keysym {
            sym::CONTROL_L => self.ctrl_left_down = down,
            sym::ALT_R | sym::ISO_LEVEL3_SHIFT => self.alt_right_down = down,
            _ => {}
        }
    }

    /// Returns `true` if the Windows `AltGr` chord (`Control_L + Alt_R`) is currently held.
    #[must_use]
    pub const fn is_altgr_chord_active(&self) -> bool {
        self.ctrl_left_down && self.alt_right_down
    }

    /// Resets tracked modifier state (for example on window focus loss).
    pub fn reset(&mut self) {
        self.ctrl_left_down = false;
        self.alt_right_down = false;
    }
}
