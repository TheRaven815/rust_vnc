//! Shares one [`InputInjector`] between viewers and remembers what each of them holds down, so a
//! viewer that leaves or loses its connection never leaves a key or mouse button stuck.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use super::{InputInjector, ScreenArea, keysym_to_unicode};
use crate::error::ServerError;

/// Keys one viewer can hold at once. More are ignored, so a viewer cannot grow the list forever.
const MAX_HELD_KEYS: usize = 256;

#[derive(Debug, Clone, Copy)]
struct HeldKey {
    keysym: u32,
    scancode: Option<u32>,
}

impl HeldKey {
    fn is_same_key(self, other: Self) -> bool {
        match (self.scancode, other.scancode) {
            (Some(a), Some(b)) => a == b,
            (None, None) => self.keysym == other.keysym,
            _ => false,
        }
    }

    /// Without scancodes, letting go of Shift first makes the release arrive as another case.
    fn is_same_letter(self, other: Self) -> bool {
        let lower = |key: Self| keysym_to_unicode(key.keysym).map(|c| c.to_lowercase().to_string());
        self.scancode.is_none()
            && other.scancode.is_none()
            && lower(self).is_some_and(|letter| lower(other) == Some(letter))
    }
}

#[derive(Debug, Default)]
struct Held {
    buttons: u8,
    ext_buttons: u8,
    keys: Vec<HeldKey>,
}

struct HubState {
    injector: Box<dyn InputInjector>,
    viewers: HashMap<u64, Held>,
    pointer: Option<(u16, u16, ScreenArea)>,
}

impl HubState {
    /// Buttons held by any viewer, so one viewer's movement cannot end another viewer's drag.
    fn buttons(&self) -> (u8, u8) {
        self.viewers.values().fold((0, 0), |(mask, ext), held| {
            (mask | held.buttons, ext | held.ext_buttons)
        })
    }

    fn holds(&self, key: HeldKey) -> bool {
        self.viewers
            .values()
            .any(|held| held.keys.iter().any(|&k| k.is_same_key(key)))
    }

    fn release(&mut self, key: HeldKey) -> Result<(), ServerError> {
        if self.holds(key) {
            return Ok(());
        }
        self.injector.inject_key(false, key.keysym, key.scancode)
    }
}

/// Input shared by all connected viewers.
pub struct InputHub {
    state: Mutex<HubState>,
}

impl std::fmt::Debug for InputHub {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("InputHub").finish_non_exhaustive()
    }
}

impl InputHub {
    /// Wraps the platform `injector`.
    #[must_use]
    pub fn new(injector: Box<dyn InputInjector>) -> Self {
        Self {
            state: Mutex::new(HubState {
                injector,
                viewers: HashMap::new(),
                pointer: None,
            }),
        }
    }

    /// Registers viewer `id`. Dropping the result releases everything it still holds.
    #[must_use]
    pub fn viewer(self: &Arc<Self>, id: u64) -> ViewerInput {
        self.lock().viewers.insert(id, Held::default());
        ViewerInput {
            hub: Arc::clone(self),
            id,
        }
    }

    /// A poisoned lock must not stop a release, or keys would stay pressed on the host.
    fn lock(&self) -> MutexGuard<'_, HubState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// Input of one connected viewer.
#[derive(Debug)]
pub struct ViewerInput {
    hub: Arc<InputHub>,
    id: u64,
}

impl ViewerInput {
    /// Injects a key press or release sent by this viewer.
    pub fn key(&self, down: bool, keysym: u32, scancode: Option<u32>) -> Result<(), ServerError> {
        let mut state = self.hub.lock();
        let key = HeldKey {
            keysym,
            scancode: scancode.filter(|&code| code != 0),
        };
        let keys = &mut state.viewers.entry(self.id).or_default().keys;
        let position = keys.iter().position(|&k| k.is_same_key(key));
        if down {
            if position.is_none() {
                if keys.len() >= MAX_HELD_KEYS {
                    return Err(ServerError::Input("too many keys held".to_owned()));
                }
                keys.push(key);
            }
            return state.injector.inject_key(true, keysym, key.scancode);
        }
        let position = position.or_else(|| keys.iter().position(|&k| k.is_same_letter(key)));
        let released = position.map_or(key, |index| keys.remove(index));
        state.release(released)
    }

    /// Injects a pointer event sent by this viewer, in the coordinates of the captured `area`.
    pub fn pointer(
        &self,
        button_mask: u8,
        ext_buttons: u8,
        x: u16,
        y: u16,
        area: ScreenArea,
    ) -> Result<(), ServerError> {
        let mut state = self.hub.lock();
        let held = state.viewers.entry(self.id).or_default();
        held.buttons = button_mask;
        held.ext_buttons = ext_buttons;
        state.pointer = Some((x, y, area));
        let (mask, ext) = state.buttons();
        state.injector.inject_pointer(mask, ext, x, y, area)
    }

    /// Injects the Secure Attention Sequence.
    pub fn sas(&self) -> Result<(), ServerError> {
        self.hub.lock().injector.inject_sas()
    }
}

impl Drop for ViewerInput {
    fn drop(&mut self) {
        let mut state = self.hub.lock();
        let before = state.buttons();
        let Some(held) = state.viewers.remove(&self.id) else {
            return;
        };
        // Newest first, so modifiers go up after the keys they were combined with.
        for &key in held.keys.iter().rev() {
            if let Err(err) = state.release(key) {
                tracing::warn!(target: "RfbServerInput", %err, "Could not release a held key");
            }
        }
        let after = state.buttons();
        if before != after
            && let Some((x, y, area)) = state.pointer
            && let Err(err) = state.injector.inject_pointer(after.0, after.1, x, y, area)
        {
            tracing::warn!(target: "RfbServerInput", %err, "Could not release a held mouse button");
        }
        if state.viewers.is_empty() {
            state.injector.release_all();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::input::{RecordedInput, RecordingInputInjector};

    const AREA: ScreenArea = ScreenArea {
        x: 0,
        y: 0,
        width: 100,
        height: 100,
    };
    const CTRL: u32 = 0xFFE3;

    fn hub() -> (Arc<InputHub>, RecordingInputInjector) {
        let recorder = RecordingInputInjector::new();
        (
            Arc::new(InputHub::new(Box::new(recorder.clone()))),
            recorder,
        )
    }

    fn key(down: bool, keysym: u32) -> RecordedInput {
        RecordedInput::Key {
            down,
            keysym,
            xt_scancode: None,
        }
    }

    fn pointer(button_mask: u8, x: u16) -> RecordedInput {
        RecordedInput::Pointer {
            button_mask,
            ext_buttons: 0,
            x,
            y: 5,
        }
    }

    #[test]
    fn leaving_viewer_releases_only_what_nobody_else_holds() -> Result<(), ServerError> {
        let (hub, recorder) = hub();
        let (first, second) = (hub.viewer(1), hub.viewer(2));
        first.key(true, CTRL, None)?;
        first.key(true, 0x63, None)?;
        first.pointer(1, 0, 9, 5, AREA)?;
        second.key(true, CTRL, None)?;
        // Moving without buttons must not end the first viewer's drag.
        second.pointer(0, 0, 20, 5, AREA)?;
        assert_eq!(recorder.snapshot().last(), Some(&pointer(1, 20)));

        let seen = recorder.snapshot().len();
        drop(first);
        assert_eq!(
            recorder.snapshot()[seen..],
            [key(false, 0x63), pointer(0, 20)],
            "the second viewer still holds Ctrl"
        );
        drop(second);
        assert_eq!(recorder.snapshot().last(), Some(&key(false, CTRL)));
        Ok(())
    }

    #[test]
    fn release_matches_the_press_after_shift_was_let_go() -> Result<(), ServerError> {
        let (hub, recorder) = hub();
        let viewer = hub.viewer(1);
        viewer.key(true, u32::from('A'), None)?;
        viewer.key(false, u32::from('a'), None)?;
        assert_eq!(recorder.snapshot().last(), Some(&key(false, 0x41)));
        let seen = recorder.snapshot().len();
        drop(viewer);
        assert_eq!(
            recorder.snapshot().len(),
            seen,
            "nothing is left to release"
        );
        Ok(())
    }
}
