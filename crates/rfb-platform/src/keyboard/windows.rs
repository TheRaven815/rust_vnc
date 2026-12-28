//! Low-level keyboard hook (`WH_KEYBOARD_LL`).
//!
//! The hook runs on its own thread: Windows delays every key press of the whole desktop until
//! the hook answers, so it must not wait for a busy window thread.
#![allow(unsafe_code)]

use std::cell::RefCell;
use std::ptr;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, mpsc};
use std::thread;

use windows_sys::Win32::Foundation::{LPARAM, LRESULT, WPARAM};
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
use windows_sys::Win32::System::Threading::{GetCurrentProcessId, GetCurrentThreadId};
use windows_sys::Win32::UI::Input::KeyboardAndMouse::{
    GetAsyncKeyState, VK_CONTROL, VK_ESCAPE, VK_F4, VK_LCONTROL, VK_LMENU, VK_LSHIFT, VK_LWIN,
    VK_RCONTROL, VK_RMENU, VK_RSHIFT, VK_RWIN, VK_SNAPSHOT, VK_SPACE, VK_TAB,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    CallNextHookEx, GetForegroundWindow, GetMessageW, GetWindowThreadProcessId, HC_ACTION,
    KBDLLHOOKSTRUCT, LLKHF_ALTDOWN, LLKHF_UP, MSG, PM_NOREMOVE, PeekMessageW, PostThreadMessageW,
    SetWindowsHookExW, UnhookWindowsHookEx, WH_KEYBOARD_LL, WM_APP,
};

use super::{GrabError, GrabbedKey, ModifierKey, OnKey, SystemKey};

/// Windows repeats a held key at least this often, so a later press is a new one.
const MAX_REPEAT_GAP_MS: u32 = 1500;

pub(super) struct Grab {
    on_key: OnKey,
    hook: Option<HookThread>,
}

struct HookThread {
    id: u32,
    shared: Arc<Mutex<Shared>>,
}

#[derive(Default)]
struct Shared {
    /// Whether shortcuts are to be swallowed.
    active: bool,
    /// Whether the thread decided to end and cannot be used again.
    finished: bool,
}

fn lock(shared: &Mutex<Shared>) -> MutexGuard<'_, Shared> {
    shared.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Grab {
    pub(super) const fn new(on_key: OnKey) -> Self {
        Self { on_key, hook: None }
    }

    pub(super) fn grab<W>(&mut self, _window: &Arc<W>) -> Result<(), GrabError> {
        if let Some(hook) = &self.hook {
            let mut shared = lock(&hook.shared);
            if !shared.finished {
                shared.active = true;
                return Ok(());
            }
        }
        self.hook = None;

        let shared = Arc::new(Mutex::new(Shared {
            active: true,
            finished: false,
        }));
        let (ready_tx, ready_rx) = mpsc::sync_channel(1);
        let state = HookState {
            shared: Arc::clone(&shared),
            filter: KeyFilter::default(),
            on_key: Arc::clone(&self.on_key),
        };
        thread::Builder::new()
            .name("keyboard-grab".to_owned())
            .spawn(move || run_hook(state, &ready_tx))
            .map_err(|err| GrabError::Failed(err.to_string()))?;
        let id = ready_rx
            .recv()
            .map_err(|err| GrabError::Failed(err.to_string()))?
            .map_err(|err| GrabError::Failed(err.to_string()))?;
        self.hook = Some(HookThread { id, shared });
        Ok(())
    }

    pub(super) fn release(&mut self) {
        if let Some(hook) = &self.hook {
            lock(&hook.shared).active = false;
            wake(hook.id);
        }
    }
}

/// Makes the hook thread check whether it can end.
fn wake(thread_id: u32) {
    // SAFETY: Posting a message without pointers; an unknown thread id only returns an error.
    unsafe {
        PostThreadMessageW(thread_id, WM_APP, 0, 0);
    }
}

struct HookState {
    shared: Arc<Mutex<Shared>>,
    filter: KeyFilter,
    on_key: OnKey,
}

impl HookState {
    /// Ends the hook once it is not needed. It has to stay until all swallowed keys are
    /// released, or the desktop would see a release without a press.
    fn try_finish(&self) -> bool {
        let mut shared = lock(&self.shared);
        shared.finished = !shared.active && self.filter.held.is_empty();
        shared.finished
    }

    /// Handles one key event of the desktop and returns whether to swallow it.
    fn on_event(&mut self, info: &KBDLLHOOKSTRUCT) -> bool {
        let Some(key) = system_key(info.vkCode) else {
            return false;
        };
        let down = info.flags & LLKHF_UP == 0;
        let alt = info.flags & LLKHF_ALTDOWN != 0;
        let active = lock(&self.shared).active;
        // The window may have lost the focus without having noticed it yet.
        let wanted = active && is_shortcut(key, alt, is_down(VK_CONTROL)) && owns_foreground();
        if !self.filter.swallow(key, down, wanted, info.time) {
            return false;
        }
        (self.on_key)(GrabbedKey {
            key,
            down,
            modifiers: held_modifiers(),
        });
        if !active && self.filter.held.is_empty() {
            // SAFETY: Has no preconditions.
            wake(unsafe { GetCurrentThreadId() });
        }
        true
    }
}

thread_local! {
    static STATE: RefCell<Option<HookState>> = const { RefCell::new(None) };
}

fn run_hook(state: HookState, ready: &mpsc::SyncSender<std::io::Result<u32>>) {
    STATE.set(Some(state));
    let mut msg = MSG::default();
    // SAFETY: `msg` outlives the calls and `hook_proc` has the signature Windows expects. The
    // hook is removed by the thread that created it, before that thread ends.
    unsafe {
        // Creates the message queue, so that messages posted from now on are not lost.
        PeekMessageW(&raw mut msg, ptr::null_mut(), 0, 0, PM_NOREMOVE);
        let module = GetModuleHandleW(ptr::null());
        let hook = SetWindowsHookExW(WH_KEYBOARD_LL, Some(hook_proc), module, 0);
        if hook.is_null() {
            let _ = ready.send(Err(std::io::Error::last_os_error()));
            return;
        }
        let _ = ready.send(Ok(GetCurrentThreadId()));
        while GetMessageW(&raw mut msg, ptr::null_mut(), 0, 0) > 0 {
            if STATE.with_borrow(|state| state.as_ref().is_none_or(HookState::try_finish)) {
                break;
            }
        }
        UnhookWindowsHookEx(hook);
    }
}

unsafe extern "system" fn hook_proc(code: i32, wparam: WPARAM, lparam: LPARAM) -> LRESULT {
    if code == HC_ACTION.cast_signed() {
        // SAFETY: For `HC_ACTION`, Windows passes a pointer that is valid during this call.
        let info = unsafe { &*(lparam as *const KBDLLHOOKSTRUCT) };
        let swallow = STATE.with(|state| {
            state
                .try_borrow_mut()
                .is_ok_and(|mut state| state.as_mut().is_some_and(|state| state.on_event(info)))
        });
        if swallow {
            return 1;
        }
    }
    // SAFETY: Passes on exactly what Windows gave us; the hook handle is ignored.
    unsafe { CallNextHookEx(ptr::null_mut(), code, wparam, lparam) }
}

/// Remembers which keys were swallowed, so that a press and its release always end up in the
/// same place even if the grab starts or ends in between.
#[derive(Default)]
struct KeyFilter {
    /// Swallowed keys that are still held, with the time of their last event.
    held: Vec<(SystemKey, u32)>,
}

impl KeyFilter {
    /// `wanted` tells whether a new press is to be swallowed.
    fn swallow(&mut self, key: SystemKey, down: bool, wanted: bool, time: u32) -> bool {
        let known = self.held.iter().position(|(held, _)| *held == key);
        let last = known.map(|index| self.held.swap_remove(index).1);
        if !down {
            return last.is_some();
        }
        // The release is missing if it went to the lock screen, for example.
        let repeat = last.is_some_and(|last| time.wrapping_sub(last) <= MAX_REPEAT_GAP_MS);
        let swallow = wanted || repeat;
        if swallow {
            self.held.push((key, time));
        }
        swallow
    }
}

fn system_key(vk: u32) -> Option<SystemKey> {
    Some(match u16::try_from(vk).ok()? {
        VK_TAB => SystemKey::Tab,
        VK_ESCAPE => SystemKey::Escape,
        VK_SPACE => SystemKey::Space,
        VK_F4 => SystemKey::F4,
        VK_SNAPSHOT => SystemKey::PrintScreen,
        VK_LWIN => SystemKey::SuperLeft,
        VK_RWIN => SystemKey::SuperRight,
        _ => return None,
    })
}

const fn is_shortcut(key: SystemKey, alt: bool, ctrl: bool) -> bool {
    match key {
        SystemKey::Tab | SystemKey::Space | SystemKey::F4 => alt,
        SystemKey::Escape => alt || ctrl,
        SystemKey::PrintScreen | SystemKey::SuperLeft | SystemKey::SuperRight => true,
    }
}

fn is_down(vk: u16) -> bool {
    // SAFETY: Has no preconditions.
    unsafe { GetAsyncKeyState(i32::from(vk)) < 0 }
}

fn held_modifiers() -> Vec<ModifierKey> {
    [
        (VK_LSHIFT, ModifierKey::ShiftLeft),
        (VK_RSHIFT, ModifierKey::ShiftRight),
        (VK_LCONTROL, ModifierKey::ControlLeft),
        (VK_RCONTROL, ModifierKey::ControlRight),
        (VK_LMENU, ModifierKey::AltLeft),
        (VK_RMENU, ModifierKey::AltRight),
    ]
    .into_iter()
    .filter_map(|(vk, key)| is_down(vk).then_some(key))
    .collect()
}

/// Whether the window with the keyboard focus belongs to this process.
fn owns_foreground() -> bool {
    let mut process = 0;
    // SAFETY: `process` is valid for the write; an invalid window only leaves it at zero.
    unsafe {
        GetWindowThreadProcessId(GetForegroundWindow(), &raw mut process);
        process == GetCurrentProcessId()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn press_and_release_go_to_the_same_place() {
        let mut filter = KeyFilter::default();
        // Pressed before the grab: the desktop must also see the release.
        assert!(!filter.swallow(SystemKey::SuperLeft, true, false, 0));
        assert!(!filter.swallow(SystemKey::SuperLeft, false, true, 10));
        // Pressed during the grab: repeats and the release stay swallowed after it.
        assert!(filter.swallow(SystemKey::SuperLeft, true, true, 20));
        assert!(filter.swallow(SystemKey::SuperLeft, true, false, 520));
        assert!(!filter.swallow(SystemKey::Tab, true, false, 530));
        assert!(filter.swallow(SystemKey::SuperLeft, false, false, 550));
        assert_eq!(filter.held, []);
    }

    #[test]
    fn the_hook_ends_with_the_grab_and_can_start_again() -> Result<(), GrabError> {
        // Swallows nothing: the test has no window that could be in the foreground.
        let mut grab = Grab::new(Arc::new(|_| {}));
        for _ in 0..2 {
            grab.grab(&Arc::new(()))?;
            grab.release();
            let finished = || {
                grab.hook
                    .as_ref()
                    .is_some_and(|hook| lock(&hook.shared).finished)
            };
            let start = std::time::Instant::now();
            while !finished() && start.elapsed().as_secs() < 5 {
                thread::sleep(std::time::Duration::from_millis(5));
            }
            assert!(finished());
        }
        Ok(())
    }

    #[test]
    fn a_lost_release_does_not_block_the_next_press() {
        let mut filter = KeyFilter::default();
        assert!(filter.swallow(SystemKey::SuperLeft, true, true, u32::MAX));
        assert!(!filter.swallow(SystemKey::SuperLeft, true, false, MAX_REPEAT_GAP_MS));
        assert!(!filter.swallow(SystemKey::SuperLeft, false, false, MAX_REPEAT_GAP_MS + 1));
    }

    #[test]
    fn only_shortcuts_are_taken_from_the_desktop() {
        assert!(is_shortcut(SystemKey::Tab, true, false));
        assert!(!is_shortcut(SystemKey::Tab, false, true));
        assert!(is_shortcut(SystemKey::Escape, false, true));
        assert!(!is_shortcut(SystemKey::Escape, false, false));
        assert!(!is_shortcut(SystemKey::Space, false, false));
        assert!(is_shortcut(SystemKey::SuperRight, false, false));
        assert_eq!(system_key(0x41), None);
    }
}
