//! Wayland `keyboard-shortcuts-inhibit` and X11 `XGrabKeyboard`.
#![allow(unsafe_code)]

use std::any::Any;
use std::ffi::c_ulong;
use std::mem::ManuallyDrop;
use std::sync::Arc;

use raw_window_handle::{HasDisplayHandle, HasWindowHandle, RawDisplayHandle, RawWindowHandle};
use wayland_client::backend::{Backend, ObjectId};
use wayland_client::globals::{GlobalListContents, registry_queue_init};
use wayland_client::protocol::{wl_registry, wl_seat, wl_surface};
use wayland_client::{Connection, Dispatch, EventQueue, Proxy, QueueHandle, delegate_noop};
use wayland_protocols::wp::keyboard_shortcuts_inhibit::zv1::client::{
    zwp_keyboard_shortcuts_inhibit_manager_v1::ZwpKeyboardShortcutsInhibitManagerV1 as Manager,
    zwp_keyboard_shortcuts_inhibitor_v1::ZwpKeyboardShortcutsInhibitorV1 as Inhibitor,
};
use x11_dl::xlib;

use super::{GrabError, OnKey};

pub(super) struct Grab {
    /// Never dropped: the display connection belongs to the event loop and may be gone first.
    wayland: Option<ManuallyDrop<Wayland>>,
    active: Option<Active>,
}

/// A running grab and the window it belongs to, which must stay open until then.
struct Active {
    kind: Kind,
    _window: Arc<dyn Any>,
}

enum Kind {
    X11 {
        lib: Box<xlib::Xlib>,
        display: *mut xlib::Display,
    },
    Wayland(Vec<Inhibitor>),
}

#[allow(clippy::needless_pass_by_value)] // for `map_err`
fn failed(err: impl ToString) -> GrabError {
    GrabError::Failed(err.to_string())
}

#[allow(clippy::needless_pass_by_value)] // for `map_err`
fn unsupported(err: impl ToString) -> GrabError {
    GrabError::Unsupported(err.to_string())
}

impl Grab {
    pub(super) fn new(_on_key: OnKey) -> Self {
        Self {
            wayland: None,
            active: None,
        }
    }

    pub(super) fn grab<W>(&mut self, window: &Arc<W>) -> Result<(), GrabError>
    where
        W: HasWindowHandle + HasDisplayHandle + 'static,
    {
        let display = window.display_handle().map_err(failed)?.as_raw();
        let handle = window.window_handle().map_err(failed)?.as_raw();
        let kind = match (display, handle) {
            (RawDisplayHandle::Wayland(display), RawWindowHandle::Wayland(handle)) => {
                let wayland = if let Some(wayland) = &mut self.wayland {
                    wayland
                } else {
                    // SAFETY: The handle of a live window points to an open display.
                    let new = unsafe { Wayland::new(display.display.as_ptr().cast()) }?;
                    self.wayland.insert(ManuallyDrop::new(new))
                };
                // SAFETY: The handle of a live window points to its `wl_surface`.
                Kind::Wayland(unsafe { wayland.inhibit(handle.surface.as_ptr().cast()) }?)
            }
            (RawDisplayHandle::Xlib(display), RawWindowHandle::Xlib(handle)) => {
                let display = display
                    .display
                    .ok_or_else(|| unsupported("no X11 display"))?;
                // SAFETY: Both handles belong to a live window.
                unsafe { grab_x11(display.as_ptr().cast(), handle.window) }?
            }
            _ => return Err(unsupported("unknown window system")),
        };
        self.active = Some(Active {
            kind,
            _window: Arc::clone(window) as Arc<dyn Any>,
        });
        Ok(())
    }

    pub(super) fn release(&mut self) {
        match self.active.take().map(|active| active.kind) {
            Some(Kind::X11 { lib, display }) => {
                // SAFETY: The window kept in `active` was open until now, and so the display.
                unsafe {
                    (lib.XUngrabKeyboard)(display, xlib::CurrentTime);
                    (lib.XFlush)(display);
                }
            }
            Some(Kind::Wayland(inhibitors)) => {
                for inhibitor in inhibitors {
                    inhibitor.destroy();
                }
                if let Some(wayland) = &self.wayland {
                    let _ = wayland.connection.flush();
                }
            }
            None => {}
        }
    }
}

/// # Safety
/// `display` must be an open Xlib display and stay open during the call.
unsafe fn grab_x11(display: *mut xlib::Display, window: c_ulong) -> Result<Kind, GrabError> {
    let lib = xlib::Xlib::open().map_err(unsupported)?;
    // SAFETY: Guaranteed by the caller.
    let status = unsafe {
        let status = (lib.XGrabKeyboard)(
            display,
            window,
            xlib::True,
            xlib::GrabModeAsync,
            xlib::GrabModeAsync,
            xlib::CurrentTime,
        );
        (lib.XFlush)(display);
        status
    };
    if status == xlib::GrabSuccess {
        Ok(Kind::X11 {
            lib: Box::new(lib),
            display,
        })
    } else {
        // For example the window manager may still hold the keyboard for its own shortcut.
        Err(failed(format!("XGrabKeyboard returned status {status}")))
    }
}

struct Wayland {
    connection: Connection,
    queue: EventQueue<Events>,
    manager: Manager,
    seats: Vec<wl_seat::WlSeat>,
}

impl Wayland {
    /// # Safety
    /// `display` must be an open `wl_display` that stays open while the result is used.
    unsafe fn new(display: *mut std::ffi::c_void) -> Result<Self, GrabError> {
        // SAFETY: Guaranteed by the caller.
        let backend = unsafe { Backend::from_foreign_display(display.cast()) };
        let connection = Connection::from_backend(backend);
        let (globals, queue) = registry_queue_init::<Events>(&connection).map_err(failed)?;
        let handle = queue.handle();
        let manager = globals
            .bind::<Manager, _, _>(&handle, 1..=1, ())
            .map_err(unsupported)?;
        let seats = globals.contents().with_list(|list| {
            list.iter()
                .filter(|global| global.interface == wl_seat::WlSeat::interface().name)
                .map(|global| globals.registry().bind(global.name, 1, &handle, ()))
                .collect()
        });
        Ok(Self {
            connection,
            queue,
            manager,
            seats,
        })
    }

    /// # Safety
    /// `surface` must be a live `wl_surface` of this display.
    unsafe fn inhibit(
        &mut self,
        surface: *mut std::ffi::c_void,
    ) -> Result<Vec<Inhibitor>, GrabError> {
        // Drops the events of earlier inhibitors.
        self.queue.dispatch_pending(&mut Events).map_err(failed)?;
        // SAFETY: Guaranteed by the caller.
        let id = unsafe { ObjectId::from_ptr(wl_surface::WlSurface::interface(), surface.cast()) }
            .map_err(failed)?;
        let surface = wl_surface::WlSurface::from_id(&self.connection, id).map_err(failed)?;
        let handle = self.queue.handle();
        let inhibitors = self
            .seats
            .iter()
            .map(|seat| self.manager.inhibit_shortcuts(&surface, seat, &handle, ()))
            .collect();
        self.connection.flush().map_err(failed)?;
        Ok(inhibitors)
    }
}

/// Receiver of events that need no reaction.
struct Events;

impl Dispatch<wl_registry::WlRegistry, GlobalListContents> for Events {
    fn event(
        _: &mut Self,
        _: &wl_registry::WlRegistry,
        _: wl_registry::Event,
        _: &GlobalListContents,
        _: &Connection,
        _: &QueueHandle<Self>,
    ) {
    }
}

delegate_noop!(Events: ignore wl_seat::WlSeat);
delegate_noop!(Events: ignore Inhibitor);
delegate_noop!(Events: Manager);
