//! Serialize portal calls outside the RFB injector lock. Only adjacent motion is coalesced.

use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::Duration;

use ashpd::desktop::{
    Session,
    remote_desktop::{
        Axis, KeyState, NotifyKeyboardKeysymOptions, NotifyPointerAxisDiscreteOptions,
        NotifyPointerButtonOptions, NotifyPointerMotionAbsoluteOptions, RemoteDesktop,
    },
    screencast::Stream,
};
use rfb_core::pointer_buttons as buttons;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

use crate::input::ScreenArea;
use crate::{InputInjector, ServerError};

#[derive(Debug, Clone, Copy)]
enum Event {
    Motion(f64, f64),
    Button(i32, bool),
    Scroll(Axis, i32),
    Key(i32, bool),
    ReleaseAll,
}

struct Injector {
    tx: mpsc::Sender<Event>,
    cancel: CancellationToken,
    logical_size: Option<(i32, i32)>,
    position: Option<(u16, u16, u16, u16)>,
    buttons: u16,
}

pub(super) fn start(
    remote: RemoteDesktop,
    session: Arc<Session<RemoteDesktop>>,
    stream: &Stream,
    cancel: CancellationToken,
) -> Box<dyn InputInjector> {
    let (tx, rx) = mpsc::channel(256);
    let node = stream.pipe_wire_node_id();
    tokio::spawn(dispatch(remote, session, node, rx, cancel.clone()));
    Box::new(Injector {
        tx,
        cancel,
        logical_size: stream.size(),
        position: None,
        buttons: 0,
    })
}

fn state(down: bool) -> KeyState {
    if down {
        KeyState::Pressed
    } else {
        KeyState::Released
    }
}

async fn set_pressed(
    remote: &RemoteDesktop,
    session: &Session<RemoteDesktop>,
    keyboard: bool,
    code: i32,
    down: bool,
) -> Result<(), ashpd::Error> {
    if keyboard {
        remote
            .notify_keyboard_keysym(
                session,
                code,
                state(down),
                NotifyKeyboardKeysymOptions::default(),
            )
            .await
    } else {
        remote
            .notify_pointer_button(
                session,
                code,
                state(down),
                NotifyPointerButtonOptions::default(),
            )
            .await
    }
}

fn coalesce(mut event: Event, rx: &mut mpsc::Receiver<Event>) -> (Event, Option<Event>) {
    if matches!(event, Event::Motion(..)) {
        while let Ok(next) = rx.try_recv() {
            if !matches!(next, Event::Motion(..)) {
                return (event, Some(next));
            }
            event = next;
        }
    }
    (event, None)
}

async fn dispatch(
    remote: RemoteDesktop,
    session: Arc<Session<RemoteDesktop>>,
    node: u32,
    mut rx: mpsc::Receiver<Event>,
    cancel: CancellationToken,
) {
    let _guard = cancel.clone().drop_guard();
    let mut held = BTreeSet::new();
    let mut pending = None;
    loop {
        let event = if let Some(event) = pending.take() {
            event
        } else {
            tokio::select! {
                () = cancel.cancelled() => break,
                event = rx.recv() => match event { Some(e) => e, None => break },
            }
        };
        let (event, next) = coalesce(event, &mut rx);
        pending = next;
        let notify = async {
            match event {
                Event::Motion(x, y) => {
                    remote
                        .notify_pointer_motion_absolute(
                            &session,
                            node,
                            x,
                            y,
                            NotifyPointerMotionAbsoluteOptions::default(),
                        )
                        .await?;
                }
                Event::Scroll(axis, steps) => {
                    remote
                        .notify_pointer_axis_discrete(
                            &session,
                            axis,
                            steps,
                            NotifyPointerAxisDiscreteOptions::default(),
                        )
                        .await?;
                }
                Event::Button(code, down) | Event::Key(code, down) => {
                    set_pressed(
                        &remote,
                        &session,
                        matches!(event, Event::Key(..)),
                        code,
                        down,
                    )
                    .await?;
                }
                Event::ReleaseAll => {
                    for (keyboard, code) in std::mem::take(&mut held) {
                        set_pressed(&remote, &session, keyboard, code, false).await?;
                    }
                }
            }
            Ok::<(), ashpd::Error>(())
        };
        tokio::select! {
            biased;
            () = cancel.cancelled() => break,
            result = tokio::time::timeout(Duration::from_secs(3), notify) => {
                if !matches!(result, Ok(Ok(()))) {
                    tracing::error!(?result, "Wayland input session failed");
                    break;
                }
            }
        }
        if let Event::Button(code, down) | Event::Key(code, down) = event {
            let id = (matches!(event, Event::Key(..)), code);
            if down {
                held.insert(id);
            } else {
                held.remove(&id);
            }
            if held.len() > 512 {
                break;
            }
        }
    }
}

impl Injector {
    fn send(&self, event: Event) -> Result<(), ServerError> {
        // Never discard a release event and leave a modifier or drag stuck on the host.
        self.tx.try_send(event).map_err(|err| {
            self.cancel.cancel();
            ServerError::Input(format!("Wayland input queue: {err}"))
        })
    }
}

fn coordinate(value: u16, pixels: u16, logical: i32) -> f64 {
    let limit = pixels.max(1);
    let extent = if logical > 0 {
        f64::from(logical)
    } else {
        f64::from(limit)
    };
    f64::from(value.min(limit - 1)) * extent / f64::from(limit)
}

impl InputInjector for Injector {
    fn inject_pointer(
        &mut self,
        mask: u8,
        ext: u8,
        x: u16,
        y: u16,
        area: ScreenArea,
    ) -> Result<(), ServerError> {
        let (w, h) = (area.width, area.height);
        if self.position != Some((x, y, w, h)) {
            let (lw, lh) = self.logical_size.unwrap_or_default();
            self.send(Event::Motion(coordinate(x, w, lw), coordinate(y, h, lh)))?;
            self.position = Some((x, y, w, h));
        }
        let next = u16::from_le_bytes([mask, ext]);
        let changed = next ^ self.buttons;
        // Linux evdev BTN_LEFT, BTN_MIDDLE, BTN_RIGHT, BTN_SIDE, BTN_EXTRA.
        for (bit, code) in [
            (u16::from(buttons::LEFT), 0x110),
            (u16::from(buttons::MIDDLE), 0x112),
            (u16::from(buttons::RIGHT), 0x111),
            (u16::from(buttons::EXT_BACK) << 8, 0x113),
            (u16::from(buttons::EXT_FORWARD) << 8, 0x114),
        ] {
            if changed & bit != 0 {
                self.send(Event::Button(code, next & bit != 0))?;
            }
        }
        for (bit, axis, steps) in [
            (buttons::WHEEL_UP, Axis::Vertical, -1),
            (buttons::WHEEL_DOWN, Axis::Vertical, 1),
            (buttons::WHEEL_LEFT, Axis::Horizontal, -1),
            (buttons::WHEEL_RIGHT, Axis::Horizontal, 1),
        ] {
            if next & changed & u16::from(bit) != 0 {
                self.send(Event::Scroll(axis, steps))?;
            }
        }
        self.buttons = next;
        Ok(())
    }

    fn inject_key(&mut self, down: bool, keysym: u32, _: Option<u32>) -> Result<(), ServerError> {
        let key = i32::try_from(keysym).map_err(|_| ServerError::Input("invalid keysym".into()))?;
        self.send(Event::Key(key, down))
    }

    fn release_all(&mut self) {
        self.position = None;
        self.buttons = 0;
        let _ = self.send(Event::ReleaseAll);
    }

    fn inject_sas(&mut self) -> Result<(), ServerError> {
        Err(ServerError::Input(
            "Secure attention is unavailable on Wayland".into(),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn motion_coalescing_stops_at_button_edges() {
        let (tx, mut rx) = mpsc::channel(3);
        for e in [
            Event::Motion(20., 30.),
            Event::Button(0x110, true),
            Event::Motion(40., 50.),
        ] {
            assert!(tx.try_send(e).is_ok());
        }
        assert!(matches!(
            coalesce(Event::Motion(1., 2.), &mut rx),
            (Event::Motion(20., 30.), Some(Event::Button(0x110, true)))
        ));
        assert!(matches!(rx.try_recv(), Ok(Event::Motion(40., 50.))));
    }

    #[test]
    fn scaled_drag_scroll_and_release_are_ordered() -> Result<(), ServerError> {
        let (tx, mut rx) = mpsc::channel(16);
        let mut input = Injector {
            tx,
            cancel: CancellationToken::new(),
            logical_size: Some((960, 540)),
            position: None,
            buttons: 0,
        };
        let area = ScreenArea {
            x: 0,
            y: 0,
            width: 1920,
            height: 1080,
        };
        for (mask, x) in [
            (buttons::LEFT, 960),
            (buttons::LEFT, 1200),
            (buttons::WHEEL_DOWN, 1200),
            (0, 1200),
        ] {
            input.inject_pointer(mask, 0, x, 540, area)?;
        }
        input.inject_key(true, 0xffe1, None)?;
        input.release_all();
        assert!(matches!(rx.try_recv(), Ok(Event::Motion(480.0, 270.0))));
        assert!(matches!(rx.try_recv(), Ok(Event::Button(0x110, true))));
        assert!(matches!(rx.try_recv(), Ok(Event::Motion(600.0, 270.0))));
        assert!(matches!(rx.try_recv(), Ok(Event::Button(0x110, false))));
        assert!(matches!(
            rx.try_recv(),
            Ok(Event::Scroll(Axis::Vertical, 1))
        ));
        assert!(matches!(rx.try_recv(), Ok(Event::Key(0xffe1, true))));
        assert!(matches!(rx.try_recv(), Ok(Event::ReleaseAll)));
        assert!(rx.is_empty());
        Ok(())
    }
}
