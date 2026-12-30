//! Programs and X displays used by the compatibility tests.

use std::fs::File;
use std::io::{BufRead, BufReader, Read, Seek};
use std::net::TcpListener;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use x11rb::connection::Connection;
use x11rb::errors::ReplyError;
use x11rb::protocol::ErrorKind;
use x11rb::protocol::Event;
use x11rb::protocol::xproto::{
    ChangeWindowAttributesAux, ConnectionExt as _, CreateGCAux, EventMask, ImageFormat, InputFocus,
    KEY_PRESS_EVENT, KEY_RELEASE_EVENT, MOTION_NOTIFY_EVENT, MapState, ModMask, Window,
};
use x11rb::protocol::xtest::ConnectionExt as _;
use x11rb::rust_connection::RustConnection;

/// Longest time to wait for another program.
pub const PATIENCE: Duration = Duration::from_secs(20);

/// A TCP port nobody uses right now.
pub fn free_port() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    listener.local_addr().expect("address").port()
}

/// Checks every 50 ms until `check` returns something.
pub async fn eventually<T>(what: &str, mut check: impl FnMut() -> Option<T>) -> T {
    let start = Instant::now();
    loop {
        if let Some(value) = check() {
            return value;
        }
        assert!(start.elapsed() < PATIENCE, "timed out: {what}");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// Another program, ended together with this value.
pub struct Program {
    child: Child,
    messages: File,
}

impl Program {
    pub fn start(command: &mut Command) -> Self {
        let messages = tempfile::tempfile().expect("file for messages");
        let child = command
            .stdin(Stdio::null())
            .stderr(messages.try_clone().expect("file for messages"))
            // Nothing here should find the desktop of the person running the tests.
            .env_remove("WAYLAND_DISPLAY")
            .env_remove("XDG_SESSION_TYPE")
            .spawn()
            .unwrap_or_else(|err| panic!("cannot start {command:?}: {err}"));
        Self { child, messages }
    }

    /// Starts a program that will listen on `port`, and waits until it does.
    pub async fn listening(command: &mut Command, port: u16) -> Self {
        let mut program = Self::start(command);
        eventually(&format!("{command:?} listens"), || {
            if let Ok(Some(status)) = program.child.try_wait() {
                panic!("{command:?} ended: {status}");
            }
            std::net::TcpStream::connect(("127.0.0.1", port)).ok()
        })
        .await;
        program
    }

    /// Whether the program has not ended by itself.
    #[allow(dead_code, reason = "used by the first start test of rfb-app")]
    pub fn is_running(&mut self) -> bool {
        matches!(self.child.try_wait(), Ok(None))
    }
}

impl Drop for Program {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        if std::thread::panicking() {
            let mut text = Vec::new();
            let _ = self.messages.rewind();
            let _ = self.messages.read_to_end(&mut text);
            let text = String::from_utf8_lossy(&text);
            let lines: Vec<_> = text.lines().collect();
            let last = &lines[lines.len().saturating_sub(25)..];
            eprintln!("Last messages of a program:\n{}\n", last.join("\n"));
        }
    }
}

/// An X server without a screen, and a connection to it.
pub struct Display {
    x11: RustConnection,
    root: Window,
    pub name: String,
    _server: Program,
}

impl Display {
    /// A plain virtual screen.
    pub fn virtual_screen(width: u16, height: u16) -> Self {
        Self::start(Command::new("Xvfb").args(["-screen", "0", &format!("{width}x{height}x24")]))
    }

    /// Starts any X server that knows `-displayfd`.
    pub fn start(command: &mut Command) -> Self {
        // `-noreset`: keep the picture when a helper program disconnects.
        command
            .args(["-displayfd", "1", "-ac", "-noreset", "-nolisten", "tcp"])
            .stdout(Stdio::piped());
        let mut server = Program::start(command);
        let mut number = String::new();
        let stdout = server.child.stdout.take().expect("stdout");
        BufReader::new(stdout)
            .read_line(&mut number)
            .expect("display number");
        let name = format!(":{}", number.trim());
        let (x11, screen) = x11rb::connect(Some(&name))
            .unwrap_or_else(|err| panic!("{command:?} has no display {name}: {err}"));
        let root = x11.setup().roots[screen].root;
        Self {
            x11,
            root,
            name,
            _server: server,
        }
    }

    /// Draws an RGBA picture at the top left corner.
    pub fn draw(&self, width: u16, height: u16, rgba: &[u8]) {
        let x11 = &self.x11;
        let gc = x11.generate_id().expect("id");
        x11.create_gc(gc, self.root, &CreateGCAux::new())
            .expect("gc");
        let mut bgrx = rgba.to_vec();
        for pixel in bgrx.as_chunks_mut::<4>().0 {
            pixel.swap(0, 2);
        }
        let row = usize::from(width) * 4;
        // Small enough for one request each.
        for (index, rows) in bgrx.chunks(row * 32).enumerate() {
            let y = i16::try_from(index * 32).expect("y");
            let count = u16::try_from(rows.len() / row).expect("rows");
            let format = ImageFormat::Z_PIXMAP;
            x11.put_image(format, self.root, gc, width, count, 0, y, 0, 24, rows)
                .expect("draw");
        }
        x11.free_gc(gc).expect("gc");
        assert_eq!(height, u16::try_from(rgba.len() / row).expect("height"));
        self.sync();
    }

    /// Moves a part of the screen, like scrolling does.
    pub fn move_area(&self, from: (i16, i16), to: (i16, i16), size: (u16, u16)) {
        let gc = self.x11.generate_id().expect("id");
        let root = self.root;
        self.x11
            .create_gc(gc, root, &CreateGCAux::new())
            .expect("gc");
        self.x11
            .copy_area(root, root, gc, from.0, from.1, to.0, to.1, size.0, size.1)
            .expect("copy");
        self.x11.free_gc(gc).expect("gc");
        self.sync();
    }

    fn sync(&self) {
        self.x11
            .get_input_focus()
            .expect("request")
            .reply()
            .expect("X server");
    }

    /// What the screen shows: width, height and RGBA pixels.
    pub fn screenshot(&self) -> (u16, u16, Vec<u8>) {
        loop {
            let size = self
                .x11
                .get_geometry(self.root)
                .expect("request")
                .reply()
                .expect("size");
            let (width, height) = (size.width, size.height);
            let image = self
                .x11
                .get_image(ImageFormat::Z_PIXMAP, self.root, 0, 0, width, height, !0)
                .expect("request")
                .reply();
            let mut pixels = match image {
                Ok(image) => image.data,
                // The screen became smaller in between.
                Err(ReplyError::X11Error(err)) if err.error_kind == ErrorKind::Match => continue,
                Err(err) => panic!("screenshot: {err}"),
            };
            for pixel in pixels.as_chunks_mut::<4>().0 {
                pixel.swap(0, 2);
                pixel[3] = 255;
            }
            return (width, height, pixels);
        }
    }

    /// Whether the screen shows `picture` anywhere, for programs that place their own window.
    pub fn shows(&self, width: u16, height: u16, picture: &[u8]) -> bool {
        let (screen_width, screen_height, screen) = self.screenshot();
        let (row, screen_row) = (usize::from(width) * 4, usize::from(screen_width) * 4);
        let rows = usize::from(height);
        (0..=usize::from(screen_height).saturating_sub(rows)).any(|top| {
            (0..=screen_row.saturating_sub(row)).step_by(4).any(|left| {
                (0..rows).all(|y| {
                    let start = (top + y) * screen_row + left;
                    screen[start..start + row] == picture[y * row..(y + 1) * row]
                })
            })
        })
    }

    /// Sends keys to the topmost window. Without a window manager nobody else does it.
    pub fn focus_window(&self) {
        let windows = self
            .x11
            .query_tree(self.root)
            .expect("request")
            .reply()
            .expect("windows")
            .children;
        let visible = |window: &&Window| {
            let state = self.x11.get_window_attributes(**window).expect("request");
            state
                .reply()
                .is_ok_and(|state| state.map_state == MapState::VIEWABLE)
        };
        let window = windows.iter().rev().find(visible).expect("a window");
        self.x11
            .set_input_focus(InputFocus::POINTER_ROOT, *window, x11rb::CURRENT_TIME)
            .expect("focus");
        self.sync();
    }

    /// Asks for the keys pressed from now on.
    pub fn watch_keys(&self) {
        let events = ChangeWindowAttributesAux::new()
            .event_mask(EventMask::KEY_PRESS | EventMask::KEY_RELEASE);
        self.x11
            .change_window_attributes(self.root, &events)
            .expect("events");
        self.x11
            .set_input_focus(InputFocus::POINTER_ROOT, self.root, x11rb::CURRENT_TIME)
            .expect("focus");
        self.sync();
    }

    /// The next key: pressed or released, with Ctrl, and the symbols on it.
    pub fn next_key(&self) -> Option<(bool, bool, Vec<u32>)> {
        loop {
            let (down, event) = match self.x11.poll_for_event().expect("X server")? {
                Event::KeyPress(event) => (true, event),
                Event::KeyRelease(event) => (false, event),
                _ => continue,
            };
            let symbols = self
                .x11
                .get_keyboard_mapping(event.detail, 1)
                .expect("request")
                .reply()
                .expect("keyboard")
                .keysyms;
            let ctrl = u16::from(event.state) & u16::from(ModMask::CONTROL) != 0;
            return Some((down, ctrl, symbols));
        }
    }

    /// Position and pressed buttons (left, middle, right) of the mouse.
    pub fn pointer(&self) -> (i16, i16, [bool; 3]) {
        let pointer = self
            .x11
            .query_pointer(self.root)
            .expect("request")
            .reply()
            .expect("pointer");
        let mask = u16::from(pointer.mask);
        let pressed = [0x100, 0x200, 0x400].map(|bit| mask & bit != 0);
        (pointer.root_x, pointer.root_y, pressed)
    }

    /// Moves the mouse of this display.
    pub fn move_mouse(&self, x: i16, y: i16) {
        self.x11
            .xtest_fake_input(MOTION_NOTIFY_EVENT, 0, 0, self.root, x, y, 0)
            .expect("mouse");
        self.sync();
    }

    /// Presses or releases the key that has `symbol` on it.
    pub fn key(&self, down: bool, symbol: u32) {
        let (first, last) = (self.x11.setup().min_keycode, self.x11.setup().max_keycode);
        let keys = self
            .x11
            .get_keyboard_mapping(first, last - first + 1)
            .expect("request")
            .reply()
            .expect("keyboard");
        let index = keys
            .keysyms
            .iter()
            .position(|found| *found == symbol)
            .unwrap_or_else(|| panic!("no key for {symbol:#x}"));
        let offset = index / usize::from(keys.keysyms_per_keycode);
        let code = first + u8::try_from(offset).expect("key code");
        let kind = if down {
            KEY_PRESS_EVENT
        } else {
            KEY_RELEASE_EVENT
        };
        self.x11
            .xtest_fake_input(kind, code, 0, self.root, 0, 0, 0)
            .expect("key");
        self.sync();
    }
}
